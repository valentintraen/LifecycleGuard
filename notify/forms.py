import ssl

from django import forms
from django.utils import timezone

from catalog.models import Component
from config.crypto import encrypt
from config_store.internet import refusal
from config_store.services import has_proxy
from inventory.forms import WriteOnlyTextarea
from inventory.models import Tag
from jobs.times import zones

from .events import (
    ALL,
    CVE,
    EOL,
    GROUPINGS,
    LATE,
    READY_TEXT,
    TEMPLATES,
    VARIABLES,
    WITHOUT_SERVER,
    example,
    ready_title,
)
from .models import Contact, Delivery, LinkAddress, Notification
from .rules import VARIABLES as BODY_VARIABLES
from .rules import (
    check_template,
    check_text,
    parse_headers,
    parse_site,
    parse_url,
    variables_of,
)
from .watch import next_at

HIDDEN = {"autocomplete": "off", "spellcheck": "false"}


class ContactForm(forms.ModelForm):
    url = forms.CharField(
        required=False,
        label="Address",
        max_length=2000,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="Such as https://chat.example.com/hooks/abc. It often contains a token: it is "
        "encrypted, and never displayed again.",
    )
    headers = forms.CharField(
        required=False,
        max_length=20_000,
        widget=WriteOnlyTextarea(attrs={"rows": 3, **HIDDEN}),
        help_text="One per line, such as Authorization: Bearer abc. Encrypted, and never "
        "displayed again.",
    )
    remove_headers = forms.BooleanField(required=False, label="Remove the stored headers")
    secret = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="Only for a site that expects a key in the message: write {{ secret }} where it "
        "goes. Encrypted, and never displayed again.",
    )
    # The site that the person saw: another admin may have changed it since.
    shown_site = forms.CharField(required=False, widget=forms.HiddenInput)
    remove_secret = forms.BooleanField(required=False, label="Remove the stored secret")

    field_order = ["name", "is_enabled", "url", "method", "headers", "remove_headers", "format"]
    field_order += ["body", "secret", "remove_secret", "uses_proxy", "ca_certificate"]

    class Meta:
        model = Contact
        fields = ["name", "is_enabled", "method", "format", "body", "uses_proxy", "ca_certificate"]
        widgets = {
            "body": forms.Textarea(attrs={"rows": 6, "spellcheck": "false"}),
            "ca_certificate": forms.Textarea(attrs={"rows": 4, "spellcheck": "false"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Validation overwrites the instance: remember what is stored, and for which site.
        self.is_stored = self.instance.pk is not None
        self.stored_place = self.instance.place
        self.stored_authority = self.instance.ca_certificate
        self.initial["shown_site"] = self.stored_place
        self.stored = {
            "headers": bool(self.instance.encrypted_headers),
            "secret": bool(self.instance.encrypted_secret),
        }
        for name, has_value in self.stored.items():
            if not has_value:
                del self.fields[f"remove_{name}"]
        if not self.is_stored:
            self.fields["url"].required = True
        names = ", ".join(f"{{{{ {name} }}}}" for name in BODY_VARIABLES)
        self.fields["body"].help_text = (
            f"Replaced in the message: {names}. In JSON, only inside a text between quotes. "
            "Never write a key here: use {{ secret }}."
        )

    def clean_url(self):
        text = self.cleaned_data["url"]
        if not text:
            return None
        try:
            return parse_url(text), text.strip()
        except ValueError:
            raise forms.ValidationError(
                "Enter an address such as https://chat.example.com/hooks/abc, without a username. "
                "Only https:// is accepted: the message and its token would travel in clear text."
            ) from None

    def clean_headers(self):
        text = self.cleaned_data["headers"]
        try:
            parse_headers(text)
        except ValueError as error:
            raise forms.ValidationError(str(error)) from None
        return text

    def clean_ca_certificate(self):
        text = self.cleaned_data["ca_certificate"].strip()
        if "PRIVATE KEY" in text:
            raise forms.ValidationError("This is a private key: paste the certificate only.")
        if text:
            try:
                ssl.create_default_context(cadata=text)
            except (ssl.SSLError, ValueError, TypeError):
                raise forms.ValidationError("This is not a certificate in PEM.") from None
        return text

    def clean(self):
        data = super().clean()
        if "body" in data and "format" in data:
            try:
                check_template(data["body"], data["format"])
            except ValueError as error:
                self.add_error("body", str(error))
        if self.is_stored and data.get("shown_site") != self.stored_place:
            # What is entered here was made for the site that was displayed.
            raise forms.ValidationError(
                "The site of this contact point was changed meanwhile: open this page again."
            )
        url = data.get("url")
        if url:
            is_proxied = data.get("uses_proxy") and has_proxy()
            if why := refusal(url[0].host, url[0].port, is_proxied):
                self.add_error("url", why)
        elif self.is_stored and "uses_proxy" in self.changed_data and not data.get("uses_proxy"):
            host, _, port = self.stored_place.partition(":")
            if why := refusal(host, int(port or 443), None):  # the proxy read this name until now
                self.add_error("uses_proxy", why)
        is_other_site = self.is_stored and url and url[0].place != self.stored_place
        authority = data.get("ca_certificate", "")
        # Whoever holds this authority can answer in the place of the site.
        is_trust_changed = (
            self.is_stored and authority and authority.split() != self.stored_authority.split()
        )
        if is_trust_changed and "url" in data and not url:
            self.add_error("url", "The certificate authority has changed: enter it again.")
        for name, has_value in self.stored.items():
            if data.get(name) and data.get(f"remove_{name}"):
                self.add_error(name, "Enter a new value, or remove the stored one, not both.")
            elif data.get(name) or not has_value or data[f"remove_{name}"]:
                continue
            elif is_other_site:  # a secret made for a site is never sent to another one
                self.add_error(name, "The site has changed: enter it again, or remove it.")
            elif is_trust_changed:
                text = "The certificate authority has changed: enter it again, or remove it."
                self.add_error(name, text)
        has_secret = data.get("secret") or (self.stored["secret"] and not data["remove_secret"])
        if "body" in data and "format" in data and not has_secret:
            if "secret" in variables_of(data["body"], data["format"]):
                self.add_error("secret", "The message uses it: enter it.")
        return data

    @property
    def secret_changes(self):
        """What to write in the audit log: never a value."""
        data = self.cleaned_data
        found = {"address": "set"} if data["url"] else {}
        if self.is_stored and "body" in self.changed_data:
            found["message"] = "changed"  # a person may have written a key in it
        for name in self.stored:
            if data[name]:
                found[name] = "set"
            elif data.get(f"remove_{name}"):
                found[name] = "removed"
        return found

    def save(self):
        data, contact = self.cleaned_data, self.instance
        if data["url"]:
            address, text = data["url"]
            contact.place, contact.encrypted_url = address.place, encrypt(text)
        for name in self.stored:
            if data[name]:
                setattr(contact, f"encrypted_{name}", encrypt(data[name]))
            elif data.get(f"remove_{name}"):
                setattr(contact, f"encrypted_{name}", "")
        return super().save()


class NotificationForm(forms.ModelForm):
    """The fields that the template does not use are left out."""

    scope = forms.ChoiceField(
        label="Servers",
        choices=[("all", "Every server"), ("tags", "Only the servers of the tags below")],
        help_text="Without a limit, whoever reads this contact point reads the names of every "
        "server, even those that they do not see in the application.",
        widget=forms.RadioSelect,
    )
    tags = forms.ModelMultipleChoiceField(
        Tag.objects, required=False, widget=forms.CheckboxSelectMultiple
    )
    ignored = forms.ModelMultipleChoiceField(
        Component.objects,
        required=False,
        label="Software to leave out",
        help_text="It is not told. It stays in the application.",
        widget=forms.SelectMultiple(attrs={"size": 8}),
    )
    at = forms.TimeField(
        label="Time",
        help_text="For every day and every week.",
        widget=forms.TimeInput(attrs={"type": "time"}, format="%H:%M"),
    )
    time_zone = forms.ChoiceField(
        label="Time zone",
        choices=lambda: [(name, name.replace("_", " ")) for name in zones()],
        help_text="It keeps the same local time when the clocks change.",
    )

    field_order = ["name", "is_enabled", "contact", "threshold", "days", "scope", "tags"]
    field_order += ["ignored", "grouping", "frequency", "weekday", "at", "time_zone"]
    field_order += ["title", "text"]

    class Meta:
        model = Notification
        fields = ["name", "is_enabled", "contact", "threshold", "days", "tags", "ignored"]
        fields += ["grouping", "frequency", "weekday", "at", "time_zone", "title", "text"]
        widgets = {"text": forms.Textarea(attrs={"rows": 5, "spellcheck": "false"})}
        help_texts = {
            "weekday": "For every week.",
            "title": "Empty: the ready one.",
            "text": "Empty: the ready one. Replaced in the title and in the text: {{ subject }}, "
            "the software or the CVE; {{ what }}, such as 3 new CVEs; {{ servers }}, such as "
            "5 servers; {{ list }}, one line for each thing; {{ count }}, the number of things.",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        event = self.instance.template
        self.template = TEMPLATES[event]
        self.initial["scope"] = "tags" if self.instance.is_limited else "all"
        choices = [(key, GROUPINGS[key]) for key in self.template.groupings]
        self.fields["grouping"].choices = choices
        unused = {CVE: ["days"], EOL: ["threshold"]}.get(event, ["days", "threshold"])
        if len(choices) == 1:
            unused.append("grouping")
        if event in (LATE, *WITHOUT_SERVER):
            unused.append("ignored")
        if event in WITHOUT_SERVER:  # it concerns no server
            unused += ["scope", "tags"]
        for name in unused:
            del self.fields[name]
        self.fields["title"].widget.attrs["placeholder"] = ready_title(self.instance.grouping)
        self.fields["text"].widget.attrs["placeholder"] = READY_TEXT

    def _checked(self, name):
        text = self.cleaned_data[name].strip()
        try:
            check_text(text, VARIABLES)
        except ValueError as error:
            raise forms.ValidationError(str(error)) from None
        return text

    def clean_title(self):
        return self._checked("title")

    def clean_text(self):
        return self._checked("text")

    def clean(self):
        data = super().clean()
        if data.get("scope") == "all" and data.get("tags"):
            self.add_error("scope", "Tags are chosen: choose to use them, or none of them.")
        if data.get("scope") == "tags" and not data.get("tags"):
            self.add_error("tags", "Choose at least one tag.")
        return data

    def example(self):
        """What a message looks like with what is entered, saved or not."""
        data = self.cleaned_data
        grouping = data.get("grouping") or ALL
        return example(self.instance.template, grouping, data["title"], data["text"])

    def save(self, commit=True):
        self.instance.is_limited = self.cleaned_data.get("scope") == "tags"
        times = {"frequency", "weekday", "at", "time_zone"} & set(self.changed_data)
        if self.instance.pk is None or times:
            self.instance.next_at = next_at(self.instance, timezone.now())
        if self.instance.pk is None:
            return super().save(commit)
        # Only what the form has: the worker writes the other columns at the same time.
        own = {"is_limited", *(["next_at"] if times else [])}
        own |= {field.name for field in Notification._meta.concrete_fields} & set(self.cleaned_data)
        self.instance.save(update_fields=own)
        self._save_m2m()
        return self.instance


class LinkAddressForm(forms.ModelForm):
    class Meta:
        model = LinkAddress
        fields = ["address"]

    def clean_address(self):
        text = self.cleaned_data["address"]
        try:
            return parse_site(text) if text else ""
        except ValueError:
            raise forms.ValidationError(
                "Enter an address such as https://guard.example.com, without a path."
            ) from None


class MessageFilterForm(forms.Form):
    contact = forms.ModelChoiceField(
        Contact.objects, required=False, label="Contact point", empty_label="All contact points"
    )
    state = forms.ChoiceField(
        required=False,
        choices=[
            ("", "All"),
            ("wrong", "Not sent or perhaps received, last 7 days"),
            *Delivery.State.choices,
        ],
    )
