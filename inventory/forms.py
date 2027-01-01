import re

from django import forms
from django.db.models.functions import Lower
from django.utils.html import format_html

from config.crypto import encrypt

from . import services
from .models import Server, ServerTag, SSHProfile, Tag
from .rules import parse_server_lines


class WriteOnlyTextarea(forms.Textarea):
    """Like a password field: a submitted value is never sent back to the browser."""

    def get_context(self, name, value, attrs):
        return super().get_context(name, None, attrs)


def _check_expressions(names):
    if failing := services.failing_tags(names):
        raise forms.ValidationError(
            f"Not saved: the expression of these tags cannot be evaluated: {', '.join(failing)}. "
            "Correct them first."
        )


class ServerForm(forms.ModelForm):
    class Meta:
        model = Server
        fields = ["name", "address", "port", "profile", "tags", "notes", "is_suspended"]
        widgets = {
            "tags": forms.CheckboxSelectMultiple,
            "notes": forms.Textarea(attrs={"rows": 4}),
        }

    OPTIONAL = ["tags", "notes", "is_suspended"]

    def clean_name(self):
        name = self.cleaned_data["name"]
        _check_expressions([name])
        return name

    def __init__(self, *args, is_collected=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_collected = is_collected
        if self.instance.pk:
            links = ServerTag.objects.filter(server=self.instance).select_related("tag")
            self.initial["tags"] = [link.tag for link in links if link.by_person]
            if given := sorted(link.tag.name for link in links if link.by_name):
                # Django displays this text as HTML, and a person chose these names.
                self.fields["tags"].help_text = format_html(
                    "Given by the name: {}.", ", ".join(given)
                )
        if self.instance.pk is None:
            profiles = list(SSHProfile.objects.all()[:2])
            if len(profiles) == 1:
                self.initial.setdefault("profile", profiles[0].pk)

    def clean(self):
        data = super().clean()
        if self.is_collected:
            if "profile" in data and not data["profile"]:
                self.add_error("profile", "Choose a profile to collect, or only save the server.")
            if self.instance.decommissioned_at:
                self.add_error(None, "A decommissioned server is not contacted: only save it.")
            if data.get("is_suspended"):
                self.add_error(
                    "is_suspended", "A suspended server is not contacted: only save the server."
                )
        return data

    def required_fields(self):
        return [field for field in self if field.name not in self.OPTIONAL]

    def optional_fields(self):
        return [self[name] for name in self.OPTIONAL]

    def shows_options(self):
        """Unfold the optional fields when one of them says something: only a value can be wrong."""
        has_given_tags = bool(self.fields["tags"].help_text)
        return has_given_tags or any(field.value() for field in self.optional_fields())

    def find_same(self):
        """The server that this form already created, if it was sent twice."""
        if set(self.errors) != {"__all__"}:  # the constraint on the name, with valid fields
            return None
        data = self.cleaned_data
        same = Server.objects.filter(
            address=data["address"], port=data["port"], profile=data["profile"]
        )
        return same.filter(name__iexact=data["name"]).first()

    def save(self, commit=True):
        server = super().save(commit=False)
        if server.pk is None:
            return super().save(commit)
        # Write only what the form edits: a connection test may be saving its result meanwhile.
        fields = [name for name in self.Meta.fields if name != "tags"]
        if {"address", "port"} & set(self.changed_data):
            fields += server.forget_connection()
        server.save(update_fields=fields)
        self.save_m2m()
        return server

    def _save_m2m(self):
        services.give_tags(self.instance, self.cleaned_data["tags"])


class BulkForm(forms.Form):
    servers = forms.CharField(
        widget=forms.Textarea(attrs={"rows": 12, "spellcheck": "false"}),
        help_text="One server per line: name, address, port. The port is optional (22). "
        "Example: web-1, 192.0.2.10, 2222",
    )
    profile = forms.ModelChoiceField(SSHProfile.objects, required=False, label="SSH profile")
    tags = forms.ModelMultipleChoiceField(
        Tag.objects, required=False, widget=forms.CheckboxSelectMultiple
    )

    def clean_servers(self):
        lines, errors = parse_server_lines(self.cleaned_data["servers"])
        names = [line.name.lower() for line in lines]
        existing = set(
            Server.objects.annotate(key=Lower("name"))
            .filter(key__in=names)
            .values_list("key", flat=True)
        )
        errors += [
            f"Line {line.number}: a server with that name already exists."
            for line in lines
            if line.name.lower() in existing
        ]
        if errors:
            raise forms.ValidationError(errors)
        _check_expressions([line.name for line in lines])
        return lines


class InServiceForm(forms.Form):
    """The filters of a list that says how many decommissioned servers it does not display."""

    decommissioned_query = ""  # what displays them, in the address of the page

    @property
    def left_out(self):
        name, _, value = self.decommissioned_query.partition("=")
        server = self.cleaned_data.get("server")
        if self.cleaned_data.get(name) == value or (server and server.decommissioned_at):
            return 0
        return Server.objects.exclude(decommissioned_at=None).count()


class ServerFilterForm(InServiceForm):
    decommissioned_query = "status=decommissioned"

    q = forms.CharField(required=False, label="Name or address")
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")
    status = forms.ChoiceField(
        required=False,
        choices=[
            ("", "In service"),
            ("active", "Active"),
            ("suspended", "Suspended"),
            ("decommissioned", "Decommissioned"),
        ],
    )
    state = forms.ChoiceField(
        required=False,
        label="End of life",
        choices=[
            ("", "All"),
            ("ended", "End of life"),
            ("ending", "Ending soon"),
            ("unknown", "Unknown"),
            ("supported", "Supported"),
            ("partly", "Something is unknown"),
        ],
    )
    seen = forms.ChoiceField(
        required=False,
        label="Last collection",
        choices=[("", "All"), ("late", "More than 3 days ago, or never")],
    )


class TagForm(forms.ModelForm):
    class Meta:
        model = Tag
        fields = ["name", "color", "expression"]
        widgets = {
            "color": forms.RadioSelect,
            "expression": forms.TextInput(attrs={"spellcheck": "false", "autocomplete": "off"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.preview = None
        if self.instance.pk is None:
            self.initial["color"] = services.next_color()

    def clean_expression(self):
        """Evaluated before it is saved: what it would change is displayed."""
        expression = self.cleaned_data["expression"]
        if re.search(r"\\\d", expression):  # the only kind that can last, for some names only
            raise forms.ValidationError("References such as \\1 are not accepted.")
        if "expression" in self.changed_data:
            try:
                self.preview = services.preview(self.instance, expression)
            except services.WrongExpression:
                raise forms.ValidationError(
                    "This expression is not valid, or takes too much time."
                ) from None
        return expression

    @property
    def is_checked(self):
        """A person saw the servers that this very expression selects."""
        return self.preview is None or self.data.get("checked") == self.cleaned_data["expression"]


class SSHProfileForm(forms.ModelForm):
    private_key = forms.CharField(
        required=False,
        widget=WriteOnlyTextarea(attrs={"rows": 6, "autocomplete": "off", "spellcheck": "false"}),
        help_text="For private key authentication. Paste the whole file.",
    )
    passphrase = forms.CharField(
        required=False,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="Only if the private key is protected by one.",
    )
    password = forms.CharField(
        required=False,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="For password authentication.",
    )

    class Meta:
        model = SSHProfile
        fields = ["name", "username", "auth_type", "docker_uses_sudo"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Validation overwrites the instance: remember what is stored.
        self.stored_auth = self.instance.auth_type if self.instance.pk else None

    def clean_private_key(self):
        key = self.cleaned_data["private_key"].replace("\r\n", "\n")
        if key and not (key.startswith("-----BEGIN ") and "PRIVATE KEY-----" in key):
            raise forms.ValidationError("This is not a private key.")
        return key and key + "\n"

    def clean(self):
        data = super().clean()
        required, unused = "private_key", ["password"]
        if data.get("auth_type") == SSHProfile.Auth.PASSWORD:
            required, unused = "password", ["private_key", "passphrase"]
        for name in unused:
            if data.get(name):
                self.add_error(name, "Not used with this type of authentication.")
        # Left empty, a secret is kept, unless it was stored for the other type.
        is_missing = not data.get(required) and required not in self.errors
        if is_missing and self.stored_auth != data.get("auth_type"):
            self.add_error(required, "This field is required.")
        return data

    @property
    def secret_changes(self):
        """What to write in the audit log about secrets: never their value."""
        names = ["private_key", "passphrase", "password"]
        return {name: "set" for name in names if self.cleaned_data[name]}

    def save(self, commit=True):
        data, profile = self.cleaned_data, self.instance
        secret = data["private_key"] or data["password"]
        if secret:
            # A passphrase belongs to one key: it is never kept for another.
            profile.encrypted_secret = encrypt(secret)
            profile.encrypted_passphrase = ""
        if data["passphrase"]:
            profile.encrypted_passphrase = encrypt(data["passphrase"])
        return super().save(commit)
