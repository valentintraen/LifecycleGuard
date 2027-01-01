from django import forms

from config.crypto import encrypt

from .models import OutboundProxy
from .rules import parse_proxy_address


class OutboundProxyForm(forms.ModelForm):
    password = forms.CharField(
        required=False,
        strip=False,
        max_length=200,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        help_text="With an http:// address, it travels in clear text to the proxy. To be entered "
        "again if the address or the username changes.",
    )

    class Meta:
        model = OutboundProxy
        fields = ["address", "username"]
        widgets = {
            "address": forms.TextInput(attrs={"autocomplete": "off"}),
            "username": forms.TextInput(attrs={"autocomplete": "off"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Validation overwrites the instance: remember which proxy the stored password is for.
        self.stored = (self.instance.address, self.instance.username)
        self.has_stored_password = bool(self.instance.encrypted_password)

    def clean_address(self):
        address = self.cleaned_data["address"]
        if not address:
            return ""
        try:
            return parse_proxy_address(address)
        except ValueError:
            raise forms.ValidationError(
                "Enter an address such as http://proxy.example.com:3128, without the username. "
                "Other types of proxy, such as https://, are not supported."
            ) from None

    def clean_username(self):
        username = self.cleaned_data["username"]
        if ":" in username or not username.isprintable():
            raise forms.ValidationError("This username cannot contain a colon.")
        return username

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        address, username, password = data["address"], data["username"], data["password"]
        if (username or password) and not address:
            self.add_error("address", "Enter the address of the proxy.")
        elif password and not username:
            self.add_error("username", "Enter the username that goes with this password.")
        elif username and not password and not self._keeps_password(address, username):
            # Never sent to another proxy, nor for another user.
            message = "This field is required."
            if self.has_stored_password:
                message = "Enter the password again: the address or the username has changed."
            self.add_error("password", message)
        return data

    def _keeps_password(self, address, username):
        return self.has_stored_password and (address, username) == self.stored

    @property
    def secret_changes(self):
        """What to write in the audit log about the password: never its value."""
        if self.cleaned_data["password"]:
            return {"password": "set"}
        if self.has_stored_password and not self.cleaned_data["username"]:
            return {"password": "removed"}
        return {}

    def save(self, commit=True):
        if password := self.cleaned_data["password"]:
            self.instance.encrypted_password = encrypt(password)
        elif not self.cleaned_data["username"]:
            self.instance.encrypted_password = ""
        return super().save(commit)
