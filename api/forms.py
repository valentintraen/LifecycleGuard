import re
from datetime import timedelta

from django import forms
from django.utils import timezone

from .models import Token

MAX_DAYS = 731


class TokenForm(forms.ModelForm):
    class Meta:
        model = Token
        fields = ["name", "role", "expires_on", "tags"]
        widgets = {
            "tags": forms.CheckboxSelectMultiple,
            "expires_on": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.initial.setdefault("expires_on", timezone.now().date() + timedelta(days=365))

    def clean(self):
        fields = super().clean()
        if fields.get("role") == Token.SUPERVISION and fields.get("tags"):
            self.add_error("tags", "A supervision token sees no server: choose no tag.")
        return fields

    def clean_expires_on(self):
        day, today = self.cleaned_data["expires_on"], timezone.now().date()
        if not today <= day <= today + timedelta(days=MAX_DAYS):
            raise forms.ValidationError("Choose a day between today and two years from now.")
        return day


class TokenTagsForm(forms.ModelForm):
    """The rights and the last day never change: a new token is made for that."""

    class Meta:
        model = Token
        fields = ["tags"]
        widgets = {"tags": forms.CheckboxSelectMultiple}


# `1.0`, or `=` and any text. Neither `v1.0` nor `1.0.x`: see dashboards.rules.is_version.
# Neither a joker, nor a list, nor another operator: they would never match.
VERSION = re.compile(r"=[ ]*[^\s=*,|<>][^=*,|<>]*|(?!.*\.[xX](\.|$))\d[^\s=*,|<>^()\[\]]*")


class SearchForm(forms.Form):
    """The filters of the search by software. A wrong one is refused, never ignored."""

    q = forms.CharField(required=False, label="Name", max_length=200)
    version = forms.CharField(required=False, max_length=256)
    decommissioned = forms.ChoiceField(required=False, choices=[("", ""), ("yes", "")])

    def clean_version(self):
        version = self.cleaned_data["version"]
        # Nothing would match, and an empty list would look like "nobody has it".
        if version and not VERSION.fullmatch(version):
            raise forms.ValidationError("Enter a version.")
        return version
