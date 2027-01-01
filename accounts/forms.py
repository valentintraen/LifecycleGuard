from django import forms
from django.contrib.auth.forms import (
    AuthenticationForm,
    BaseUserCreationForm,
    PasswordChangeForm,
)

from .models import User


class LoginForm(AuthenticationForm):
    # One message for every refusal: it must not reveal which accounts exist or are locked.
    error_messages = {
        "invalid_login": "Login refused. Check the username and password. After five failures, "
        "an account is locked for 15 minutes.",
        "inactive": "Login refused.",
    }


class UserCreateForm(BaseUserCreationForm):
    class Meta:
        model = User
        fields = ["username", "role", "tags"]
        widgets = {"tags": forms.CheckboxSelectMultiple}


class UserEditForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ["role", "is_active", "tags"]
        widgets = {"tags": forms.CheckboxSelectMultiple}


class OwnPasswordForm(PasswordChangeForm):
    def clean(self):
        cleaned = super().clean()
        new = cleaned.get("new_password1")
        if new and new == cleaned.get("old_password"):
            self.add_error("new_password1", "Choose a password different from the current one.")
        return cleaned
