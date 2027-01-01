from django import forms

from .backups import blocked
from .folders import check_folder
from .models import BackupSettings


class BackupSettingsForm(forms.ModelForm):
    class Meta:
        model = BackupSettings
        fields = ["folder", "keep", "days"]
        widgets = {"folder": forms.TextInput(attrs={"autocomplete": "off", "spellcheck": "false"})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if blocked():
            del self.fields["folder"], self.fields["keep"]

    def clean_folder(self):
        try:
            return check_folder(self.cleaned_data["folder"])
        except ValueError:
            raise forms.ValidationError(
                "Enter a folder inside the one of the machine, such as daily or guard/daily: "
                "letters, digits, dots, - and _ only, and 3 levels at most."
            ) from None
