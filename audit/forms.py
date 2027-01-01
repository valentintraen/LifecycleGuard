from datetime import timedelta

from django import forms
from django.utils import timezone

from .models import Retention

FORMATS = [("csv", "CSV"), ("json", "JSON")]


def _date():
    return forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")


class DownloadForm(forms.Form):
    start = forms.DateField(label="First day (UTC)", widget=_date())
    end = forms.DateField(label="Last day (UTC)", widget=_date())
    format = forms.ChoiceField(
        label="Format",
        choices=FORMATS,
        help_text="CSV for a spreadsheet, JSON for another tool.",
    )

    @staticmethod
    def first_values():
        today = timezone.now().date()
        return {"start": today - timedelta(days=30), "end": today}

    def clean(self):
        data = super().clean()
        if data.get("start") and data.get("end") and data["start"] > data["end"]:
            self.add_error("end", "The last day is before the first one.")
        return data


class RetentionForm(forms.ModelForm):
    class Meta:
        model = Retention
        fields = ["days"]
