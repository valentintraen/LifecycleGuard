from django import forms

from .models import Suggestion


class SuggestionFilterForm(forms.Form):
    q = forms.CharField(required=False, label="Name", max_length=100)
    kind = forms.ChoiceField(required=False, choices=[("", "All"), *Suggestion.Kind.choices])
    state = forms.ChoiceField(
        required=False, choices=[("", "To decide"), ("ignored", "Ignored")], label="Decision"
    )
