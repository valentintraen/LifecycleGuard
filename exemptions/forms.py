from django import forms


class ReasonForm(forms.Form):
    reason = forms.CharField(
        min_length=10,
        max_length=500,
        widget=forms.Textarea(attrs={"rows": 4}),
        help_text="10 to 500 characters. Every user can read it, and it stays in the audit log: "
        "never write a password or another secret in it.",
    )
