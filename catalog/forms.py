from django import forms
from django.forms.utils import ErrorDict, ErrorList

from inventory.models import Server, in_service

from .inclusions import inclusion_text, parse_inclusion, product_of
from .models import Component, Detector

DetectorFormSet = forms.inlineformset_factory(
    Component,
    Detector,
    fields=["type", "target", "pattern", "container_command"],
    extra=0,
    min_num=1,
    validate_min=True,
    max_num=20,
    validate_max=True,
    can_delete_extra=False,
)


class ComponentForm(forms.ModelForm):
    """A component and its detectors, validated and saved together."""

    contains = forms.CharField(
        required=False,
        label="Contains code of",
        widget=forms.Textarea(attrs={"rows": 3}),
        max_length=2000,
        help_text="Optional, one per line: another component, or `vendor / product` as in the CVE "
        "products. Their CVEs are then to review for this one. To keep only those about the code "
        "that is used, add words: `mysql_server: InnoDB, C API`. The libraries and the code that a "
        "software contains are never detected.",
    )

    class Meta:
        model = Component
        fields = ["name", "is_active", "ignored_if_present"]

    def __init__(self, data=None, *, instance=None, suggested=None):
        super().__init__(data, instance=instance)
        self.initial["contains"] = "\n".join(map(inclusion_text, self.instance.includes))
        suggested, first = suggested or {}, None
        if data is None and suggested:
            self.initial["name"] = suggested.get("name", "")
            first = [suggested["detector"]] if suggested.get("detector") else None
        self.detectors = DetectorFormSet(
            data, instance=self.instance, prefix="detectors", initial=first
        )

    def is_valid(self):
        # Both are always checked, to display every error at once.
        return all([super().is_valid(), self.detectors.is_valid()])

    def clean_contains(self):
        found, errors = [], []
        for line in filter(str.strip, self.cleaned_data["contains"].splitlines()):
            try:
                row = parse_inclusion(line)
            except ValueError as error:
                errors.append(str(error))
                continue
            if not product_of(row[0]):
                others = Component.objects.exclude(pk=self.instance.pk)
                other = others.filter(name__iexact=row[0]).first()
                if other is None:
                    errors.append(f"{row[0]}: no other component has this name")
                    continue
                row[0] = other.name
            found.append(row)
        if errors:
            raise forms.ValidationError(errors)
        return found

    def with_another_detector(self):
        """The same form with one more empty detector, and without any error message."""
        data = self.data.copy()
        field = "detectors-TOTAL_FORMS"
        total = data.get(field, "")
        data[field] = min(int(total) + 1, 20) if total.isdecimal() else 1
        form = ComponentForm(data, instance=self.instance)
        form._errors = ErrorDict()
        form.detectors._errors, form.detectors._non_form_errors = [], ErrorList()
        for detector in form.detectors.forms:
            detector._errors, detector.cleaned_data = ErrorDict(), {}
        return form

    def save(self, commit=True):
        if self.cleaned_data["contains"] != self.instance.includes:
            self.instance.includes = self.cleaned_data["contains"]
            self.instance.includes_by_hand = True
        component = super().save(commit)
        self.detectors.save(commit)
        return component

    def entered_detectors(self):
        """Detectors as typed in a valid formset, saved or not."""
        kept = [form for form in self.detectors.forms if form.cleaned_data.get("target")]
        return [form.instance for form in kept if not form.cleaned_data.get("DELETE")]


class TrialForm(forms.Form):
    server = forms.ModelChoiceField(
        in_service(Server.objects).filter(is_suspended=False), help_text="Nothing is saved."
    )
