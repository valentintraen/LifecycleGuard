from django import forms

from .choices import names_from

MAX_PRODUCTS = 50


class DecisionForm(forms.Form):
    PRODUCTS, NONE, AUTOMATIC = "products", "none", "automatic"

    decision = forms.ChoiceField(
        widget=forms.RadioSelect,
        choices=[
            (PRODUCTS, "Use the CVEs of the products selected below"),
            (NONE, "No product applies"),
            (AUTOMATIC, "Choose automatically, and forget what was decided here"),
        ],
    )
    names = None

    def __init__(self, *args, saved=(), **kwargs):
        """`saved`: {(vendor, product)} of the current decision, whose boxes come back checked."""
        super().__init__(*args, **kwargs)
        self.saved = set(saved)

    def clean(self):
        data = super().clean()
        if data.get("decision") in (self.AUTOMATIC, self.NONE):
            selected = names_from(self.data.getlist("product")[: MAX_PRODUCTS + 1])
            if selected is None or selected - self.saved:
                raise forms.ValidationError(
                    "Products are selected: use their CVEs, or clear their boxes."
                )
        if data.get("decision") == self.AUTOMATIC:
            return data
        self.names = set()
        if data.get("decision") == self.PRODUCTS:
            values = self.data.getlist("product")[: MAX_PRODUCTS + 1]
            self.names = names_from(values[:MAX_PRODUCTS])
            if self.names is None:
                raise forms.ValidationError("A selected product is not known: select it again.")
            if not self.names:
                raise forms.ValidationError("Select at least one product.")
            if len(values) > MAX_PRODUCTS:
                raise forms.ValidationError(f"Select at most {MAX_PRODUCTS} products.")
        return data


class SearchForm(forms.Form):
    shows_nothing = ("q",)  # see config/filters.py

    q = forms.CharField(
        required=False,
        max_length=100,
        label="Search another product",
        help_text="Words of the vendor or of the product. Save your selection first.",
    )
