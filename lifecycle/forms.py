import re

from django import forms

from .models import ManualDate, Product, ProductMatch


class MatchForm(forms.Form):
    PRODUCT, NONE, AUTOMATIC = "product", "none", "automatic"

    decision = forms.ChoiceField(
        widget=forms.RadioSelect,
        choices=[
            (PRODUCT, "Use the dates of the product below"),
            (NONE, "No product applies"),
            (AUTOMATIC, "Choose automatically, when there is no doubt"),
        ],
    )
    product = forms.ModelChoiceField(Product.objects, required=False)
    basis = forms.ChoiceField(
        required=False,
        label="Date that counts",
        choices=ProductMatch.Basis,
        help_text="For Debian: Debian LTS, Debian Security Support, then ELTS.",
    )

    def clean(self):
        data = super().clean()
        product, basis = data.get("product"), data.get("basis") or ProductMatch.Basis.EOL
        if product and basis != ProductMatch.Basis.EOL and basis not in product.labels:
            self.add_error("basis", f"No such date is published for {product}.")
        if data.get("decision") == self.PRODUCT and not data.get("product"):
            self.add_error("product", "Choose a product.")
        return data


class ShowForm(forms.Form):
    show = forms.ChoiceField(
        required=False,
        label="Show",
        choices=[
            ("", "All"),
            ("waiting", "Installed, to decide"),
            ("suggested", "To confirm"),
            ("undecided", "Without suggestion"),
            ("chosen", "Decided"),
            ("manual", "Decided by a person"),
        ],
    )


class ManualDateForm(forms.ModelForm):
    class Meta:
        model = ManualDate
        fields = ["version", "release_date", "eol_date", "origin"]
        labels = {
            "version": "Version",
            "release_date": "Released",
            "eol_date": "End of life",
            "origin": "Where these dates come from",
        }
        help_texts = {
            "version": "Such as 3.11, which also applies to 3.11.2 but not to 3.1.",
            "eol_date": "Without it, the state of this version stays unknown.",
            "origin": "The address of the page of the publisher, or a text.",
        }
        widgets = {
            name: forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d")
            for name in ("release_date", "eol_date")
        }

    def clean_version(self):
        version = self.cleaned_data["version"]
        if not re.fullmatch(r"\d[\w.+-]*", version, re.ASCII):
            raise forms.ValidationError("A version starts with a number, such as 3.11.")
        return version

    def clean_origin(self):
        """Everyone reads it, and it is in the audit log."""
        origin = self.cleaned_data["origin"]
        if re.search(r"://[^/?#]*@", origin):
            raise forms.ValidationError("No name and no password in an address.")
        return origin

    def clean(self):
        data = super().clean()
        start, end = data.get("release_date"), data.get("eol_date")
        if start and end and end < start:
            self.add_error("eol_date", "It is before the day when this version was released.")
        return data
