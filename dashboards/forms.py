from django import forms
from django.db.models import Exists, OuterRef, Q
from django.db.models.functions import Lower

from accounts.scope import Unlimited
from catalog.models import Component
from collect.models import Installation
from inventory.forms import InServiceForm
from inventory.models import Server, Tag
from scores.rules import LABELS

from .boards import SINCE
from .rules import SEVERITIES, STATES
from .services import UNCHECKED

PRIORITIES = [("none" if level is None else str(level), label) for level, label in LABELS.items()]


def visible_components():
    """A person who does not see every server only knows the software of theirs."""
    installed = Installation.objects.filter(component=OuterRef("pk"))
    return Component.objects.filter(Q(Unlimited()) | Exists(installed)).order_by(Lower("name"))


def version_field():
    return forms.CharField(
        required=False,
        max_length=256,  # "=" and the longest version
        help_text="8.4 selects every 8.4.x, and =8.4 only 8.4.",
        widget=forms.TextInput(attrs={"list": "versions", "autocomplete": "off"}),
    )


class FleetForm(InServiceForm):
    """A list about every server. The decommissioned ones are only displayed alone (INV-10)."""

    decommissioned_query = "decommissioned=yes"
    decommissioned = forms.ChoiceField(
        required=False,
        label="Decommissioned servers",
        choices=[("", "Not displayed"), ("yes", "Only these")],
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["decommissioned"] = self.fields.pop("decommissioned")


class ServerField(forms.ModelChoiceField):
    """Every server: the page of a decommissioned one can be chosen, and its name says it."""

    def __init__(self, empty_label):
        rows = Server.objects.order_by(Lower("name"))
        super().__init__(rows, required=False, empty_label=empty_label)

    def label_from_instance(self, server):
        return server.label


class VersionFilterForm(FleetForm):
    q = forms.CharField(required=False, label="Component")
    state = forms.ChoiceField(
        required=False,
        label="End of life",
        choices=[("", "All"), *((key, state.value) for key, state in STATES.items())],
    )
    cves = forms.ChoiceField(
        required=False,
        label="CVEs",
        choices=[("", "All"), *PRIORITIES, (UNCHECKED, "Not checked, or not completely")],
    )
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")


class CveFilterForm(FleetForm):
    q = forms.CharField(required=False, label="CVE", max_length=30)
    priority = forms.ChoiceField(required=False, choices=[("", "All"), *PRIORITIES])
    severity = forms.ChoiceField(
        required=False,
        label="Severity (CVSS)",
        choices=[
            ("", "All"),
            *((key, label) for key, (label, _) in SEVERITIES.items()),
            ("unknown", "Not known"),
        ],
    )
    exploited = forms.ChoiceField(
        required=False, choices=[("", "All"), ("yes", "Known to be exploited")]
    )
    counted = forms.ChoiceField(
        required=False,
        label="Counted",
        choices=[("", "In the numbers"), ("apart", "Apart, for a kernel without a known package")],
    )
    component = forms.ModelChoiceField(
        visible_components(), required=False, empty_label="All components"
    )
    version = version_field()
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")
    since = forms.ChoiceField(
        required=False,
        label="First seen",
        choices=[("", "All"), ("24h", "In the last 24 hours")],
    )


INSTALLED = [("installed", "Installed"), ("removed", "No longer installed")]


class ServerForm(forms.Form):
    """One server: the page displays nothing before the choice."""

    shows_nothing = ("server",)  # see config/filters.py

    server = ServerField("Choose a server")


class ServerBoardForm(ServerForm):
    q = forms.CharField(required=False, label="Component")


class PinFilterForm(FleetForm):
    server = ServerField("All servers")
    q = forms.CharField(required=False, label="Package")


class HistoryForm(ServerBoardForm):
    days = forms.TypedChoiceField(
        required=False,
        label="Period",
        coerce=int,
        empty_value=90,
        choices=[(90, "90 days"), (30, "30 days"), (365, "1 year")],
    )


class ChangeFilterForm(FleetForm):
    days = forms.TypedChoiceField(
        required=False,
        label="Period",
        coerce=int,
        empty_value=1,
        choices=[(1, "24 hours"), (7, "7 days"), (30, "30 days")],
    )
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")


class EolFilterForm(FleetForm):
    component = forms.ModelChoiceField(
        visible_components(), required=False, empty_label="All components"
    )
    version = version_field()
    state = forms.ChoiceField(
        required=False,
        label="End of life",
        choices=[("", "All"), *((key, state.value) for key, state in STATES.items())],
    )
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")


class PlaceFilterForm(FleetForm):
    component = forms.ModelChoiceField(
        visible_components(), required=False, empty_label="All components"
    )
    version = version_field()
    status = forms.ChoiceField(required=False, choices=INSTALLED)
    since = forms.ChoiceField(
        required=False,
        label="Detected",
        help_text="Or removed, for what is no longer installed.",
        choices=[("", "Any time"), *((key, label) for key, (label, _) in SINCE.items())],
    )
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")


class CalendarFilterForm(FleetForm):
    months = forms.TypedChoiceField(
        required=False,
        label="Period",
        coerce=int,
        empty_value=6,
        choices=[(6, "6 months"), (12, "1 year"), (24, "2 years"), (0, "All")],
    )
    ended = forms.ChoiceField(
        required=False,
        label="Already at end of life",
        choices=[("", "Hidden"), ("yes", "Displayed")],
    )
    q = forms.CharField(required=False, label="Component")
    tag = forms.ModelChoiceField(Tag.objects, required=False, empty_label="All tags")
