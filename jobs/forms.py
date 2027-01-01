from django import forms
from django.utils import timezone

from inventory.models import Tag

from .models import Job, Schedule
from .schedules import TASKS, next_run
from .times import zones


class JobFilterForm(forms.Form):
    status = forms.ChoiceField(choices=[("", "All"), *Job.Status.choices], required=False)


class ScheduleForm(forms.ModelForm):
    at = forms.TimeField(
        required=False,
        label="Time",
        help_text="For a frequency of one day or more. Empty: counted from the last run.",
        widget=forms.TimeInput(attrs={"type": "time"}, format="%H:%M"),
    )
    time_zone = forms.ChoiceField(
        label="Time zone",
        choices=lambda: [(name, name.replace("_", " ")) for name in zones()],
        help_text="The run keeps the same local time when the clocks change.",
    )
    scope = forms.ChoiceField(
        label="Servers",
        choices=[("all", "Every server"), ("tags", "Only the servers of the tags below")],
        help_text="The suspended and the decommissioned ones are never contacted.",
        widget=forms.RadioSelect,
    )
    tags = forms.ModelMultipleChoiceField(
        Tag.objects, required=False, widget=forms.CheckboxSelectMultiple
    )

    # The tags come after the choice that uses them.
    field_order = ["is_enabled", "hours", "at", "time_zone", "scope", "tags"]

    class Meta:
        model = Schedule
        fields = ["is_enabled", "hours", "at", "time_zone", "tags"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.task = TASKS[self.instance.pk]
        self.fields["hours"] = forms.TypedChoiceField(
            label="Frequency", choices=self.task.choices(), coerce=int
        )
        if self.task.servers is None:
            del self.fields["scope"], self.fields["tags"]
        else:
            self.initial["scope"] = "tags" if self.instance.is_limited else "all"

    def clean_is_enabled(self):
        is_enabled = self.cleaned_data["is_enabled"]
        if is_enabled and (reason := self.task.blocked()):
            raise forms.ValidationError(reason)
        return is_enabled

    def clean(self):
        data = super().clean()
        if data.get("at") and data.get("hours", 24) < 24:
            self.add_error("at", "Leave it empty, or choose a frequency of one day or more.")
        if data.get("scope") == "all" and data.get("tags"):
            self.add_error("scope", "Tags are chosen: choose to use them, or none of them.")
        # Without any tag, nothing is collected: it can still be disabled.
        if data.get("scope") == "tags" and data.get("is_enabled") and not data.get("tags"):
            self.add_error("tags", "Choose at least one tag.")
        if data.get("scope") == "all":
            data["tags"] = Tag.objects.none()
        return data

    def save(self, commit=True):
        is_new = "is_enabled" in self.changed_data
        self.instance.is_limited = self.cleaned_data.get("scope") == "tags"
        self.instance.next_run_at = next_run(self.instance, is_new, timezone.now())
        return super().save(commit)
