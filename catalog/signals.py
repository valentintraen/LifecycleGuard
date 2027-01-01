"""When the way to detect a component changes, by a person or by a file of the catalog."""

from django.db.models import Q
from django.db.models.signals import post_delete, post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone

from .models import Component, Detector


def _changed(component_pk):
    """The components that it hides are not detected in the same way either."""
    rows = Component.objects.filter(Q(pk=component_pk) | Q(ignored_if_present=component_pk))
    rows.update(detection_changed_at=timezone.now())


@receiver([post_save, post_delete], sender=Detector)
def detector_changed(instance, **_):
    _changed(instance.component_id)


@receiver(pre_save, sender=Component)
def component_changed(instance, **_):
    names = ("is_active", "ignored_if_present_id")
    former = Component.objects.filter(pk=instance.pk).values_list(*names).first()
    if former and former != tuple(getattr(instance, name) for name in names):
        instance.detection_changed_at = timezone.now()
        Component.objects.filter(ignored_if_present=instance.pk).update(
            detection_changed_at=instance.detection_changed_at
        )


@receiver(pre_delete, sender=Component)
def component_deleted(instance, **_):
    _changed(instance.pk)
