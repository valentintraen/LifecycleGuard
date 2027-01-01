"""Save or delete an object together with its audit entry.

The model provides `audit_fields()`: the values to log, without any secret.
"""

from django.db import transaction

from accounts.roles import changed_fields

from .log import record

# Functions of other applications: find(object) returns [(action, details)] for what disappears
# with an object and needs an entry of its own.
DELETED_TOO = []


def _filled_fields(obj):
    return {name: value for name, value in obj.audit_fields().items() if value not in ("", False)}


@transaction.atomic
def save_form(author, form, extra=None, after=None):
    """`extra` describes changes that must be logged without their value, such as a secret.

    `after` receives the saved object: what it changes is in the same entry.
    """
    model, pk = type(form.instance), form.instance.pk
    before = model.objects.select_for_update().get(pk=pk).audit_fields() if pk else None
    obj = form.save()
    if after:
        after(obj)
    if before is None:
        action, details = "created", _filled_fields(obj)
    else:
        action, details = "updated", changed_fields(before, obj.audit_fields())
    details |= extra or {}
    if before is None or details:
        record(author, f"{obj._meta.verbose_name} {action}", obj, details)
    return obj


@transaction.atomic
def delete(author, obj, extra=None):
    """`extra` describes what the deletion changes elsewhere."""
    # Nothing can be linked to it any more: `DELETED_TOO` sees everything that disappears.
    type(obj)._default_manager.select_for_update().filter(pk=obj.pk).first()
    details = _filled_fields(obj) | (extra or {})
    record(author, f"{obj._meta.verbose_name} deleted", obj, details)
    for find in DELETED_TOO:
        for action, details in find(obj):
            record(author, action, obj, details)
    obj.delete()
