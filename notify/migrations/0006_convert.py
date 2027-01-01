from django.db import migrations

# Of the former events: the installations, the removals and the updates were told together.
TEMPLATES = {
    "cve": ["cve"],
    "eol": ["eol"],
    "change": ["installed", "removed", "updated"],
    "late": ["late"],
    "waiting": ["waiting"],
    "data": ["data"],
}
LABELS = {
    "installed": "software installed",
    "removed": "software removed",
    "updated": "software updated",
    "cve": "new CVEs",
    "eol": "end of life",
    "late": "servers not collected",
    "waiting": "decisions to make",
    "data": "old data",
}
NAME_LENGTH = 100
DAYS = 184  # the 6 months of the former event


def convert(apps, schema_editor):
    """Each webhook becomes a contact point, with one notification for each thing that it told.

    What it already told follows, and so does the time of the last look: nothing is told twice,
    and what is new since then is told.
    """
    Contact = apps.get_model("notify", "Contact")
    Notification = apps.get_model("notify", "Notification")
    Known = apps.get_model("notify", "Known")
    watch = apps.get_model("notify", "Watch").objects.first()
    names = set()
    for contact in Contact.objects.order_by("pk"):
        for event in contact.events:
            for template in TEMPLATES[event]:
                notification = Notification.objects.create(
                    name=_name(contact.name, LABELS[template], names),
                    contact=contact,
                    template=template,
                    threshold=contact.threshold,
                    days=DAYS,
                    is_limited=contact.is_limited,
                    looked_at=watch and watch.succeeded_at,
                )
                notification.tags.set(contact.tags.all())
                notification.ignored.set(contact.ignored.all())
                rows = Known.objects.filter(webhook=contact, event=event)
                Known.objects.bulk_create(
                    [
                        Known(
                            webhook=contact,
                            event=template,
                            notification=notification,
                            key=row.key,
                            servers=row.servers,
                            level=row.level,
                            told_at=row.told_at,
                        )
                        for row in rows.filter(notification=None).iterator()
                    ],
                    batch_size=1000,
                )
    Known.objects.filter(notification=None).delete()


def _name(contact, label, names):
    number = 1
    while True:
        end = f": {label}" + (f" ({number})" if number > 1 else "")
        name = contact[: NAME_LENGTH - len(end)] + end
        if name.lower() not in names:
            names.add(name.lower())
            return name
        number += 1


class Migration(migrations.Migration):
    dependencies = [("notify", "0005_notification")]

    # Nothing is converted back: the way back is the backup made before the update.
    operations = [migrations.RunPython(convert, migrations.RunPython.noop)]
