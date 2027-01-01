"""The names of the old format `cpe:/` were not read: these CVEs are listed again by the worker."""

from django.db import migrations
from django.db.models import Exists, OuterRef

OLD = '$.affected[*].cpes[*] ? (!(@ starts with "cpe:2.3:"))'


def list_again(apps, schema_editor):
    rows = apps.get_model("nvd", "Vulnerability").objects.filter(cve=OuterRef("cve"))
    rows = rows.extra(where=["content @? %s::jsonpath"], params=[OLD])  # noqa: S610
    # Those that are unreadable keep the names that they had: they are to review for every component.
    listed = apps.get_model("matching", "Listing").objects.filter(is_unreadable=False)
    if listed.filter(Exists(rows)).delete()[0]:
        apps.get_model("matching", "Index").objects.update(is_complete=False)


class Migration(migrations.Migration):
    dependencies = [
        ("matching", "0004_automatic_products"),
        ("nvd", "0004_read_unreadable_again"),
    ]

    operations = [migrations.RunPython(list_again, migrations.RunPython.noop)]
