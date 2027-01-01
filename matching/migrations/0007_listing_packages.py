"""The names of the packages were not read: these CVEs are listed again by the worker."""

import django.contrib.postgres.fields
import django.contrib.postgres.indexes
from django.db import migrations, models
from django.db.models import Exists, OuterRef

NAMED = '$.affected[*].packageName ? (@ != "")'


def list_again(apps, schema_editor):
    rows = apps.get_model("nvd", "Vulnerability").objects.filter(cve=OuterRef("cve"))
    rows = rows.extra(where=["content @? %s::jsonpath"], params=[NAMED])  # noqa: S610
    # Those that are unreadable keep the names that they had: they are to review for every component.
    listed = apps.get_model("matching", "Listing").objects.filter(is_unreadable=False)
    if listed.filter(Exists(rows)).delete()[0]:
        apps.get_model("matching", "Index").objects.update(is_complete=False)


class Migration(migrations.Migration):
    dependencies = [("matching", "0006_failure")]

    operations = [
        migrations.AddField(
            model_name="listing",
            name="packages",
            field=django.contrib.postgres.fields.ArrayField(
                base_field=models.CharField(max_length=200), default=list, size=None
            ),
        ),
        migrations.RunPython(list_again, migrations.RunPython.noop),
        migrations.AddIndex(
            model_name="listing",
            index=django.contrib.postgres.indexes.GinIndex(
                fields=["packages"], name="listing_packages"
            ),
        ),
    ]
