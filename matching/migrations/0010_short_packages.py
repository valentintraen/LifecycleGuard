"""The packages with a name of one letter were not listed: these CVEs are listed again."""

from django.db import migrations
from django.db.models import Exists, OuterRef

# `r`, `R 4.3`, `tool:r2` and `r-server`: see rules.package_slugs. A few more do no harm.
SHORT = (
    '$.affected[*].packageName ? (@ like_regex "(^|[/:])[^a-z]*[a-z]?[^a-z]*'
    '((server|client|docker|agent|common|core)[^a-z]*)*$" flag "i")'
)


def list_again(apps, schema_editor):
    rows = apps.get_model("nvd", "Vulnerability").objects.filter(cve=OuterRef("cve"))
    rows = rows.extra(where=["content @? %s::jsonpath"], params=[SHORT])  # noqa: S610
    # As in 0007: those that are unreadable keep the names that they had.
    listed = apps.get_model("matching", "Listing").objects.filter(is_unreadable=False)
    if listed.filter(Exists(rows)).delete()[0]:
        apps.get_model("matching", "Index").objects.update(is_complete=False)


class Migration(migrations.Migration):
    dependencies = [("matching", "0009_packages_compared")]

    operations = [migrations.RunPython(list_again, migrations.RunPython.noop)]
