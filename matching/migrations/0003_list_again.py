"""One malformed CPE used to lose every name of a CVE: these are listed again by the worker."""

from django.db import migrations


def list_again(apps, schema_editor):
    if apps.get_model("matching", "Listing").objects.filter(is_unlinked=True).delete()[0]:
        apps.get_model("matching", "Index").objects.update(is_complete=False)


class Migration(migrations.Migration):
    dependencies = [("matching", "0002_unreadable")]

    operations = [migrations.RunPython(list_again, migrations.RunPython.noop)]
