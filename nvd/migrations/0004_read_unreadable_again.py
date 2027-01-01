from django.db import migrations


def forget(apps, schema_editor):
    """These files have CVEs that could not be read. If attackers use them, it is now read apart."""
    apps.get_model("nvd", "File").objects.filter(unreadable__gt=0).update(content_version=1)


class Migration(migrations.Migration):
    dependencies = [("nvd", "0003_exploited_apart")]
    operations = [migrations.RunPython(forget, migrations.RunPython.noop, elidable=True)]
