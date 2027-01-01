from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("jobs", "0010_requested_with"), ("inventory", "0007_tags")]

    operations = [migrations.RenameField("schedule", "groups", "tags")]
