from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("notify", "0002_rules"), ("inventory", "0007_tags")]

    operations = [migrations.RenameField("webhook", "groups", "tags")]
