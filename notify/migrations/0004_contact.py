from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("notify", "0003_tags")]

    operations = [
        migrations.RenameModel("Webhook", "Contact"),
        migrations.RenameField("delivery", "webhook", "contact"),
    ]
