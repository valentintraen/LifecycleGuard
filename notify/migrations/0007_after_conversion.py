import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("notify", "0006_convert")]

    operations = [
        migrations.RemoveField(
            model_name="contact",
            name="events",
        ),
        migrations.RemoveField(
            model_name="contact",
            name="ignored",
        ),
        migrations.RemoveField(
            model_name="contact",
            name="is_limited",
        ),
        migrations.RemoveField(
            model_name="contact",
            name="tags",
        ),
        migrations.RemoveField(
            model_name="contact",
            name="threshold",
        ),
        migrations.RemoveField(
            model_name="known",
            name="event",
        ),
        migrations.RemoveField(
            model_name="known",
            name="webhook",
        ),
        migrations.RemoveField(
            model_name="watch",
            name="succeeded_at",
        ),
        migrations.AlterField(
            model_name="known",
            name="notification",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="known",
                to="notify.notification",
            ),
        ),
        migrations.AddConstraint(
            model_name="known",
            constraint=models.UniqueConstraint(fields=("notification", "key"), name="known_unique"),
        ),
    ]
