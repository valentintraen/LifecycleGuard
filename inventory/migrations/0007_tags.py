from django.db import migrations, models
from django.db.models.functions import Lower

COLORS = ["blue", "copper", "teal", "violet", "olive", "rose", "cyan", "ochre", "plum", "slate"]


def give_colors(apps, schema_editor):
    """A different one for each of the first tags, which were groups without a color."""
    Tag = apps.get_model("inventory", "Tag")
    for number, tag in enumerate(Tag.objects.order_by("pk")):
        tag.color = COLORS[number % len(COLORS)]
        tag.save(update_fields=["color"])


class Migration(migrations.Migration):
    """The groups become tags. The table between a server and its groups is kept, with its rows."""

    # Those that name `inventory.Group`: they must come before it is renamed.
    dependencies = [
        ("inventory", "0006_cve_data"),
        ("jobs", "0010_requested_with"),
        ("notify", "0002_rules"),
    ]

    operations = [
        migrations.RemoveConstraint(model_name="group", name="group_unique_name"),
        migrations.RenameModel("Group", "Tag"),
        migrations.AddConstraint(
            model_name="tag",
            constraint=models.UniqueConstraint(
                Lower("name"),
                name="tag_unique_name",
                violation_error_message="A tag with that name already exists.",
            ),
        ),
        migrations.RenameField("server", "groups", "tags"),
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.CreateModel(
                    name="ServerTag",
                    fields=[
                        (
                            "id",
                            models.BigAutoField(
                                auto_created=True,
                                primary_key=True,
                                serialize=False,
                                verbose_name="ID",
                            ),
                        ),
                        (
                            "server",
                            models.ForeignKey(
                                on_delete=models.CASCADE, related_name="+", to="inventory.server"
                            ),
                        ),
                        (
                            "tag",
                            models.ForeignKey(
                                on_delete=models.CASCADE, related_name="+", to="inventory.tag"
                            ),
                        ),
                    ],
                    options={
                        "db_table": "inventory_server_tags",
                        "unique_together": {("server", "tag")},
                    },
                ),
                migrations.AlterField(
                    model_name="server",
                    name="tags",
                    field=models.ManyToManyField(
                        blank=True,
                        related_name="servers",
                        through="inventory.ServerTag",
                        to="inventory.tag",
                    ),
                ),
            ],
        ),
        migrations.AddField("servertag", "by_person", models.BooleanField(default=True)),
        migrations.AddField("servertag", "by_name", models.BooleanField(default=False)),
        migrations.AddField(
            "tag",
            "color",
            models.CharField(
                max_length=10,
                choices=[(color, color.capitalize()) for color in COLORS],
                default="blue",
            ),
        ),
        migrations.AddField(
            "tag",
            "expression",
            models.CharField(
                "expression on the name",
                max_length=100,
                blank=True,
                help_text="Every server whose name matches gets this tag, the new ones too, and "
                "loses it when its name no longer matches. Upper and lower case are the same. "
                "Examples: ^web- for the names that start with web-, or -(test|dev)$ for those "
                "that end with -test or -dev. Leave it empty to choose the servers one by one.",
            ),
        ),
        migrations.RunPython(give_colors, migrations.RunPython.noop),
    ]
