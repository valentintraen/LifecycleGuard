from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.migrations.loader import MigrationLoader

from system.foreign_code import foreign_code


class Command(BaseCommand):
    help = (
        "Tell if this code can use a restored database. Run first, by a role without any right: "
        "nothing else reads this database before."
    )

    def handle(self, *args, **options):
        if found := foreign_code(connection):
            raise CommandError(
                f"This backup was not made by LifecycleGuard, or was changed: {', '.join(found)}."
            )
        # Django accepts a more recent one silently.
        loader = MigrationLoader(connection)
        unknown = sorted(set(loader.applied_migrations) - set(loader.disk_migrations))
        if unknown:
            names = ", ".join(f"{app} {name}" for app, name in unknown[:3])
            raise CommandError(f"This database comes from a more recent version: {names}.")
        self.stdout.write("This version can read the database.")
