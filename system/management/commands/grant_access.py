import re

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from system.database import BACKUP_ROLE, ROLE, close, grant


class Command(BaseCommand):
    help = "Give the role of web and worker its rights on the database. Run by `migrate`."

    def handle(self, *args, **options):
        administration = settings.DATABASES["default"]["PASSWORD"]
        password, backup = settings.APP_DB_PASSWORD, settings.BACKUP_DB_PASSWORD
        _check("APP_DB_PASSWORD", password, [administration])
        if backup:
            _check("BACKUP_DB_PASSWORD", backup, [administration, password])
        grant(password)
        if backup:
            grant(backup, BACKUP_ROLE, writes=False)
        else:
            close(BACKUP_ROLE)
        self.stdout.write(f"Rights of {ROLE}: up to date.")


def _check(name, password, others):
    if len(password) < 16:
        raise CommandError(f"{name} is missing or too short: see docs/installation.md.")
    # Compose would change some others, such as "$", without a word.
    if not re.fullmatch(r"[A-Za-z0-9_-]+", password):
        raise CommandError(f"{name}: letters, digits, - and _ only. See docs/installation.md.")
    if password in others:
        raise CommandError(f"{name} must not be another password: see docs/installation.md.")
