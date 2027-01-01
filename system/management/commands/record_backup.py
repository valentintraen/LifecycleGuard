from django.core.management.base import BaseCommand, CommandError

from system.backups import record_backup


class Command(BaseCommand):
    help = "Record the last successful backup. Called by deploy/backup.sh."

    def add_arguments(self, parser):
        parser.add_argument("name", help="name of the file, without its folder")
        parser.add_argument("size", type=int, help="in bytes")
        parser.add_argument("--default-folder", action="store_true", help="it is in backups/")

    def handle(self, *args, name, size, default_folder, **options):
        try:
            if size <= 0:
                raise ValueError("the file is empty")
            record_backup(name, size, default_folder)
        except ValueError as error:
            raise CommandError(f"Not recorded: {error}.") from None
