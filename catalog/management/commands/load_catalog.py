from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from catalog.loader import check_references, load, load_defaults, parse


class Command(BaseCommand):
    help = (
        "Add the missing components of the starter catalog and of the files in private/, then the "
        "default products that none of them covers."
    )

    def add_arguments(self, parser):
        parser.add_argument("files", nargs="*", type=Path)

    def handle(self, *args, files, **options):
        starter = settings.BASE_DIR / "catalog" / "starter.toml"
        defaults = [] if files else [starter.with_name("products.toml")]
        files = files or [starter, *sorted((settings.BASE_DIR / "private").glob("*.toml"))]
        # Every file is checked before the first change.
        entries, products = self._read(files), self._read(defaults)
        try:
            check_references(entries)
        except ValueError as error:
            raise CommandError(f"No file was loaded.\n{error}") from None
        with transaction.atomic():
            added = load(entries)
            others, left_out = load_defaults(products)
        added += others
        total = len(entries) + len(products)
        self.stdout.write(f"Components added: {len(added)}, in the files: {total}.")
        if left_out:
            self.stdout.write(
                "Default products left out, because a component already covers them: "
                f"{', '.join(left_out)}."
            )

    @staticmethod
    def _read(files):
        entries = {}
        for file in files:
            try:
                # The first one to use a name wins.
                entries = parse(file.read_text(encoding="utf-8")) | entries
            except (OSError, ValueError) as error:
                raise CommandError(
                    f"{file.name} was not loaded, nor any other file.\n{error}"
                ) from None
        return entries
