from cryptography.fernet import InvalidToken
from django.core.management.base import BaseCommand, CommandError

from config.crypto import STORED, decrypt
from config_store.models import OutboundProxy
from inventory.models import SSHProfile


class Command(BaseCommand):
    help = "Tell if ENCRYPTION_KEY reads the stored secrets. No secret is displayed."

    def add_arguments(self, parser):
        help_ = "the key is lost: list what has to be entered again, without any error"
        parser.add_argument("--lost-key", action="store_true", help=help_)

    def handle(self, *args, **options):
        stored = [
            (
                f"SSH profile {profile}",
                [profile.encrypted_secret, *filter(None, [profile.encrypted_passphrase])],
            )
            for profile in SSHProfile.objects.all()
        ]
        stored += [
            ("Password of the outbound proxy", [proxy.encrypted_password])
            for proxy in OutboundProxy.objects.exclude(encrypted_password="")
        ]
        stored += [item for secrets in STORED for item in secrets()]
        wrong = [name for name, secrets in stored if not all(map(_is_readable, secrets))]
        if wrong and options["lost_key"]:
            self.stdout.write("To enter again in the application, because their key is lost:")
            for name in wrong:
                self.stdout.write(f"  {name}")
            return
        for name in wrong:
            self.stderr.write(f"{name}: cannot be read with this ENCRYPTION_KEY.")
        if wrong:
            raise CommandError(
                "Use the ENCRYPTION_KEY of the installation that was backed up, or enter these "
                "secrets again."
            )
        self.stdout.write(
            f"SSH profiles, proxy password and webhooks: {len(stored)}, all readable."
        )


def _is_readable(secret):
    try:
        return bool(secret) and decrypt(secret) is not None
    except InvalidToken:
        return False
