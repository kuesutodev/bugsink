from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from users.web3 import sync_web3_allowlist


class Command(BaseCommand):
    help = "Sync web3 login addresses from allowlist.txt"

    def add_arguments(self, parser):
        parser.add_argument("--path", default=None, help="Path to allowlist.txt")
        parser.add_argument(
            "--allow-empty",
            action="store_true",
            default=False,
            help="Allow an empty allowlist to revoke all web3 addresses",
        )

    def handle(self, *args, **options):
        try:
            count = sync_web3_allowlist(options["path"], allow_empty=options["allow_empty"])
        except ValidationError as e:
            raise CommandError(e.message if hasattr(e, "message") else str(e)) from e

        self.stdout.write(self.style.SUCCESS(f"Synced {count} web3 allowlist entries"))
