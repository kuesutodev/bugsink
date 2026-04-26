from django.core.management.base import BaseCommand, CommandError
from django.core.exceptions import ValidationError

from users.web3 import sync_web3_allowlist


class Command(BaseCommand):
    help = "Sync web3 login addresses from allowlist.txt"

    def add_arguments(self, parser):
        parser.add_argument("--path", default=None, help="Path to allowlist.txt")

    def handle(self, *args, **options):
        try:
            count = sync_web3_allowlist(options["path"])
        except ValidationError as e:
            raise CommandError(str(e)) from e

        self.stdout.write(self.style.SUCCESS(f"Synced {count} web3 allowlist entries"))
