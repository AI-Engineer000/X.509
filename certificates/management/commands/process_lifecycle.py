from django.core.management.base import BaseCommand
from certificates.services.lifecycle_service import process_lifecycle


class Command(BaseCommand):
    help = "Update certificate and CA expiry states and deliver lifecycle notifications."

    def handle(self, *args, **options):
        changed = process_lifecycle()
        self.stdout.write(self.style.SUCCESS(f"Lifecycle processing completed; {changed} status transition(s)."))
