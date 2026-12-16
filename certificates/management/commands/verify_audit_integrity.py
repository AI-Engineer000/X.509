from django.core.management.base import BaseCommand, CommandError
from certificates.services.audit_integrity import verify_audit_chain


class Command(BaseCommand):
    help = "Verify the signed audit hash chain against its external anchor."

    def handle(self, *args, **options):
        valid, message = verify_audit_chain()
        if not valid:
            raise CommandError(message)
        self.stdout.write(self.style.SUCCESS(message))
