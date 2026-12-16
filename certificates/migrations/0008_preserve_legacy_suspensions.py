from django.conf import settings
import django.db.models.deletion
from django.db import migrations, models
from django.utils import timezone
import certificates.services.audit_integrity


def backfill_suspended_certificates(apps, schema_editor):
    Certificate = apps.get_model("certificates", "Certificate")
    CertificateSuspension = apps.get_model("certificates", "CertificateSuspension")
    AuditLog = apps.get_model("certificates", "AuditLog")
    for certificate in Certificate.objects.filter(status="SUSPENDED").iterator():
        if CertificateSuspension.objects.filter(
            certificate_id=certificate.pk, reactivated_at__isnull=True
        ).exists():
            continue
        CertificateSuspension.objects.create(
            certificate_id=certificate.pk,
            suspended_at=timezone.now(),
            suspended_by_id=None,
        )
        AuditLog.objects.create(
            user_id=None,
            action="Legacy certificate suspension migrated",
            description=f"Suspension state for certificate {certificate.serial_number} was preserved during lifecycle migration.",
            result="SUCCESS",
        )


class Migration(migrations.Migration):
    dependencies = [
        ("certificates", "0007_finalize_audit_integrity"),
    ]

    operations = [
        migrations.AlterField(
            model_name="certificatesuspension",
            name="suspended_by",
            field=models.ForeignKey(
                blank=True, null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="certificate_suspensions",
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.RunPython(backfill_suspended_certificates, migrations.RunPython.noop),
        migrations.RunPython(
            certificates.services.audit_integrity.backfill_legacy_audit_chain,
            migrations.RunPython.noop,
        ),
    ]
