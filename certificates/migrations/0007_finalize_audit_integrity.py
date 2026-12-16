from django.db import migrations
import certificates.services.audit_integrity


class Migration(migrations.Migration):
    dependencies = [
        ("certificates", "0006_auditchainstate_auditlog_previous_hash_and_more"),
    ]

    operations = [
        migrations.RunPython(
            certificates.services.audit_integrity.backfill_legacy_audit_chain,
            migrations.RunPython.noop,
        ),
    ]
