
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509


def get_certificate_lifecycle():

    project_root = Path(__file__).resolve().parents[2]

    issued_dir = project_root / "issued_certificates"
    secrets_dir = project_root / "local_secrets"

    revocations_path = secrets_dir / "revocations.json"

    # Load revocation records
    if revocations_path.exists():
        records = json.loads(
            revocations_path.read_text(encoding="utf-8")
        )
    else:
        records = []

    revoked_serials = {
        record["serial_number"] for record in records
    }

    # Find issued certificates
    certificate_files = list(
        issued_dir.glob("certificate_*.pem")
    )

    if not certificate_files:
        return []

    now = datetime.now(timezone.utc)
    lifecycle_results = []

    for certificate_path in certificate_files:

        certificate = x509.load_pem_x509_certificate(
            certificate_path.read_bytes()
        )

        serial_number = str(certificate.serial_number)

        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc

        days_remaining = (
            not_after - now
        ).days

        # Determine certificate status
        if serial_number in revoked_serials:
            status = "REVOKED"

        elif now < not_before:
            status = "NOT YET VALID"

        elif now > not_after:
            status = "EXPIRED"

        elif days_remaining <= 30:
            status = "EXPIRING SOON"

        else:
            status = "VALID"

        lifecycle_results.append({
            "subject": certificate.subject.rfc4514_string(),
            "serial_number": serial_number,
            "issued_on": not_before,
            "expires_on": not_after,
            "days_remaining": days_remaining,
            "status": status,
            "renewal_recommended": status in {
                "EXPIRING SOON",
                "EXPIRED"
            }
        })

    return lifecycle_results


def sync_expired_certificates(now=None, actor=None):
    """
    Detect VALID certificates whose expiry_date has passed, mark them EXPIRED,
    and record an AuditLog entry for each transition.
    """
    from django.db import transaction
    from django.utils import timezone as dj_timezone
    from certificates.models import AuditLog, Certificate, CertificateAuthority

    current_time = now or dj_timezone.now()
    user = actor if (actor is not None and getattr(actor, "is_authenticated", False)) else None

    with transaction.atomic():
        expired_qs = list(
            Certificate.objects.select_for_update()
            .filter(
                status__in=(Certificate.Status.VALID, Certificate.Status.SUSPENDED),
                expiry_date__lte=current_time,
            )
        )
        for cert in expired_qs:
            cert.status = Certificate.Status.EXPIRED
            cert.save(update_fields=["status"])
            AuditLog.objects.create(
                user=user,
                action="Certificate expired",
                description=(
                    f"Certificate {cert.serial_number} ({cert.subject}) "
                    f"automatically marked EXPIRED (expired at "
                    f"{cert.expiry_date.isoformat()})."
                ),
                result=AuditLog.Result.SUCCESS,
                resource_type="Certificate",
                resource_identifier=cert.serial_number,
            )

        expired_authorities = list(
            CertificateAuthority.objects.select_for_update().filter(
                is_active=True, valid_until__lte=current_time
            )
        )
        for authority in expired_authorities:
            authority.is_active = False
            authority.save(update_fields=["is_active"])
            AuditLog.objects.create(
                user=user,
                action="Certificate authority expired",
                description=(
                    f"{authority.ca_type} CA {authority.serial_number} "
                    f"automatically deactivated at {authority.valid_until.isoformat()}."
                ),
                result=AuditLog.Result.SUCCESS,
                resource_type="CA",
                resource_identifier=authority.serial_number,
            )

    return len(expired_qs) + len(expired_authorities)


def change_certificate_state(certificate_id, action, actor, actor_password, now=None):
    """Apply an audited, atomic suspend/reactivate transition."""
    from django.core.exceptions import ValidationError
    from django.db import transaction
    from django.db.models import Q
    from django.utils import timezone as dj_timezone
    from django.core.files.base import ContentFile
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from certificates.models import (
        AuditLog, Certificate, CertificateAuthority, CertificateSuspension, CRLRecord,
        RevocationRecord,
    )
    from certificates.services.revocation_service import (
        RevocationError, _verify_signed_data, generate_signed_crl,
        load_authority_private_key, next_crl_number,
    )
    from certificates.services.certificate_service import verify_root_ca_signature
    from certificates.services.subordinate_ca_service import (
        _validate_parent_chain, _verify_certificate_signature,
    )

    now = now or dj_timezone.now()
    with transaction.atomic():
        cert = Certificate.objects.select_for_update().select_related("authority").get(pk=certificate_id)
        if cert.status == Certificate.Status.REVOKED or RevocationRecord.objects.filter(certificate=cert).exists():
            raise ValidationError("Revoked certificates cannot be reactivated or suspended.")
        if action == "suspend":
            if cert.status != Certificate.Status.VALID or cert.expiry_date <= now:
                raise ValidationError("Only currently valid certificates can be suspended.")
            suspension_action = "suspend"
            cert.status = Certificate.Status.SUSPENDED
            label = "Certificate suspended"
        elif action == "reactivate":
            if cert.status != Certificate.Status.SUSPENDED:
                raise ValidationError("Only suspended certificates can be reactivated.")
            if cert.expiry_date <= now:
                raise ValidationError("Expired certificates cannot be reactivated.")
            suspension_action = "reactivate"
            cert.status = Certificate.Status.VALID
            label = "Certificate reactivated"
        else:
            raise ValidationError("Unknown lifecycle action.")
        authority = CertificateAuthority.objects.select_for_update().get(pk=cert.authority_id)
        if not authority.is_active or not authority.certificate_file:
            raise ValidationError("Issuing CA is unavailable for a signed CRL update.")
        try:
            with cert.certificate_file.open("rb") as cert_file:
                certificate = x509.load_pem_x509_certificate(cert_file.read())
            with authority.certificate_file.open("rb") as ca_file:
                ca_certificate = x509.load_pem_x509_certificate(ca_file.read())
            if (certificate.issuer != ca_certificate.subject
                    or format(certificate.serial_number, "X") != cert.serial_number
                    or certificate.subject.rfc4514_string() != cert.subject
                    or not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
                    or not _verify_signed_data(certificate, ca_certificate.public_key())):
                raise ValidationError("Certificate signature does not match its registered issuer.")
            if authority.ca_type == "ROOT":
                if authority.parent_id is not None or not verify_root_ca_signature(ca_certificate):
                    raise ValidationError("Registered Root CA certificate is invalid.")
            else:
                if authority.parent is None:
                    raise ValidationError("Subordinate CA parent is missing.")
                parent_chain = _validate_parent_chain(
                    authority.parent, now, require_issuer=False
                )
                parent_certificate = parent_chain[0][1]
                _verify_certificate_signature(ca_certificate, parent_certificate)
            load_authority_private_key(
                authority, ca_certificate, actor_password.encode("utf-8")
            )
        except (OSError, ValueError, TypeError, RevocationError) as exc:
            raise ValidationError("Unable to validate or unlock the issuing CA.") from exc

        cert.save(update_fields=["status"])
        if suspension_action == "suspend":
            CertificateSuspension.objects.create(certificate=cert, suspended_by=actor, suspended_at=now)
        else:
            suspension = CertificateSuspension.objects.select_for_update().filter(
                certificate=cert, reactivated_at__isnull=True
            ).first()
            if suspension is None:
                raise ValidationError("Active suspension record is missing.")
            suspension.reactivated_at = now
            suspension.reactivated_by = actor
            suspension.save(update_fields=["reactivated_at", "reactivated_by"])

        # Publish a fresh complete CRL so online clients see the same hold state
        # as OCSP. Complete CRLs remove a released hold by omission; delta CRLs
        # are not emitted by this application.
        crl_number = next_crl_number()
        permanent = RevocationRecord.objects.filter(
            Q(certificate__authority=authority) | Q(revoked_authority__parent=authority)
        ).select_related("certificate", "revoked_authority")
        active_holds = CertificateSuspension.objects.filter(
            certificate__authority=authority, reactivated_at__isnull=True
        ).select_related("certificate")
        crl = generate_signed_crl(
            authority, ca_certificate, actor_password, permanent,
            crl_number, suspensions=active_holds,
        )
        crl_record = CRLRecord(
            authority=authority, crl_number=crl_number,
            generated_at=now, next_update=crl.next_update_utc,
            generated_by=actor,
        )
        crl_record.crl_file.save(
            f"ca_{authority.pk}_crl_{crl_number}.pem",
            ContentFile(crl.public_bytes(serialization.Encoding.PEM)),
            save=False,
        )
        stored_name = crl_record.crl_file.name
        try:
            crl_record.save()
        except Exception:
            crl_record.crl_file.storage.delete(stored_name)
            raise
        try:
            AuditLog.objects.create(
                user=actor,
                action=label,
                description=f"{cert.serial_number} {action} by {actor.get_username()}.",
                result=AuditLog.Result.SUCCESS,
                resource_type="Certificate",
                resource_identifier=cert.serial_number,
            )
        except Exception:
            crl_record.crl_file.storage.delete(stored_name)
            raise
    return cert


def deliver_lifecycle_notification(event, certificate=None, authority=None):
    """Send at most one lifecycle email per target/event; never include secrets."""
    import logging
    from django.conf import settings
    from django.core.mail import EmailMessage
    from django.db import IntegrityError, transaction
    from django.utils import timezone
    from certificates.models import AuditLog, LifecycleNotification, UserProfile

    if bool(certificate) == bool(authority):
        raise ValueError("Exactly one notification target is required.")
    target_query = {"certificate": certificate} if certificate else {"authority": authority}
    if certificate:
        recipients = [certificate.applicant.email] if certificate.applicant.email else []
        label = f"Certificate {certificate.serial_number}"
        expiry = certificate.expiry_date
    else:
        recipients = list(
            UserProfile.objects.filter(role=UserProfile.Role.ADMIN)
            .exclude(user__email="").values_list("user__email", flat=True)
        )
        label = f"{authority.ca_type.title()} CA {authority.serial_number}"
        expiry = authority.valid_until
    if not recipients:
        return False
    subject = {
        LifecycleNotification.Event.UPCOMING: "Certificate expiry approaching",
        LifecycleNotification.Event.EXPIRED: "Certificate expired",
        LifecycleNotification.Event.RENEWED: "Certificate renewed",
        LifecycleNotification.Event.REVOKED: "Certificate revoked",
    }[event]
    now = timezone.now()
    with transaction.atomic():
        notice = LifecycleNotification.objects.select_for_update().filter(
            event=event, **target_query
        ).first()
        if notice is None:
            try:
                with transaction.atomic():
                    notice = LifecycleNotification.objects.create(
                        event=event, status=LifecycleNotification.Status.SENDING,
                        attempts=1, last_attempt_at=now, **target_query,
                    )
            except IntegrityError:
                notice = LifecycleNotification.objects.select_for_update().get(
                    event=event, **target_query
                )
                if notice.status == LifecycleNotification.Status.SENT:
                    return False
                if (notice.status == LifecycleNotification.Status.SENDING
                        and notice.last_attempt_at
                        and notice.last_attempt_at > now - timedelta(minutes=15)):
                    return False
                notice.status = LifecycleNotification.Status.SENDING
                notice.attempts += 1
                notice.last_attempt_at = now
                notice.save(update_fields=["status", "attempts", "last_attempt_at"])
        elif notice.status == LifecycleNotification.Status.SENT:
            return False
        elif (notice.status == LifecycleNotification.Status.SENDING
              and notice.last_attempt_at
              and notice.last_attempt_at > now - timedelta(minutes=15)):
            return False
        else:
            notice.status = LifecycleNotification.Status.SENDING
            notice.attempts += 1
            notice.last_attempt_at = now
            notice.save(update_fields=["status", "attempts", "last_attempt_at"])
        notice_id = notice.pk

    try:
        message = EmailMessage(
            subject,
            f"{label} lifecycle event: {event.lower()}. Valid until {expiry.isoformat()}.",
            getattr(settings, "DEFAULT_FROM_EMAIL", None),
            recipients,
            headers={"Message-ID": f"<x509-lifecycle-{notice_id}@localhost>"},
        )
        sent = message.send(fail_silently=False)
        if sent:
            LifecycleNotification.objects.filter(pk=notice_id).update(
                status=LifecycleNotification.Status.SENT,
                sent_at=timezone.now(),
            )
            try:
                AuditLog.objects.create(
                    user=None, action="Lifecycle notification sent",
                    description=f"{event} notification sent for {label}.",
                    result=AuditLog.Result.SUCCESS,
                    resource_type="Lifecycle",
                    resource_identifier=(
                        certificate.serial_number if certificate else authority.serial_number
                    ),
                )
            except Exception as audit_error:
                logging.getLogger(__name__).critical(
                    "Lifecycle notification audit event could not be stored "
                    "(error_type=%s).",
                    type(audit_error).__name__,
                )
            return True
        LifecycleNotification.objects.filter(pk=notice_id).update(
            status=LifecycleNotification.Status.PENDING
        )
        try:
            AuditLog.objects.create(
                user=None, action="Lifecycle notification failed",
                description=f"{event} notification was not accepted for {label}.",
                result=AuditLog.Result.FAILURE,
                resource_type="Lifecycle",
                resource_identifier=(
                    certificate.serial_number if certificate else authority.serial_number
                ),
            )
        except Exception as audit_error:
            logging.getLogger(__name__).critical(
                "Lifecycle notification failure event could not be stored "
                "(error_type=%s).",
                type(audit_error).__name__,
            )
    except Exception as delivery_error:
        LifecycleNotification.objects.filter(pk=notice_id).update(
            status=LifecycleNotification.Status.PENDING
        )
        logging.getLogger(__name__).error(
            "Lifecycle notification delivery failed (error_type=%s).",
            type(delivery_error).__name__,
        )
        try:
            AuditLog.objects.create(
                user=None, action="Lifecycle notification failed",
                description=f"{event} notification delivery failed for {label}.",
                result=AuditLog.Result.FAILURE,
                resource_type="Lifecycle",
                resource_identifier=(
                    certificate.serial_number if certificate else authority.serial_number
                ),
            )
        except Exception as audit_error:
            logging.getLogger(__name__).critical(
                "Lifecycle notification failure event could not be stored "
                "(error_type=%s).",
                type(audit_error).__name__,
            )
    return False


def process_lifecycle(now=None, actor=None):
    """Scheduled entry point for status transitions and expiry mail."""
    from certificates.models import Certificate, CertificateAuthority, LifecycleNotification
    from django.db.models import Q
    from django.utils import timezone as dj_timezone

    now = now or dj_timezone.now()
    changed = sync_expired_certificates(now=now, actor=actor)
    pending_notifications = LifecycleNotification.objects.filter(
        Q(status=LifecycleNotification.Status.PENDING)
        | Q(status=LifecycleNotification.Status.SENDING, last_attempt_at__lt=now - timedelta(minutes=15))
    ).select_related("certificate", "authority")
    for notification in pending_notifications:
        if notification.certificate_id:
            deliver_lifecycle_notification(notification.event, certificate=notification.certificate)
        elif notification.authority_id:
            deliver_lifecycle_notification(notification.event, authority=notification.authority)
    soon = now + timedelta(days=30)
    targets = [("certificate", item) for item in Certificate.objects.filter(
        Q(status=Certificate.Status.VALID, expiry_date__lte=soon)
        | Q(status=Certificate.Status.EXPIRED, expiry_date__lte=now)
    )]
    targets += [("authority", item) for item in CertificateAuthority.objects.filter(
        Q(is_active=True, valid_until__lte=soon)
        | Q(is_active=False, valid_until__lte=now)
    )]
    for kind, target in targets:
        expiry = target.expiry_date if kind == "certificate" else target.valid_until
        event = (LifecycleNotification.Event.EXPIRED if expiry <= now
                 else LifecycleNotification.Event.UPCOMING)
        # Expiry transition emails are keyed separately; upcoming emails only once.
        if event == LifecycleNotification.Event.EXPIRED:
            deliver_lifecycle_notification(event, **{kind: target})
        else:
            deliver_lifecycle_notification(LifecycleNotification.Event.UPCOMING, **{kind: target})
    return changed
