import logging
from getpass import getpass

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from django.core.exceptions import ImproperlyConfigured
from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from certificates.models import AuditLog, CertificateAuthority
from certificates.services.certificate_service import verify_root_ca_signature
from certificates.services.security_events import record_security_event
from certificates.services.storage import (
    get_ca_certificate_path,
    get_ca_private_key_path,
)

logger = logging.getLogger(__name__)


def _load_ca_certificate(ca_cert_path):
    """Load and return the PEM-encoded Root CA certificate and raw bytes."""
    if not ca_cert_path.exists():
        raise CommandError(
            f"Root CA certificate file does not exist: {ca_cert_path}"
        )
    try:
        cert_bytes = ca_cert_path.read_bytes()
        certificate = x509.load_pem_x509_certificate(cert_bytes)
    except (OSError, ValueError, TypeError) as exc:
        raise CommandError(
            f"Unable to load Root CA certificate from {ca_cert_path}: {exc}"
        ) from exc
    return certificate, cert_bytes


def _load_ca_private_key(ca_key_path, password_bytes):
    """Decrypt and return the PEM-encoded Root CA private key."""
    if not ca_key_path.exists():
        raise CommandError(
            f"Root CA private key file does not exist: {ca_key_path}"
        )
    if not password_bytes:
        raise CommandError("Root CA private key password cannot be empty.")
    try:
        key_bytes = ca_key_path.read_bytes()
        return serialization.load_pem_private_key(
            key_bytes,
            password=password_bytes,
        )
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CommandError(
            "Unable to load Root CA private key. Check the password and key format."
        ) from exc


def _validate_root_ca(certificate, private_key):
    """Verify key match, self-signed signature, and CA BasicConstraints."""
    cert_pub_der = certificate.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub_der != key_pub_der:
        raise CommandError(
            "Root CA private key does not match the Root CA certificate public key."
        )

    if certificate.issuer != certificate.subject:
        raise CommandError(
            "Certificate is not self-signed (issuer does not match subject)."
        )

    if not verify_root_ca_signature(certificate):
        raise CommandError("Root CA certificate signature is invalid.")

    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise CommandError(
            "Root CA certificate is missing the BasicConstraints extension."
        ) from exc

    if not constraints.ca:
        raise CommandError(
            "Certificate BasicConstraints does not identify it as a CA."
        )


def _extract_ca_metadata(certificate):
    """Extract subject, common name, hex serial number, and validity window."""
    subject = certificate.subject.rfc4514_string()
    cn_attributes = certificate.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )
    common_name = cn_attributes[0].value if cn_attributes else subject
    return {
        "name": common_name[:200],
        "subject": subject[:500],
        "serial_number": format(certificate.serial_number, "X"),
        "valid_from": certificate.not_valid_before_utc,
        "valid_until": certificate.not_valid_after_utc,
    }


def _sync_certificate_file(authority, serial_number, cert_bytes):
    """Store the public CA certificate PEM only when missing or changed."""
    if authority.certificate_file:
        try:
            with authority.certificate_file.open("rb") as existing_file:
                if existing_file.read() == cert_bytes:
                    return
        except OSError:
            pass
        authority.certificate_file.delete(save=False)

    authority.certificate_file.save(
        f"root_ca_{serial_number}.pem",
        ContentFile(cert_bytes),
        save=False,
    )


class Command(BaseCommand):
    help = (
        "Validate and register or update the configured Root CA in the "
        "CertificateAuthority database table without modifying CA key material."
    )

    def handle(self, *args, **options):
        try:
            ca_key_path = get_ca_private_key_path()
            ca_cert_path = get_ca_certificate_path()
        except ImproperlyConfigured as exc:
            raise CommandError(str(exc)) from exc

        certificate, cert_bytes = _load_ca_certificate(ca_cert_path)

        password = getpass("Enter Root CA private key password: ")
        private_key = _load_ca_private_key(
            ca_key_path,
            password.encode("utf-8"),
        )

        _validate_root_ca(certificate, private_key)
        metadata = _extract_ca_metadata(certificate)

        with transaction.atomic():
            authority = CertificateAuthority.objects.filter(
                serial_number=metadata["serial_number"]
            ).first()
            created = authority is None

            if created:
                authority = CertificateAuthority(
                    serial_number=metadata["serial_number"]
                )

            authority.name = metadata["name"]
            authority.subject = metadata["subject"]
            authority.valid_from = metadata["valid_from"]
            authority.valid_until = metadata["valid_until"]
            authority.is_active = True
            authority.ca_type = CertificateAuthority.Type.ROOT
            authority.parent = None

            _sync_certificate_file(
                authority,
                metadata["serial_number"],
                cert_bytes,
            )
            authority.save()

        if created:
            try:
                record_security_event(
                    action="Root CA registered",
                    description="Configured Root CA was validated and registered.",
                    result=AuditLog.Result.SUCCESS,
                    severity=AuditLog.Severity.INFO,
                    resource_type="CA",
                    resource_identifier=authority.serial_number,
                )
            except Exception as audit_error:
                logger.critical(
                    "Root CA registration audit event could not be stored "
                    "(audit_error=%s).",
                    type(audit_error).__name__,
                )

        action = "Registered" if created else "Updated"
        self.stdout.write(
            self.style.SUCCESS(
                f"{action} Root CA '{authority.name}' "
                f"(Serial: {authority.serial_number}, "
                f"Valid: {authority.valid_from.date()} to "
                f"{authority.valid_until.date()})."
            )
        )
