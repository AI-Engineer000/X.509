import json
import logging
import os
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtensionOID, NameOID
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.files.base import ContentFile
from django.db import transaction
from django.utils import timezone

from certificates.models import CertificateAuthority
from .storage import (
    get_ca_private_key_path,
    get_revocations_path,
    get_subordinate_ca_private_key_path,
    write_private_key_exclusive,
)

logger = logging.getLogger(__name__)


class SubordinateCAError(Exception):
    pass


def _verify_certificate_signature(certificate, issuer_certificate):
    if certificate.issuer != issuer_certificate.subject:
        raise SubordinateCAError("CA certificate issuer does not match its parent.")
    public_key = issuer_certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise SubordinateCAError("The parent CA must use an RSA signing key.")
    try:
        public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise SubordinateCAError("CA certificate signature is invalid.") from exc


def _load_revoked_serials():
    try:
        path = get_revocations_path()
        if not path.exists():
            return set()
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, ImproperlyConfigured) as exc:
        raise SubordinateCAError(
            "Parent CA revocation status could not be verified."
        ) from exc

    if not isinstance(entries, list):
        raise SubordinateCAError(
            "Parent CA revocation status could not be verified."
        )
    revoked_serials = set()
    try:
        for entry in entries:
            revoked_serials.add(int(entry["serial_number"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise SubordinateCAError(
            "Parent CA revocation status could not be verified."
        ) from exc
    return revoked_serials


def _load_ca_certificate(authority, now, revoked_serials, require_issuer=True):
    if not authority.is_active or (require_issuer and not authority.can_issue):
        raise SubordinateCAError("The selected parent CA is inactive or no longer issues certificates.")
    from certificates.models import RevocationRecord
    if RevocationRecord.objects.filter(revoked_authority=authority).exists():
        raise SubordinateCAError("The selected parent CA has been revoked.")
    if authority.valid_from > now or authority.valid_until <= now:
        raise SubordinateCAError("The selected parent CA is not currently valid.")
    if not authority.certificate_file:
        raise SubordinateCAError("The selected parent CA has no certificate file.")
    try:
        with authority.certificate_file.open("rb") as certificate_file:
            certificate = x509.load_pem_x509_certificate(certificate_file.read())
        expected_serial = int(authority.serial_number, 16)
    except (OSError, TypeError, ValueError) as exc:
        raise SubordinateCAError(
            "The selected parent CA certificate is unavailable or invalid."
        ) from exc

    if certificate.serial_number != expected_serial:
        raise SubordinateCAError(
            "The selected parent CA certificate does not match its record."
        )
    if (
        certificate.subject.rfc4514_string() != authority.subject
        or certificate.not_valid_before_utc != authority.valid_from
        or certificate.not_valid_after_utc != authority.valid_until
    ):
        raise SubordinateCAError(
            "The selected parent CA certificate does not match its record."
        )
    if certificate.serial_number in revoked_serials:
        raise SubordinateCAError("The selected parent CA has been revoked.")

    try:
        constraints = certificate.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        key_usage = certificate.extensions.get_extension_for_oid(
            ExtensionOID.KEY_USAGE
        ).value
        certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_KEY_IDENTIFIER
        )
    except x509.ExtensionNotFound as exc:
        raise SubordinateCAError(
            "The selected parent CA is missing required CA extensions."
        ) from exc

    if not constraints.ca or not key_usage.key_cert_sign or not key_usage.crl_sign:
        raise SubordinateCAError(
            "The selected parent CA is not authorized to sign CA certificates."
        )
    if not isinstance(certificate.public_key(), rsa.RSAPublicKey):
        raise SubordinateCAError("The parent CA must use an RSA signing key.")
    return certificate, constraints


def _validate_parent_chain(parent, now, require_issuer=True):
    revoked_serials = _load_revoked_serials()
    chain = []
    seen = set()
    authority = parent
    child_certificate = None

    while authority is not None:
        if authority.pk in seen:
            raise SubordinateCAError("The parent CA hierarchy contains a cycle.")
        seen.add(authority.pk)

        if authority.ca_type == CertificateAuthority.Type.ROOT:
            if authority.parent_id is not None:
                raise SubordinateCAError("The Root CA hierarchy is invalid.")
        elif (
            authority.ca_type != CertificateAuthority.Type.SUBORDINATE
            or authority.parent_id is None
        ):
            raise SubordinateCAError("The parent CA hierarchy is invalid.")

        certificate, constraints = _load_ca_certificate(
            authority,
            now,
            revoked_serials,
            require_issuer=require_issuer,
        )
        if child_certificate is not None:
            _verify_certificate_signature(child_certificate, certificate)
            if (
                child_certificate.not_valid_before_utc
                < certificate.not_valid_before_utc
                or child_certificate.not_valid_after_utc
                > certificate.not_valid_after_utc
            ):
                raise SubordinateCAError(
                    "A CA certificate exceeds its parent's validity."
                )
            parent_ski = certificate.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_KEY_IDENTIFIER
            ).value.digest
            child_aki = child_certificate.extensions.get_extension_for_oid(
                ExtensionOID.AUTHORITY_KEY_IDENTIFIER
            ).value.key_identifier
            if child_aki != parent_ski:
                raise SubordinateCAError(
                    "CA certificate authority key identifier is invalid."
                )

        chain.append((authority, certificate, constraints))
        child_certificate = certificate

        if authority.ca_type == CertificateAuthority.Type.ROOT:
            _verify_certificate_signature(certificate, certificate)
            break
        authority = authority.parent

    if not chain or chain[-1][0].ca_type != CertificateAuthority.Type.ROOT:
        raise SubordinateCAError("The parent CA chain does not terminate at a Root CA.")

    for descendants_below_parent, (_, _, constraints) in enumerate(chain):
        if (
            constraints.path_length is not None
            and descendants_below_parent + 1 > constraints.path_length
        ):
            raise SubordinateCAError(
                "The parent CA path-length constraint forbids another Subordinate CA."
            )
    return chain


def validate_subordinate_csr(csr):
    if not csr.is_signature_valid:
        raise SubordinateCAError("The Subordinate CA CSR signature is invalid.")
    if not csr.subject or not csr.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    ):
        raise SubordinateCAError("The Subordinate CA CSR subject is invalid.")
    public_key = csr.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 2048:
        raise SubordinateCAError(
            "The Subordinate CA CSR must contain an RSA 2048-bit public key."
        )
    try:
        constraints = csr.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        key_usage = csr.extensions.get_extension_for_oid(
            ExtensionOID.KEY_USAGE
        ).value
    except x509.ExtensionNotFound as exc:
        raise SubordinateCAError(
            "The Subordinate CA CSR is missing required CA constraints."
        ) from exc
    if not constraints.ca or constraints.path_length != 0:
        raise SubordinateCAError(
            "The Subordinate CA CSR must request CA=TRUE with path_length=0."
        )
    if not key_usage.key_cert_sign or not key_usage.crl_sign:
        raise SubordinateCAError(
            "The Subordinate CA CSR must request keyCertSign and cRLSign."
        )
    return public_key


def _build_subject(common_name, organization, country):
    attributes = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
    ]
    if organization:
        attributes.append(
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization)
        )
    attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    return x509.Name(attributes)


def _load_parent_private_key(parent, parent_certificate, password):
    if not password:
        raise SubordinateCAError("The parent CA private key password is required.")
    try:
        if parent.ca_type == CertificateAuthority.Type.ROOT:
            key_path = get_ca_private_key_path()
        else:
            key_path = get_subordinate_ca_private_key_path(parent.serial_number)
        private_key = serialization.load_pem_private_key(
            key_path.read_bytes(),
            password=password.encode("utf-8"),
        )
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm, ImproperlyConfigured) as exc:
        raise SubordinateCAError(
            "Unable to unlock the selected parent CA private key."
        ) from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise SubordinateCAError("The parent CA must use an RSA signing key.")
    if (
        private_key.public_key().public_numbers()
        != parent_certificate.public_key().public_numbers()
    ):
        raise SubordinateCAError(
            "The parent CA private key does not match its certificate."
        )
    return private_key


def _validity_days():
    configured_days = getattr(settings, "SUBORDINATE_CA_VALIDITY_DAYS", 1095)
    if isinstance(configured_days, bool):
        raise SubordinateCAError("Subordinate CA validity configuration is invalid.")
    try:
        days = int(configured_days)
    except (TypeError, ValueError) as exc:
        raise SubordinateCAError(
            "Subordinate CA validity configuration is invalid."
        ) from exc
    if days <= 0:
        raise SubordinateCAError("Subordinate CA validity must be positive.")
    return days


def create_subordinate_ca(
    *,
    parent,
    name,
    common_name,
    organization,
    country,
    parent_password,
    subordinate_key_password,
    rotated_from=None,
):
    if not subordinate_key_password:
        raise SubordinateCAError(
            "A password is required to encrypt the Subordinate CA private key."
        )

    now = timezone.now()
    parent_chain = _validate_parent_chain(parent, now)
    parent_certificate = parent_chain[0][1]
    parent_private_key = _load_parent_private_key(
        parent,
        parent_certificate,
        parent_password,
    )
    validity_days = _validity_days()

    try:
        subordinate_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        subject = _build_subject(common_name, organization, country)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(subordinate_private_key, hashes.SHA256())
        )
        subordinate_public_key = validate_subordinate_csr(csr)

        not_before = max(now, parent_certificate.not_valid_before_utc)
        requested_not_after = not_before + timedelta(days=validity_days)
        not_after = min(
            requested_not_after,
            parent_certificate.not_valid_after_utc,
        )
        if not_after <= not_before:
            raise SubordinateCAError(
                "The parent CA has insufficient remaining validity."
            )

        certificate = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(parent_certificate.subject)
            .public_key(subordinate_public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(
                    subordinate_public_key
                ),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    parent_certificate.public_key()
                ),
                critical=False,
            )
            .sign(parent_private_key, hashes.SHA256())
        )
        _verify_certificate_signature(certificate, parent_certificate)
        if (
            certificate.public_key().public_numbers()
            != subordinate_private_key.public_key().public_numbers()
            or certificate.not_valid_before_utc
            < parent_certificate.not_valid_before_utc
            or certificate.not_valid_after_utc
            > parent_certificate.not_valid_after_utc
        ):
            raise SubordinateCAError(
                "The issued Subordinate CA certificate failed validation."
            )
        issued_constraints = certificate.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        issued_usage = certificate.extensions.get_extension_for_oid(
            ExtensionOID.KEY_USAGE
        ).value
        if (
            not issued_constraints.ca
            or issued_constraints.path_length != 0
            or not issued_usage.key_cert_sign
            or not issued_usage.crl_sign
        ):
            raise SubordinateCAError(
                "The issued Subordinate CA certificate has invalid CA constraints."
            )
        certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_KEY_IDENTIFIER
        )
        certificate.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_KEY_IDENTIFIER
        )
    except SubordinateCAError:
        raise
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise SubordinateCAError(
            "Unable to generate a valid Subordinate CA certificate."
        ) from exc

    serial_number = format(certificate.serial_number, "X")
    try:
        key_path = get_subordinate_ca_private_key_path(serial_number)
        if CertificateAuthority.objects.filter(
            serial_number=serial_number
        ).exists():
            raise SubordinateCAError(
                "A CA with the generated serial number already exists."
            )
        encrypted_key = subordinate_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                subordinate_key_password.encode("utf-8")
            ),
        )
    except SubordinateCAError:
        raise
    except (OSError, TypeError, ValueError, ImproperlyConfigured) as exc:
        raise SubordinateCAError(
            "Unable to prepare protected Subordinate CA key storage."
        ) from exc

    key_written = False
    certificate_storage_name = None
    try:
        write_private_key_exclusive(key_path, encrypted_key)
        key_written = True
        with transaction.atomic():
            locked_parent = CertificateAuthority.objects.select_for_update().get(pk=parent.pk)
            if (not locked_parent.is_active or not locked_parent.can_issue
                    or locked_parent.valid_until <= timezone.now()):
                raise SubordinateCAError("Parent CA became unavailable during Subordinate CA issuance.")
            authority = CertificateAuthority(
                name=name,
                subject=certificate.subject.rfc4514_string(),
                ca_type=CertificateAuthority.Type.SUBORDINATE,
                parent=parent,
                rotated_from=rotated_from,
                serial_number=serial_number,
                valid_from=certificate.not_valid_before_utc,
                valid_until=certificate.not_valid_after_utc,
                is_active=False,
            )
            authority.certificate_file.save(
                f"subordinate_ca_{serial_number}.pem",
                ContentFile(certificate.public_bytes(serialization.Encoding.PEM)),
                save=False,
            )
            certificate_storage_name = authority.certificate_file.name
            authority.save()
            authority.is_active = True
            authority.save(update_fields=["is_active"])
        return authority
    except SubordinateCAError:
        if certificate_storage_name:
            authority.certificate_file.storage.delete(certificate_storage_name)
        if key_written:
            key_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if certificate_storage_name:
            authority.certificate_file.storage.delete(certificate_storage_name)
        if key_written:
            key_path.unlink(missing_ok=True)
        logger.error(
            "Subordinate CA persistence failed (error_type=%s).",
            type(exc).__name__,
        )
        raise SubordinateCAError(
            "Unable to register the Subordinate CA; generated key material was removed."
        ) from exc


def rotate_ca_key(authority, signer_password, new_key_password, actor):
    """Create a new CA certificate/key version and retain the old version."""
    from django.contrib.auth import get_user_model
    from django.core.files.base import ContentFile
    from django.db import transaction
    from certificates.models import AuditLog, RevocationRecord
    from certificates.services.storage import get_root_versioned_private_key_path
    from certificates.services.revocation_service import load_authority_private_key

    now = timezone.now()
    if not authority.is_active or not authority.valid_from <= now < authority.valid_until:
        raise SubordinateCAError("Only a currently valid CA can be rotated.")
    if not new_key_password or len(new_key_password) < 12:
        raise SubordinateCAError("The new CA key password must contain at least 12 characters.")
    try:
        with authority.certificate_file.open("rb") as cert_file:
            old_certificate = x509.load_pem_x509_certificate(cert_file.read())
    except (OSError, ValueError, TypeError) as exc:
        raise SubordinateCAError("The existing CA certificate is unavailable or invalid.") from exc
    if authority.ca_type == CertificateAuthority.Type.ROOT:
        old_key = load_authority_private_key(
            authority, old_certificate, signer_password.encode("utf-8")
        )
        if old_certificate.subject != old_certificate.issuer:
            raise SubordinateCAError("The registered Root CA is not self-issued.")
        _verify_certificate_signature(old_certificate, old_certificate)
        parent = None
    else:
        parent = authority.parent
        if parent is None or not parent.is_active or not parent.can_issue:
            raise SubordinateCAError("The parent CA is unavailable for signing.")
        try:
            parent_chain = _validate_parent_chain(parent, now)
            parent_certificate = parent_chain[0][1]
            parent_key = _load_parent_private_key(parent, parent_certificate, signer_password)
            _verify_certificate_signature(old_certificate, parent_certificate)
        except SubordinateCAError:
            raise
        except (TypeError, ValueError, OSError) as exc:
            raise SubordinateCAError("Unable to validate the parent CA signer.") from exc
        attrs = {attribute.oid: attribute.value for attribute in old_certificate.subject}
        cn = attrs.get(NameOID.COMMON_NAME)
        if not cn:
            raise SubordinateCAError("The Subordinate CA certificate has no common name.")
        created = None
        try:
            with transaction.atomic():
                locked_old = CertificateAuthority.objects.select_for_update().get(pk=authority.pk)
                if (not locked_old.can_issue or not locked_old.is_active
                        or locked_old.valid_until <= timezone.now()
                        or RevocationRecord.objects.filter(revoked_authority=locked_old).exists()):
                    raise SubordinateCAError("This CA became unavailable or was already rotated.")
                created = create_subordinate_ca(
                    parent=parent,
                    name=authority.name,
                    common_name=cn,
                    organization=attrs.get(NameOID.ORGANIZATION_NAME, ""),
                    country=attrs.get(NameOID.COUNTRY_NAME, "IN"),
                    parent_password=signer_password,
                    subordinate_key_password=new_key_password,
                    rotated_from=authority,
                )
                locked_old.can_issue = False
                locked_old.save(update_fields=["can_issue"])
                AuditLog.objects.create(
                    user=actor, action="CA key rotated",
                    description=f"Subordinate CA {locked_old.serial_number} rotated to {created.serial_number}.",
                    result=AuditLog.Result.SUCCESS,
                    resource_type="CA",
                    resource_identifier=created.serial_number,
                )
            return created
        except Exception as exc:
            if created:
                try:
                    created.certificate_file.delete(save=False)
                except OSError as cleanup_error:
                    logger.error(
                        "Rotated Subordinate CA certificate cleanup failed "
                        "(error_type=%s).",
                        type(cleanup_error).__name__,
                    )
                get_subordinate_ca_private_key_path(created.serial_number).unlink(missing_ok=True)
            if isinstance(exc, SubordinateCAError):
                raise
            logger.error(
                "Subordinate CA rotation failed (error_type=%s).",
                type(exc).__name__,
            )
            raise SubordinateCAError("Unable to complete Subordinate CA rotation.") from exc

    try:
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = old_certificate.subject
        new_cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(new_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(new_key.public_key()), critical=False)
            .sign(new_key, hashes.SHA256())
        )
        _verify_certificate_signature(new_cert, new_cert)
        if new_cert.public_key().public_numbers() != new_key.public_key().public_numbers():
            raise SubordinateCAError("Rotated Root CA certificate/key validation failed.")
        serial = format(new_cert.serial_number, "X")
        key_path = get_root_versioned_private_key_path(serial)
        encrypted_key = new_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(new_key_password.encode("utf-8")),
        )
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise SubordinateCAError("Unable to prepare the rotated Root CA material.") from exc

    key_written = False
    new_authority = None
    cert_name = None
    try:
        write_private_key_exclusive(key_path, encrypted_key)
        key_written = True
        with transaction.atomic():
            locked_old = CertificateAuthority.objects.select_for_update().get(pk=authority.pk)
            if (not locked_old.can_issue or not locked_old.is_active
                    or locked_old.valid_until <= timezone.now()
                    or RevocationRecord.objects.filter(revoked_authority=locked_old).exists()):
                raise SubordinateCAError("This CA became unavailable or was already rotated.")
            new_authority = CertificateAuthority(
                name=locked_old.name, subject=new_cert.subject.rfc4514_string(),
                ca_type=CertificateAuthority.Type.ROOT, rotated_from=locked_old,
                serial_number=serial, valid_from=new_cert.not_valid_before_utc,
                valid_until=new_cert.not_valid_after_utc, is_active=True, can_issue=True,
            )
            new_authority.certificate_file.save(
                f"root_ca_{serial}.pem",
                ContentFile(new_cert.public_bytes(serialization.Encoding.PEM)),
                save=False,
            )
            cert_name = new_authority.certificate_file.name
            new_authority.save()
            locked_old.can_issue = False
            locked_old.save(update_fields=["can_issue"])
            AuditLog.objects.create(
                user=actor, action="CA key rotated",
                description=f"Root CA {locked_old.serial_number} rotated to {serial}.",
                result=AuditLog.Result.SUCCESS,
                resource_type="CA",
                resource_identifier=serial,
            )
        return new_authority
    except Exception as exc:
        if cert_name and new_authority:
            new_authority.certificate_file.storage.delete(cert_name)
        if key_written:
            key_path.unlink(missing_ok=True)
        if isinstance(exc, SubordinateCAError):
            raise
        logger.error(
            "Root CA rotation failed (error_type=%s).",
            type(exc).__name__,
        )
        raise SubordinateCAError("Unable to persist the rotated Root CA.") from exc
