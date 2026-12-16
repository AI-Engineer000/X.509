import os
from datetime import datetime, timedelta, timezone

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db.models import Q
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    padding,
    rsa,
)
from cryptography.x509 import ocsp

from .storage import (
    get_authority_private_key_path,
)


REASON_FLAGS = {
    "key_compromise": x509.ReasonFlags.key_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
}


class RevocationError(ValueError):
    pass


def next_crl_number():
    """Reserve a globally unique CRL number under a database row lock."""
    from django.db import IntegrityError, transaction
    from django.db.models import Max
    from certificates.models import CRLNumberSequence, CRLRecord

    with transaction.atomic():
        try:
            sequence = CRLNumberSequence.objects.select_for_update().get(pk=1)
        except CRLNumberSequence.DoesNotExist:
            try:
                with transaction.atomic():
                    sequence = CRLNumberSequence.objects.create(pk=1)
            except IntegrityError:
                sequence = CRLNumberSequence.objects.select_for_update().get(pk=1)
        current_max = CRLRecord.objects.aggregate(value=Max("crl_number"))["value"] or 0
        sequence.value = max(sequence.value, current_max) + 1
        sequence.save(update_fields=["value"])
        return sequence.value


def _authority_key_path(authority):
    return get_authority_private_key_path(authority)


def load_authority_private_key(authority, ca_certificate, password):
    try:
        private_key = serialization.load_pem_private_key(
            _authority_key_path(authority).read_bytes(),
            password,
        )
    except (
        OSError,
        TypeError,
        ValueError,
        UnsupportedAlgorithm,
        ImproperlyConfigured,
    ) as exc:
        raise RevocationError(
            "Unable to unlock the selected CA private key."
        ) from exc

    if private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ) != ca_certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ):
        raise RevocationError("CA private key does not match its certificate.")
    return private_key


def _verify_signed_data(signed_object, public_key):
    try:
        signature = signed_object.signature
        data = signed_object.tbs_certificate_bytes if hasattr(
            signed_object, "tbs_certificate_bytes"
        ) else signed_object.tbs_certlist_bytes
        hash_algorithm = signed_object.signature_hash_algorithm
        parameters = getattr(
            signed_object,
            "signature_algorithm_parameters",
            None,
        )
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                data,
                parameters or padding.PKCS1v15(),
                hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                signature,
                data,
                parameters or ec.ECDSA(hash_algorithm),
            )
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(signature, data, hash_algorithm)
        elif isinstance(
            public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            public_key.verify(signature, data)
        else:
            return False
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm):
        return False
    return True


def validate_revocation(certificate, authority, ca_certificate, password, reason):
    from certificates.models import RevocationRecord
    if reason == "certificate_hold":
        raise RevocationError("Use the suspension action to place a certificate on certificateHold.")
    if reason not in REASON_FLAGS:
        raise RevocationError("Invalid revocation reason.")
    now = datetime.now(timezone.utc)
    if (
        authority.subject
        and authority.subject != ca_certificate.subject.rfc4514_string()
    ):
        raise RevocationError("The selected CA certificate does not match its registry entry.")
    if authority.serial_number != format(ca_certificate.serial_number, "X"):
        raise RevocationError("The selected CA serial does not match its registry entry.")
    if certificate.issuer != ca_certificate.subject:
        raise RevocationError("Certificate was not issued by the selected CA.")
    if not (
        ca_certificate.not_valid_before_utc
        <= now
        < ca_certificate.not_valid_after_utc
    ):
        raise RevocationError("The issuing CA certificate is outside its validity period.")
    if not _verify_signed_data(certificate, ca_certificate.public_key()):
        raise RevocationError("Certificate signature verification failed.")
    if (not authority.is_active or RevocationRecord.objects.filter(revoked_authority=authority).exists()) or not (
        authority.valid_from <= now < authority.valid_until
    ):
        raise RevocationError("The selected issuing CA is not currently valid.")
    try:
        constraints = ca_certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        key_usage = ca_certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise RevocationError("Required CA certificate extensions are missing.") from exc
    if not constraints.ca or not key_usage.crl_sign:
        raise RevocationError("The selected CA is not authorized to sign CRLs.")
    load_authority_private_key(
        authority,
        ca_certificate,
        password.encode("utf-8") if isinstance(password, str) else password,
    )
    return {
        "serial_number": format(certificate.serial_number, "X"),
        "subject": certificate.subject.rfc4514_string(),
        "reason": reason,
        "revoked_at": now,
    }


def generate_signed_crl(authority, ca_certificate, ca_password, records, crl_number, suspensions=()):
    from certificates.models import RevocationRecord
    now = datetime.now(timezone.utc)
    if not isinstance(crl_number, int) or crl_number < 1:
        raise RevocationError("CRL number must be a positive integer.")
    if (
        authority.subject
        and authority.subject != ca_certificate.subject.rfc4514_string()
    ):
        raise RevocationError("The CA certificate does not match its registry entry.")
    if authority.serial_number != format(ca_certificate.serial_number, "X"):
        raise RevocationError("The CA serial does not match its registry entry.")
    if not (
        ca_certificate.not_valid_before_utc
        <= now
        < ca_certificate.not_valid_after_utc
    ):
        raise RevocationError("The CA certificate is outside its validity period.")
    if (not authority.is_active or RevocationRecord.objects.filter(revoked_authority=authority).exists()) or not (
        authority.valid_from <= now < authority.valid_until
    ):
        raise RevocationError("The selected issuing CA is not currently valid.")
    try:
        constraints = ca_certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        key_usage = ca_certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise RevocationError("Required CA certificate extensions are missing.") from exc
    if not constraints.ca or not key_usage.crl_sign:
        raise RevocationError("The selected CA is not authorized to sign CRLs.")

    password = (
        ca_password.encode("utf-8")
        if isinstance(ca_password, str)
        else ca_password
    )
    private_key = load_authority_private_key(
        authority,
        ca_certificate,
        password,
    )
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_certificate.subject)
        .last_update(now - timedelta(minutes=1))
        .next_update(now + timedelta(days=1))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_certificate.public_key()
            ),
            critical=False,
        )
    )
    for record in records:
        reason_flag = REASON_FLAGS.get(record.reason)
        if reason_flag is None:
            raise RevocationError(
                f"Unsupported revocation reason: {record.reason}"
            )
        target = record.certificate or record.revoked_authority
        serial_number = int(target.serial_number, 16)
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial_number)
            .revocation_date(record.revoked_at)
            .add_extension(
                x509.CRLReason(reason_flag),
                critical=False,
            )
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)

    for suspension in suspensions:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(suspension.certificate.serial_number, 16))
            .revocation_date(suspension.suspended_at)
            .add_extension(
                x509.CRLReason(x509.ReasonFlags.certificate_hold),
                critical=False,
            )
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)

    return builder.sign(private_key=private_key, algorithm=hashes.SHA256())


def verify_crl(crl, ca_certificate, now=None):
    now = now or datetime.now(timezone.utc)
    if crl.issuer != ca_certificate.subject:
        return False, "CRL issuer does not match the issuing CA."
    if crl.last_update_utc > now or crl.next_update_utc <= now:
        return False, "CRL is outside its validity period."
    if not _verify_signed_data(crl, ca_certificate.public_key()):
        return False, "CRL signature is invalid."
    return True, ""


def check_serial_revocation(serial_number, authority, ca_certificate, now=None):
    from certificates.models import (
        CRLRecord,
        Certificate,
        RevocationRecord,
        CertificateSuspension,
    )

    now = now or datetime.now(timezone.utc)
    serial_hex = (
        format(serial_number, "X")
        if isinstance(serial_number, int)
        else str(serial_number).upper()
    )
    certificate_record = Certificate.objects.filter(
        serial_number__iexact=serial_hex,
        authority=authority,
    ).first()
    is_revoked = (
        certificate_record is not None
        and certificate_record.status == Certificate.Status.REVOKED
    )
    is_suspended = (
        certificate_record is not None
        and certificate_record.status == Certificate.Status.SUSPENDED
    )
    revocation_record = RevocationRecord.objects.filter(
        Q(
            certificate__serial_number__iexact=serial_hex,
            certificate__authority=authority,
        )
        | Q(
            revoked_authority__serial_number__iexact=serial_hex,
            revoked_authority__parent=authority,
        )
    ).first()
    if is_revoked or revocation_record:
        return {
            "status": "REVOKED",
            "message": "Certificate is revoked.",
            "revoked_at": (
                revocation_record.revoked_at if revocation_record else None
            ),
            "reason": (
                REASON_FLAGS.get(revocation_record.reason)
                if revocation_record
                else None
            ),
        }
    if is_suspended:
        return {
            "status": "SUSPENDED",
            "message": "Certificate is suspended.",
            "revoked_at": None,
            "reason": x509.ReasonFlags.certificate_hold,
        }

    active_suspension = CertificateSuspension.objects.filter(
        certificate__serial_number__iexact=serial_hex,
        certificate__authority=authority,
        reactivated_at__isnull=True,
    ).first()
    if active_suspension:
        return {
            "status": "SUSPENDED",
            "message": "Certificate is suspended.",
            "revoked_at": active_suspension.suspended_at,
            "reason": x509.ReasonFlags.certificate_hold,
        }

    latest_crl = (
        CRLRecord.objects.filter(authority=authority)
        .order_by("-generated_at", "-pk")
        .first()
    )
    if latest_crl:
        if not latest_crl.crl_file:
            return {
                "status": "INVALID",
                "message": "The issuer CRL file is missing.",
            }
        try:
            with latest_crl.crl_file.open("rb") as crl_file:
                crl = x509.load_pem_x509_crl(crl_file.read())
        except (OSError, ValueError, TypeError):
            return {"status": "INVALID", "message": "The issuer CRL is unreadable."}
        valid, message = verify_crl(crl, ca_certificate, now)
        if not valid:
            return {"status": "INVALID", "message": message}
        revoked = crl.get_revoked_certificate_by_serial_number(
            int(serial_hex, 16)
        )
        if revoked:
            try:
                reason = revoked.extensions.get_extension_for_class(
                    x509.CRLReason
                ).value.reason
            except x509.ExtensionNotFound:
                reason = None
            suspended = reason == x509.ReasonFlags.certificate_hold
            return {
                "status": "SUSPENDED" if suspended else "REVOKED",
                "message": "Certificate is suspended." if suspended else "Certificate is revoked.",
                "revoked_at": revoked.revocation_date_utc,
                "reason": reason,
            }
        return {
            "status": "GOOD",
            "message": "Not listed in the current issuer CRL.",
            "revoked_at": None,
            "reason": None,
        }
    if certificate_record:
        return {
            "status": "GOOD",
            "message": "Certificate is not revoked in the registry.",
            "revoked_at": None,
            "reason": None,
        }
    return {
        "status": "UNKNOWN",
        "message": "No issuer CRL or local revocation record is available.",
        "revoked_at": None,
        "reason": None,
    }


def check_certificate_revocation(certificate, authority, ca_certificate, now=None):
    return check_serial_revocation(
        certificate.serial_number,
        authority,
        ca_certificate,
        now,
    )


def _der_value(data, offset):
    tag = data[offset]
    offset += 1
    first_length = data[offset]
    offset += 1
    if first_length & 0x80:
        length_size = first_length & 0x7F
        length = int.from_bytes(data[offset:offset + length_size], "big")
        offset += length_size
    else:
        length = first_length
    return tag, data[offset:offset + length], offset + length


def _issuer_hashes(certificate, algorithm):
    encoded_name = certificate.subject.public_bytes()
    name_hash = hashes.Hash(algorithm)
    name_hash.update(encoded_name)

    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _, sequence, _ = _der_value(spki, 0)
    _, _, key_offset = _der_value(sequence, 0)
    tag, bit_string, _ = _der_value(sequence, key_offset)
    if tag != 0x03 or not bit_string or bit_string[0] != 0:
        raise RevocationError("Unsupported CA SubjectPublicKeyInfo encoding.")
    key_hash = hashes.Hash(algorithm)
    key_hash.update(bit_string[1:])
    return name_hash.finalize(), key_hash.finalize()


def _configured_ocsp_password(authority):
    passwords = getattr(settings, "X509_OCSP_CA_KEY_PASSWORDS", {})
    if not isinstance(passwords, dict):
        raise RevocationError(
            "OCSP issuer password configuration must be a mapping."
        )
    password = passwords.get(authority.serial_number)
    if password is None:
        env_name = f"X509_OCSP_CA_PASSWORD_{authority.serial_number}"
        password = os.environ.get(env_name)
    if not isinstance(password, str) or not password:
        raise RevocationError(
            "OCSP signing is not configured for the selected issuing CA."
        )
    return password


def build_ocsp_response(request_bytes, authorities):
    try:
        request = ocsp.load_der_ocsp_request(request_bytes)
    except (ValueError, TypeError) as exc:
        raise RevocationError("Malformed DER OCSP request.") from exc

    issuer = None
    issuer_certificate = None
    for authority in authorities:
        if not authority.certificate_file:
            continue
        try:
            with authority.certificate_file.open("rb") as cert_file:
                candidate = x509.load_pem_x509_certificate(cert_file.read())
            expected_name, expected_key = _issuer_hashes(
                candidate,
                request.hash_algorithm,
            )
        except (
            OSError,
            ValueError,
            TypeError,
            RevocationError,
            UnsupportedAlgorithm,
        ):
            continue
        if (
            expected_name == request.issuer_name_hash
            and expected_key == request.issuer_key_hash
        ):
            issuer = authority
            issuer_certificate = candidate
            break
    if issuer is None:
        return ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED
        )

    from certificates.models import RevocationRecord
    if (not issuer.is_active
            or RevocationRecord.objects.filter(revoked_authority=issuer).exists()
            or not issuer.valid_from <= datetime.now(timezone.utc) < issuer.valid_until):
        return ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED
        )

    now = datetime.now(timezone.utc)
    status_result = check_serial_revocation(
        request.serial_number,
        issuer,
        issuer_certificate,
        now,
    )
    revocation_status = status_result["status"]
    revoked_at = status_result.get("revoked_at")
    reason = status_result.get("reason")
    if revocation_status == "INVALID":
        raise RevocationError(status_result["message"])

    statuses = {
        "GOOD": ocsp.OCSPCertStatus.GOOD,
        "REVOKED": ocsp.OCSPCertStatus.REVOKED,
        "SUSPENDED": ocsp.OCSPCertStatus.REVOKED,
        "UNKNOWN": ocsp.OCSPCertStatus.UNKNOWN,
    }
    if revocation_status == "SUSPENDED":
        revocation_status = "REVOKED"
    builder = (
        ocsp.OCSPResponseBuilder()
        .add_response_by_hash(
            request.issuer_name_hash,
            request.issuer_key_hash,
            request.serial_number,
            request.hash_algorithm,
            statuses[revocation_status],
            now - timedelta(minutes=1),
            now + timedelta(hours=4),
            revoked_at if revocation_status == "REVOKED" else None,
            reason if revocation_status == "REVOKED" else None,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, issuer_certificate)
    )
    try:
        nonce = request.extensions.get_extension_for_class(
            x509.OCSPNonce
        ).value
    except x509.ExtensionNotFound:
        nonce = None
    if nonce:
        builder = builder.add_extension(nonce, critical=False)

    private_key = load_authority_private_key(
        issuer,
        issuer_certificate,
        _configured_ocsp_password(issuer).encode("utf-8"),
    )
    try:
        return builder.sign(private_key, hashes.SHA256())
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise RevocationError("Unable to sign the OCSP response.") from exc
