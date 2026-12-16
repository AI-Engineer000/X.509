from datetime import datetime, timedelta, timezone
from pathlib import Path
from django.conf import settings
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from .storage import (
    ensure_protected_parent,
    get_ca_certificate_path,
    get_ca_private_key_path,
    write_private_key,
    get_authority_private_key_path,
)


def create_root_ca(password: bytes):
    if not isinstance(password, bytes) or not password:
        raise ValueError(
            "A non-empty byte password is required for the CA key.")

    ca_key_path = get_ca_private_key_path()
    ca_certificate_path = get_ca_certificate_path()
    if ca_key_path.exists() or ca_certificate_path.exists():
        raise FileExistsError(
            "CA key or certificate already exists; refusing to overwrite it."
        )
    ensure_protected_parent(ca_key_path)
    ensure_protected_parent(ca_certificate_path)

    # 1. Generate RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    # 2. Define Root CA identity
    subject = issuer = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME, "IN"
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME, "X509 Project"
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME, "X509 Demonstration Root CA"
        ),
    ])

    # 3. Build the Root CA certificate
    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=1
            ),
            critical=True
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
                decipher_only=False
            ),
            critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False
        )
        .sign(
            private_key=private_key,
            algorithm=hashes.SHA256()
        )
    )

    # 5. Save encrypted private key
    key_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password
        )
    )

    write_private_key(ca_key_path, key_data)

    # 6. Save public certificate
    certificate_data = certificate.public_bytes(
        serialization.Encoding.PEM
    )

    ca_certificate_path.write_bytes(certificate_data)

    return certificate


def verify_root_ca_signature(certificate):
    public_key = certificate.public_key()
    try:
        public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm
        )
        return True
    except Exception:
        return False


def issue_certificate(csr, ca_password, authority=None):

    # 1. Verify applicant's CSR signature
    if not csr.is_signature_valid:
        raise ValueError("CSR signature verification failed.")

    # Preserve the legacy configured Root CA call while allowing issuance and
    # renewal under a registered, versioned CA (including Subordinate CAs).
    if authority is None:
        ca_key_path = get_ca_private_key_path()
        ca_cert_path = get_ca_certificate_path()
    else:
        from django.utils import timezone as django_timezone
        if (not authority.is_active or not authority.can_issue
                or not authority.valid_from <= django_timezone.now() < authority.valid_until):
            raise ValueError("Selected issuing CA is inactive or outside its validity period.")
        from certificates.models import RevocationRecord
        if RevocationRecord.objects.filter(revoked_authority=authority).exists():
            raise ValueError("A revoked CA cannot issue or renew certificates.")
        ca_key_path = get_authority_private_key_path(authority)
        if not authority.certificate_file:
            raise FileNotFoundError("Selected CA certificate is unavailable.")
        # FileField storage can be remote; load the registered public cert below.
        ca_cert_path = None

    if not ca_key_path.exists() or (ca_cert_path is not None and not ca_cert_path.exists()):
        raise FileNotFoundError("Root CA files are missing.")

    # 3. Load encrypted Root CA private key
    ca_private_key = serialization.load_pem_private_key(
        ca_key_path.read_bytes(),
        ca_password
    )

    # 4. Load Root CA certificate
    if authority is None:
        ca_certificate = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    else:
        with authority.certificate_file.open("rb") as ca_file:
            ca_certificate = x509.load_pem_x509_certificate(ca_file.read())
        if authority.serial_number != format(ca_certificate.serial_number, "X"):
            raise ValueError("Registered CA serial does not match its certificate.")

    # Verify the authority certificate and its registered parent relationship.
    if authority is None or authority.ca_type == "ROOT":
        if not verify_root_ca_signature(ca_certificate):
            raise ValueError("Root CA certificate signature is invalid.")
    else:
        from .subordinate_ca_service import _validate_parent_chain, SubordinateCAError
        from .revocation_service import _verify_signed_data
        if authority.parent_id is None or ca_certificate.issuer.rfc4514_string() != authority.parent.subject:
            raise ValueError("Subordinate CA issuer does not match its registered parent.")
        try:
            parent_chain = _validate_parent_chain(
                authority.parent, datetime.now(timezone.utc), require_issuer=False
            )
            parent_certificate = parent_chain[0][1]
        except (OSError, ValueError, TypeError, SubordinateCAError) as exc:
            raise ValueError("Parent CA certificate is unavailable or invalid.") from exc
        if (not _verify_signed_data(ca_certificate, parent_certificate.public_key())
                or ca_certificate.not_valid_before_utc < parent_certificate.not_valid_before_utc
                or ca_certificate.not_valid_after_utc > parent_certificate.not_valid_after_utc):
            raise ValueError("Subordinate CA chain or validity is invalid.")

    # 6. Check that the private key matches the CA certificate
    if (
        ca_private_key.public_key().public_numbers()
        != ca_certificate.public_key().public_numbers()
    ):
        raise ValueError("Root CA private key does not match its certificate.")

    # 7. Confirm that this certificate is authorized as a CA
    constraints = ca_certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    key_usage = ca_certificate.extensions.get_extension_for_class(
        x509.KeyUsage
    ).value

    if not constraints.ca or not key_usage.key_cert_sign or not key_usage.crl_sign:
        raise ValueError("Selected CA is not authorized to issue certificates and CRLs.")
    if authority is not None and (
        authority.serial_number != format(ca_certificate.serial_number, "X")
        or (authority.subject and authority.subject != ca_certificate.subject.rfc4514_string())
        or ca_certificate.not_valid_before_utc != authority.valid_from
        or ca_certificate.not_valid_after_utc != authority.valid_until
    ):
        raise ValueError("Registered CA metadata does not match its certificate.")
    now = datetime.now(timezone.utc)
    if not ca_certificate.not_valid_before_utc <= now < ca_certificate.not_valid_after_utc:
        raise ValueError("Issuing CA certificate is outside its validity period.")

    # 8. Generate the applicant's X.509 certificate
    not_after = min(now + timedelta(days=365), ca_certificate.not_valid_after_utc)
    if not_after <= now:
        raise ValueError("Issuing CA has insufficient remaining validity.")

    certificate = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_certificate.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None
            ),
            critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False
            ),
            critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                csr.public_key()
            ),
            critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_certificate.public_key()
            ),
            critical=False
        )
        .sign(
            private_key=ca_private_key,
            algorithm=hashes.SHA256()
        )
    )

    # 9. Save a temporary staging copy; Django storage keeps the final copy.
    project_root = Path(settings.BASE_DIR)
    issued_dir = project_root / "issued_certificates"
    issued_dir.mkdir(parents=True, exist_ok=True)

    certificate_path = (
        issued_dir / f"certificate_{certificate.serial_number}.pem"
    )

    certificate_path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )

    return certificate, certificate_path


def verify_certificate_signature(
    signature,
    tbs_certificate_bytes,
    public_key,
    hash_algorithm
):
    try:
        public_key.verify(
            signature,
            tbs_certificate_bytes,
            padding.PKCS1v15(),
            hash_algorithm
        )
        return True

    except InvalidSignature:
        return False


def verify_certificate(certificate, ca_certificate):
    # 1. Check Root CA certificate
    if not verify_root_ca_signature(ca_certificate):
        raise ValueError("Root CA certificate signature is invalid.")
    # 2. Check whether  the issuer matches the ROOT CA
    issuer_matches = (
        certificate.issuer == ca_certificate.subject
    )
    # 3. Verify certificate's digital signature
    ca_public_key = ca_certificate.public_key()

    signature_valid = verify_certificate_signature(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        ca_public_key,
        certificate.signature_hash_algorithm
    )

    # 4. Check Signature validity Period
    now = datetime.now(timezone.utc)
    currently_valid = (
        certificate.not_valid_before_utc
        <= now
        <= certificate.not_valid_after_utc
    )
    # 5. Inspect certificate constraints
    basic_constraints = certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    key_usage = certificate.extensions.get_extension_for_class(
        x509.KeyUsage
    ).value

    is_end_entity = not basic_constraints.ca
    allows_digital_signature = key_usage.digital_signature

    # 6. Determine overall result
    is_valid = (
        issuer_matches
        and signature_valid
        and currently_valid
        and is_end_entity
        and allows_digital_signature
    )
    return {
        "issuer_matches": issuer_matches,
        "signature_valid": signature_valid,
        "currently_valid": currently_valid,
        "is_end_entity": is_end_entity,
        "digital_signature_allowed": allows_digital_signature,
        "overall_valid": is_valid
    }
