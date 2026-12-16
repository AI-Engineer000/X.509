from datetime import datetime
from pathlib import Path
import secrets
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def create_csr(common_name, organization, country, password):
    # 1. Generate applicant's RSA private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    # 2. Define applicant's identity
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    # 3. Create and sign the CSR
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(
            private_key,
            hashes.SHA256()
        )
    )

    # 4. Define storage location
    project_root = Path(__file__).resolve().parents[2]
    output_dir = project_root / "local_secrets"
    output_dir.mkdir(exist_ok=True)

    private_key_path = output_dir / "applicant_private_key.pem"
    csr_path = output_dir / "applicant_request.csr.pem"

    # Prevent accidental overwriting
    if private_key_path.exists() or csr_path.exists():
        raise FileExistsError(
            "Applicant files already exist. "
            "Do not overwrite an existing key pair."
        )

    # 5. Save encrypted private key
    key_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password
        )
    )

    private_key_path.write_bytes(key_data)

    # 6. Save public CSR
    csr_data = csr.public_bytes(
        serialization.Encoding.PEM
    )

    csr_path.write_bytes(csr_data)

    return csr


def verify_csr(csr_object):

    try:
        return csr_object.is_signature_valid

    except (ValueError, TypeError):
        return False

# renewal ke liye fresh CSR


def create_renewal_csr(common_name, organization, country, password):
    project_root = Path(__file__).resolve().parents[2]
    secrets_dir = project_root / "local_secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    # Generate a unique identifier so existing keys are not overwritten
    unique_id = secrets.token_hex(4)

    key_path = secrets_dir / f"renewal_key_{unique_id}.pem"
    csr_path = secrets_dir / f"renewal_request_{unique_id}.csr.pem"

    # Generate a fresh RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    # Define Certificate Subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COUNTRY_NAME, country)
    ])
    # Create and sign CSR
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(private_key, hashes.SHA256())
    )
    # Save new private key with encryption
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                password
            )
        )
    )
    # Save CSR
    csr_path.write_bytes(
        csr.public_bytes(serialization.Encoding.PEM)
    )
    return csr, key_path, csr_path
