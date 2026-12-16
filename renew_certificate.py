
import json
from getpass import getpass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

from certificates.services.csr_service import create_renewal_csr
from certificates.services.certificate_service import issue_certificate


project_root = Path(__file__).resolve().parent

secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"

# Load CA certificate
ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)

# Load revocation records
revocations_path = secrets_dir / "revocations.json"

if revocations_path.exists():
    records = json.loads(
        revocations_path.read_text(encoding="utf-8")
    )
else:
    records = []

revoked_serials = {
    record["serial_number"] for record in records
}

# List issued certificates
certificate_files = list(
    issued_dir.glob("certificate_*.pem")
)

print("\n----- CERTIFICATES AVAILABLE -----")

certificates = {}

for path in certificate_files:

    cert = x509.load_pem_x509_certificate(path.read_bytes())

    certificates[str(cert.serial_number)] = cert

    print("\nSubject:", cert.subject.rfc4514_string())
    print("Serial Number:", cert.serial_number)

# Select certificate
serial = input("\nEnter certificate serial number: ").strip()

if serial not in certificates:
    raise ValueError("Certificate not found.")

old_certificate = certificates[serial]

# Check issuer
if old_certificate.issuer != ca_certificate.subject:
    raise ValueError("Certificate was not issued by this Root CA.")

# Block revoked certificates
if serial in revoked_serials:
    raise ValueError("Revoked certificates cannot be renewed.")

# Check expiry eligibility
now = datetime.now(timezone.utc)

if now < old_certificate.not_valid_before_utc:
    raise ValueError("Certificate is not yet valid.")

days_remaining = (
    old_certificate.not_valid_after_utc - now
).days

if days_remaining > 30:
    raise ValueError(
        "Renewal is not yet due. Certificate has more than 30 days remaining."
    )

print("\nCertificate is eligible for renewal.")

# Obtain subject details for identity re-verification
common_name = input("Enter verified applicant name: ").strip()
organization = input("Enter verified organization: ").strip()
country = input("Enter country code: ").strip().upper()

if not common_name or not organization or len(country) != 2:
    raise ValueError("Invalid subject details.")

applicant_password = getpass(
    "Create password for new private key: "
)

if len(applicant_password) < 12:
    raise ValueError("Password must be at least 12 characters.")

# Generate fresh CSR and key
csr, key_path, csr_path = create_renewal_csr(
    common_name,
    organization,
    country,
    applicant_password.encode("utf-8")
)

if not csr.is_signature_valid:
    raise ValueError("New CSR signature is invalid.")

# CA issuance
ca_password = getpass("Enter Root CA private-key password: ")

new_certificate, new_path = issue_certificate(
    csr,
    ca_password.encode("utf-8")
)

print("\n----- RENEWAL SUCCESSFUL -----")
print("Old Serial Number:", serial)
print("New Serial Number:", new_certificate.serial_number)
print("New Certificate:", new_path)
print("New Private Key:", key_path)
print("New CSR:", csr_path)
print("New Expiry:", new_certificate.not_valid_after_utc)
