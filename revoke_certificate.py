from getpass import getpass
from pathlib import Path

from cryptography import x509

from certificates.services.revocation_service import record_revocation


project_root = Path(__file__).resolve().parent

secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"

ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)

# Find issued certificates
certificate_files = list(
    issued_dir.glob("certificate_*.pem")
)

if not certificate_files:
    raise FileNotFoundError("No issued certificates found.")

print("\n----- ISSUED CERTIFICATES -----")

certificates = {}

for path in certificate_files:
    certificate = x509.load_pem_x509_certificate(path.read_bytes())

    certificates[str(certificate.serial_number)] = certificate

    print("\nSubject:", certificate.subject.rfc4514_string())
    print("Serial Number:", certificate.serial_number)

# Select certificate
serial_number = input("\nEnter certificate serial number: ").strip()

if serial_number not in certificates:
    raise ValueError("Certificate serial number not found.")

certificate = certificates[serial_number]

# Select revocation reason
print("\nRevocation Reasons:")
print("1. key_compromise")
print("2. ca_compromise")
print("3. affiliation_changed")
print("4. superseded")
print("5. cessation_of_operation")
print("6. certificate_hold")

reason_options = {
    "1": "key_compromise",
    "2": "ca_compromise",
    "3": "affiliation_changed",
    "4": "superseded",
    "5": "cessation_of_operation",
    "6": "certificate_hold"
}

choice = input("\nSelect reason (1-6): ").strip()

if choice not in reason_options:
    raise ValueError("Invalid reason selection.")

reason = reason_options[choice]

ca_password = getpass("Enter Root CA private-key password: ")

# Record revocation
result = record_revocation(
    certificate,
    ca_certificate,
    ca_password.encode("utf-8"),
    reason
)

print("\nCertificate revoked successfully!")
print("Subject:", result["subject"])
print("Serial Number:", result["serial_number"])
print("Reason:", result["reason"])
print("Revoked At:", result["revoked_at"])
