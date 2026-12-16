from getpass import getpass
from pathlib import Path
from cryptography import x509
from certificates.services.revocation_service import (
    generate_signed_crl
)
project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"

# Load Root CA certificate
ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)

# Get CA password
ca_password = getpass(
    "Enter Root CA private-key password: "
)

# Generate signed CRL
crl, crl_path = generate_signed_crl(
    ca_certificate,
    ca_password.encode("utf-8")
)

print("\n----- CRL GENERATED SUCCESSFULLY -----")
print("Issuer:", crl.issuer.rfc4514_string())
print("Revoked Certificates:", len(crl))
print("Last Update:", crl.last_update_utc)
print("Next Update:", crl.next_update_utc)
print("Signature Algorithm:", crl.signature_hash_algorithm.name)
print("CRL Location:", crl_path)
