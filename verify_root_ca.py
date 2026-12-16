
from pathlib import Path

from cryptography import x509
from certificates.services.certificate_service import (
    verify_root_ca_signature
)

# Locate the saved certificate
project_root = Path(__file__).resolve().parent
certificate_path = (
    project_root / "local_secrets" / "root_ca_certificate.pem"
)

# Load the certificate
certificate_data = certificate_path.read_bytes()

certificate = x509.load_pem_x509_certificate(
    certificate_data
)

# Verify its digital signature
is_valid = verify_root_ca_signature(certificate)

print("Certificate Subject:", certificate.subject)
print("Issuer:", certificate.issuer)
print("Signature Valid:", is_valid)
print("Hash Algorithm:", certificate.signature_hash_algorithm.name)
