from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from certificates.services.certificate_service import (
    verify_certificate_signature
)


project_root = Path(__file__).resolve().parent

secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"

ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)

certificate_path = next(
    issued_dir.glob("certificate_*.pem")
)

certificate = x509.load_pem_x509_certificate(
    certificate_path.read_bytes()
)

# Generate an unrelated RSA key pair
unrelated_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

wrong_public_key = unrelated_private_key.public_key()

# Verify using the wrong public key
result = verify_certificate_signature(
    certificate.signature,
    certificate.tbs_certificate_bytes,
    wrong_public_key,
    certificate.signature_hash_algorithm
)

print("\n----- WRONG CA KEY TEST -----")
print("Correct CA:", ca_certificate.subject.rfc4514_string())
print("Signature Valid With Wrong Key:", result)

if not result:
    print("\nRESULT: UNAUTHORIZED KEY REJECTED")
else:
    print("\nRESULT: TEST FAILED")
