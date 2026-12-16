from pathlib import Path
from cryptography import x509
from certificates.services.certificate_service import (
    verify_certificate_signature
)
project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"
# Load CA certificate
ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)
# Load a certificate issued by our CA
certificate_files = list(
    issued_dir.glob("certificate_*.pem")
)
if not certificate_files:
    raise FileNotFoundError("No issued certificate found.")
certificate = x509.load_pem_x509_certificate(
    certificate_files[0].read_bytes()
)
# Original signature verification
original_valid = verify_certificate_signature(
    certificate.signature,
    certificate.tbs_certificate_bytes,
    ca_certificate.public_key(),
    certificate.signature_hash_algorithm
)
# Simulate tampering with signed certificate data
original_data = certificate.tbs_certificate_bytes
tampered_data = (
    original_data[:-1]
    + bytes([original_data[-1] ^ 1])
)
tampered_valid = verify_certificate_signature(
    certificate.signature,
    tampered_data,
    ca_certificate.public_key(),
    certificate.signature_hash_algorithm
)
print("\n----- CERTIFICATE TAMPERING TEST -----")
print("Original Signature Valid:", original_valid)
print("Tampered Signature Valid:", tampered_valid)
if original_valid and not tampered_valid:
    print("\nRESULT: TAMPERING DETECTED")
else:
    print("\nRESULT: TEST FAILED")
