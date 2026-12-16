from pathlib import Path
from cryptography import x509
project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"
# Load Root CA certificate
ca_certificate = x509.load_pem_x509_certificate(
    (secrets_dir / "root_ca_certificate.pem").read_bytes()
)
# Load generated CRL
crl = x509.load_pem_x509_crl(
    (issued_dir / "root_ca.crl.pem").read_bytes()
)
# Verify issuer and signature
issuer_matches = crl.issuer == ca_certificate.subject
signature_valid = crl.is_signature_valid(
    ca_certificate.public_key()
)

print("\n----- CRL VERIFICATION -----")
print("Issuer Matches:", issuer_matches)
print("CRL Signature Valid:", signature_valid)
print("Revoked Certificates:", len(crl))

if issuer_matches and signature_valid:
    print("\nCRL Status: VALID")
else:
    print("\nCRL Status: INVALID")

# Check certificate revocation status
certificate_files = list(issued_dir.glob("certificate_*.pem"))

if not certificate_files:
    raise FileNotFoundError("No issued certificates found.")

certificate = x509.load_pem_x509_certificate(
    certificate_files[0].read_bytes()
)

revoked_entry = crl.get_revoked_certificate_by_serial_number(
    certificate.serial_number
)

if revoked_entry:
    print("\nCertificate Status: REVOKED")
    print("Serial Number:", revoked_entry.serial_number)
    print("Revocation Date:", revoked_entry.revocation_date_utc)
else:
    print("\nCertificate Status: NOT REVOKED")
