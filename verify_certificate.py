from pathlib import Path
from cryptography import x509
from certificates.services.certificate_service import verify_certificate

project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"
issued_dir = project_root / "issued_certificates"

# Load ROOT CA certificates
ca_data = (secrets_dir / "root_ca_certificate.pem").read_bytes()

ca_certificate = x509.load_pem_x509_certificate(ca_data)

# Find the latest issued certificate
certificate_files = sorted(
    issued_dir.glob("certificate_*.pem"),
    key=lambda path: path.stat().st_mtime,
    reverse=True
)
if not certificate_files:
    raise FileNotFoundError("No isssued Certificate Found.")
certificate_path = certificate_files[0]

# Load Issued Certificate
certificate_data = certificate_path.read_bytes()
certificate = x509.load_pem_x509_certificate(
    certificate_data
)
print("CA Public Key Type:", type(ca_certificate.public_key()))
print("Is RSA Key:", isinstance(
    ca_certificate.public_key(),
    __import__("cryptography").hazmat.primitives.asymmetric.rsa.RSAPublicKey
))
# verify certificate
results = verify_certificate(
    certificate,
    ca_certificate
)
print("\n----- X.509 Certificate Verification -----")
print("Subject:", certificate.subject.rfc4514_string())
print("Issuer:", certificate.issuer.rfc4514_string())
print("Serial Number:", certificate.serial_number)
print("\n----- VERIFICATION RESULTS -----")

for check, result in results.items():
    print(f"{check}: {result}")

print("\nCertificate Status:",
      "VALID" if results["overall_valid"] else "INVALID")
