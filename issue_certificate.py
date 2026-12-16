from getpass import getpass
from pathlib import Path

from cryptography import x509

from certificates.services.certificate_service import issue_certificate


project_root = Path(__file__).resolve().parent

csr_path = (
    project_root / "local_secrets" / "applicant_request.csr.pem"
)

# Load applicant's CSR
csr_data = csr_path.read_bytes()
csr = x509.load_pem_x509_csr(csr_data)

# Ask for Root CA private-key password
ca_password = getpass("Enter Root CA private-key password: ")

# Issue certificate
certificate, certificate_path = issue_certificate(
    csr,
    ca_password.encode("utf-8")
)

print("\nCertificate issued successfully!")
print("Subject:", certificate.subject.rfc4514_string())
print("Issuer:", certificate.issuer.rfc4514_string())
print("Serial Number:", certificate.serial_number)
print("Signature Algorithm:", certificate.signature_hash_algorithm.name)
print("Valid Until:", certificate.not_valid_after_utc)
print("Certificate saved at:", certificate_path)
