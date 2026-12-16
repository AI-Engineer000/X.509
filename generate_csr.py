from getpass import getpass
from certificates.services.csr_service import create_csr

common_name = input("Enter applicant name: ")
organization = input("Enter organization: ")
country = input("Enter country code (e.g. IN): ")

password = getpass("Enter a password for applicant's private key: ")

if len(password) < 12:
    raise ValueError("Password must be at least 12 characters.")

csr = create_csr(
    common_name,
    organization,
    country,
    password.encode("utf-8")
)
print("\nCSR generated successfully!")
print("Subject: ", csr.subject.rfc4514_string())
print("CSR Signature Valid:", csr.is_signature_valid)
