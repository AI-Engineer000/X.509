from getpass import getpass
from certificates.services.csr_service import create_renewal_csr
from certificates.services.certificate_service import issue_certificate

print("\n     Replacement Certificate Request          ")
print("This demo requires separate identity verification")
print("Entering these details alone does not prove identity.\n")

common_name = input("Enter applicant name: ").strip()
organization = input("Enter Organization: ").strip()
country = input("Enter Country Code (e.g.IN): ").strip().upper()

if not common_name or not organization or len(country) != 2:
    raise ValueError("Plese enter valid subject details.")

applicant_password = getpass(
    "Create password for new private key: "
)
if len(applicant_password) < 12:
    raise ValueError("Use a password of at least 12 characters.")

# Generate fresh key pair and CSR
csr, key_path, csr_path = create_renewal_csr(
    common_name,
    organization,
    country,
    applicant_password.encode("utf-8")
)

print("\nNew CSR generated.")
print("CSR Signature Valid:", csr.is_signature_valid)
print("Private Key:", key_path.name)
print("CSR File:", csr_path.name)

# CA approval and issuance
ca_password = getpass("Enter Root CA private-key password: ")

certificate, certificate_path = issue_certificate(
    csr,
    ca_password.encode("utf-8")
)

print("\n----- REPLACEMENT CERTIFICATE ISSUED -----")
print("Subject:", certificate.subject.rfc4514_string())
print("New Serial Number:", certificate.serial_number)
print("Expires:", certificate.not_valid_after_utc)
print("Certificate File:", certificate_path)
