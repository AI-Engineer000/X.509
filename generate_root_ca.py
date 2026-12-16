from getpass import getpass  # password ko terminal m hide karke input leta h
from certificates.services.certificate_service import create_root_ca

password = getpass("Enter a password for Root CA private key: ")

if len(password) < 12:
    raise ValueError("Password must be at least 12 characters.")

certificate = create_root_ca(password.encode("utf-8"))

print("\nRoot CA created successfully!")
print("Subject:", certificate.subject.rfc4514_string())
print("Serial Number:", certificate.serial_number)
print("Valid Until:", certificate.not_valid_after_utc)
print("Signature Algorithm:", certificate.signature_hash_algorithm.name)
