from getpass import getpass
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization

base_dir = Path(__file__).resolve().parent
secrets_dir = base_dir / "local_secrets"

cert_path = secrets_dir / "root_ca_certificate.pem"
key_path = secrets_dir / "root_ca_key.pem"

certificate = x509.load_pem_x509_certificate(
    cert_path.read_bytes()
)

password = getpass("Enter CA private key password: ").encode("utf-8")

private_key = serialization.load_pem_private_key(
    key_path.read_bytes(),
    password=password
)

cert_public_key = certificate.public_key()
private_public_key = private_key.public_key()

cert_public_bytes = cert_public_key.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

private_public_bytes = private_public_key.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

print("CA Private Key Matches Certificate:",
      cert_public_bytes == private_public_bytes)
