from pathlib import Path
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding

project_root = Path(__file__).resolve().parent
# load issued certificate
issued_dir = project_root / "issued_certificates"

certificate_path = sorted(
    issued_dir.glob("certificate_*.pem"),
    key=lambda path: path.stat().st_mtime,
    reverse=True
)[0]
certificate = x509.load_pem_x509_certificate(
    certificate_path.read_bytes()
)
# load applicant's CSR
csr_path = (
    project_root / "local_secrets" / "applicant_request.csr.pem"
)

csr = x509.load_pem_x509_csr(csr_path.read_bytes())
# get applicant's public key
applicant_public_key = csr.public_key()
# Try verifying CA's signature using applicant's public key
try:
    applicant_public_key.verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        padding.PKCS1v15(),
        certificate.signature_hash_algorithm
    )
    print("Unexpected: signature Verification passed.")
except InvalidSignature:
    print("Expected result: Signature Verification Failed.")
    print("The applicant's key cannot verify the CA's signature.")
