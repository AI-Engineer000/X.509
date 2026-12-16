
from cryptography import x509

from certificates.services.certificate_service import issue_certificate


# Load an existing CSR
from pathlib import Path

project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"

csr_path = secrets_dir / "applicant_request.csr.pem"

csr = x509.load_pem_x509_csr(
    csr_path.read_bytes()
)

# Create a controlled invalid CSR-like test object


class InvalidCSR:
    is_signature_valid = False


invalid_csr = InvalidCSR()
try:
    issue_certificate(
        invalid_csr,
        b"unused-password"
    )
    print("RESULT: TEST FAILED")
except ValueError as error:
    print("\n----- INVALID CSR TEST -----")
    print("Expected Rejection:", error)
    print("RESULT: INVALID CSR REJECTED")
