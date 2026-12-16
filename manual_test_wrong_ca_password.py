from pathlib import Path
from cryptography import x509
from certificates.services.certificate_service import issue_certificate
project_root = Path(__file__).resolve().parent
secrets_dir = project_root / "local_secrets"

csr = x509.load_pem_x509_csr(
    (secrets_dir / "applicant_request.csr.pem").read_bytes()
)
try:
    issue_certificate(
        csr,
        b"DefinitelyWrongPassword123!"
    )
    print("RESULT: TEST FAILED")
except (ValueError, TypeError) as error:
    print("\n----- WRONG CA PASSWORD TEST -----")
    print("Expected Rejection:", type(error).__name__)
    print("RESULT: UNAUTHORIZED ACCESS REJECTED")
