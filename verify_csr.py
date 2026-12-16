from pathlib import Path
from cryptography import x509

from certificates.services.csr_service import verify_csr


project_root = Path(__file__).resolve().parent

csr_path = project_root / "local_secrets" / "applicant_request.csr.pem"

csr_data = csr_path.read_bytes()

# Load the actual CSR object
csr_object = x509.load_pem_x509_csr(csr_data)

# Verify CSR signature
is_valid = verify_csr(csr_object)

print("Applicant:", csr_object.subject.rfc4514_string())
print("CSR Signature Valid:", is_valid)

if is_valid:
    print("CSR is ready for CA review.")
else:
    print("CSR verification failed.")
