from cryptography import x509
from cryptography.hazmat.primitives import serialization


class CSRValidationError(Exception):
    """Raised when an uploaded CSR is invalid."""


def validate_uploaded_csr(uploaded_file):
    """
    Validate a PEM-encoded CSR and return its parsed object
    and subject string.
    """

    try:
        uploaded_file.seek(0)
        csr_data = uploaded_file.read()
        uploaded_file.seek(0)

        csr = x509.load_pem_x509_csr(csr_data)

    except (ValueError, TypeError, UnicodeError):
        raise CSRValidationError(
            "The uploaded file is not a valid PEM-encoded CSR."
        )

    if not csr.is_signature_valid:
        raise CSRValidationError(
            "CSR signature validation failed."
        )

    subject = csr.subject.rfc4514_string()

    if not subject:
        raise CSRValidationError(
            "CSR does not contain a valid subject."
        )

    return csr, subject
