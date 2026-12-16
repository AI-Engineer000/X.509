# X.509 Certificate Management System

A Django-based educational implementation of an X.509 Public Key Infrastructure (PKI) system for digital certificate generation, issuance, verification, lifecycle management, and revocation.

## Overview

X.509 is a standard that defines the format of digital certificates used in Public Key Infrastructure (PKI).

This project demonstrates how a certificate authority (CA) can establish trust by issuing and managing digital certificates. It combines cryptographic operations with a web-based interface to demonstrate certificate management workflows.

## Key Features

- **Certificate Authority Management:** Root CA registration and subordinate CA hierarchy.
- **Certificate Signing Requests (CSR):** Submission and validation of certificate requests.
- **Certificate Issuance:** Digital certificate generation and CA-based signing.
- **Certificate Verification:** Validation of certificate signatures and integrity.
- **Revocation Management:** Certificate revocation and Certificate Revocation List (CRL) generation and verification.
- **Certificate Lifecycle Management:** Renewal, expiration, suspension, and reactivation workflows.
- **OCSP Support:** Certificate status checking through an OCSP endpoint.
- **Role-Based Access Control:** Separate ADMIN, APPLICANT, and EVALUATOR roles.
- **Audit Logging:** Structured audit records with an HMAC-SHA256 hash chain for integrity verification.
- **Security Assessment:** Application-level security checks and reporting.

## Cryptographic Technologies

| Technology       | Purpose                            |
| ---------------- | ---------------------------------- |
| X.509            | Digital certificate structure      |
| RSA-2048         | Public-key cryptography            |
| SHA-256          | Cryptographic hashing              |
| RSA with SHA-256 | Digital signatures                 |
| CSR              | Certificate signing request        |
| CRL              | Certificate revocation information |
| OCSP             | Certificate status checking        |
| HMAC-SHA256      | Audit-log integrity protection     |

## Technology Stack

- **Language:** Python 3.13
- **Backend:** Django 6.1.4
- **Database:** SQLite
- **Cryptography:** Python `cryptography` library
- **Frontend:** HTML, CSS, JavaScript
- **Version Control:** Git and GitHub

## Project Structure

```text
X.509/
│
├── config/
│   ├── settings.py
│   ├── urls.py
│   ├── asgi.py
│   └── wsgi.py
│
├── certificates/
│   ├── management/
│   │   └── commands/
│   ├── migrations/
│   ├── services/
│   ├── static/
│   ├── templates/
│   ├── models.py
│   ├── forms.py
│   ├── views.py
│   ├── middleware.py
│   └── tests.py
│
├── generate_root_ca.py
├── generate_csr.py
├── issue_certificate.py
├── verify_certificate.py
├── revoke_certificate.py
├── generate_crl.py
├── verify_crl.py
├── renew_certificate.py
├── manage.py
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/AI-Engineer000/X.509.git
cd X.509
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure environment variables

Set a unique Django secret key before running the application:

```powershell
$env:DJANGO_SECRET_KEY = "your-generated-secret-key"
$env:DJANGO_DEBUG = "True"
$env:DJANGO_ALLOWED_HOSTS = "localhost,127.0.0.1"
```

The application uses development defaults when these variables are not supplied. Never use development defaults in a production deployment.

### 5. Apply database migrations

```bash
python manage.py migrate
```

### 6. Create the Root CA

Generate the Root CA and protect its private key with a strong password:

```bash
python generate_root_ca.py
```

Register the generated Root CA with the application:

```bash
python manage.py sync_root_ca
```

Use the same Root CA private-key password when prompted.

**Important:** Keep CA private keys and passwords secure. Never upload them to GitHub.

### 7. Create an administrator account

```bash
python manage.py createsuperuser
```

Follow the prompts to create your account.

### 8. Run the application

```bash
python manage.py runserver
```

Open the application at:

http://127.0.0.1:8000/

## Useful Management Commands

| Command                                   | Purpose                               |
| ----------------------------------------- | ------------------------------------- |
| `python manage.py check`                  | Check Django configuration            |
| `python manage.py migrate`                | Apply database migrations             |
| `python manage.py sync_root_ca`           | Validate and register Root CA         |
| `python manage.py process_lifecycle`      | Process certificate lifecycle updates |
| `python manage.py verify_audit_integrity` | Verify audit-chain integrity          |
| `python manage.py test`                   | Run automated tests                   |

## Security Considerations

- Root CA private keys are stored separately from public certificate data.
- Private keys should be protected with strong passwords.
- Environment variables should be used for sensitive application configuration.
- Generated certificates, CSRs, databases, and runtime files should not be committed to the public repository.
- This project is an educational demonstration and has not been established as a production-trusted CA service.

## Project Objective

The objective is to understand and demonstrate the practical working of X.509-based digital certificate management, including cryptographic authentication, certificate validation, trust relationships, revocation, and lifecycle operations.

## Disclaimer

This project is developed for academic and educational purposes. It demonstrates PKI concepts and cryptographic workflows but is not intended to replace a production-grade Certificate Authority.

## Author

Developed as a B.Tech Artificial Intelligence academic project.

**Repository:** https://github.com/AI-Engineer000/X.509
