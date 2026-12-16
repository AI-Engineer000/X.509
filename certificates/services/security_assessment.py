import os
import stat
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.urls import resolve
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    rsa,
)

from certificates.models import (
    Certificate,
    CertificateAuthority,
    CertificateSuspension,
    CRLRecord,
    RevocationRecord,
    UserProfile,
)
from certificates.services.audit_integrity import verify_audit_chain
from certificates.services.chain_verification_service import (
    _ca_constraints,
    _validity,
    _verify_certificate_signature,
    verify_certificate_chain,
)
from certificates.services.revocation_service import (
    _configured_ocsp_password,
    verify_crl,
)
from certificates.services.storage import get_authority_private_key_path


SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
WEAK_HASHES = {"md5", "sha1"}


def _finding(
    rule_id,
    severity,
    title,
    target_type,
    target_id,
    target_label,
    evidence,
    recommendation,
    confirmed,
):
    if severity not in SEVERITIES:
        raise ValueError(f"Unsupported security finding severity: {severity}")
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "target_type": target_type,
        "target_id": target_id,
        "target_label": target_label,
        "evidence": evidence,
        "recommendation": recommendation,
        "confirmed": confirmed,
    }


def _algorithm_findings(certificate, target_type, target_id, target_label):
    findings = []
    try:
        public_key = certificate.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            if public_key.key_size < 2048:
                findings.append(_finding(
                    "crypto.rsa_key_size",
                    "HIGH",
                    "RSA key is below the 2048-bit minimum",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate public key is RSA {public_key.key_size}-bit.",
                    "Replace the key and reissue the certificate with RSA 2048-bit or stronger.",
                    True,
                ))
            elif public_key.key_size < 3072:
                findings.append(_finding(
                    "crypto.rsa_key_size_recommendation",
                    "LOW",
                    "RSA key is below the 3072-bit recommendation",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate public key is RSA {public_key.key_size}-bit.",
                    "Consider RSA 3072-bit or stronger at the next planned key rotation.",
                    False,
                ))
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            if public_key.key_size < 224:
                findings.append(_finding(
                    "crypto.ec_key_size",
                    "HIGH",
                    "Elliptic-curve key is below the 224-bit minimum",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate public key is {type(public_key.curve).__name__} ({public_key.key_size}-bit).",
                    "Replace the key with a supported curve of at least 256 bits.",
                    True,
                ))
            elif public_key.key_size < 256:
                findings.append(_finding(
                    "crypto.ec_key_size_recommendation",
                    "MEDIUM",
                    "Elliptic-curve key is below the 256-bit recommendation",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate public key is {type(public_key.curve).__name__} ({public_key.key_size}-bit).",
                    "Plan migration to a currently approved curve of at least 256 bits.",
                    False,
                ))
        elif isinstance(public_key, dsa.DSAPublicKey):
            if public_key.key_size < 2048:
                findings.append(_finding(
                    "crypto.dsa_key_size",
                    "HIGH",
                    "DSA key is below the 2048-bit minimum",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate public key is DSA {public_key.key_size}-bit.",
                    "Replace the key with an approved RSA or EC key and reissue.",
                    True,
                ))
            else:
                findings.append(_finding(
                    "crypto.unsupported_key_algorithm",
                    "MEDIUM",
                    "DSA is not supported by this application PKI policy",
                    target_type,
                    target_id,
                    target_label,
                    f"Certificate uses DSA {public_key.key_size}-bit.",
                    "Migrate to an algorithm supported by the configured issuance and verification workflows.",
                    False,
                ))
        elif not isinstance(
            public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            findings.append(_finding(
                "crypto.unsupported_key_algorithm",
                "MEDIUM",
                "Certificate uses an unsupported public-key algorithm",
                target_type,
                target_id,
                target_label,
                f"Public-key implementation is {type(public_key).__name__}.",
                "Use a public-key algorithm supported by this application's X.509 services.",
                False,
            ))
    except (ValueError, UnsupportedAlgorithm):
        findings.append(_finding(
            "crypto.public_key_unavailable",
            "HIGH",
            "Certificate public key cannot be inspected",
            target_type,
            target_id,
            target_label,
            "The certificate library could not decode its public key.",
            "Replace the malformed or unsupported certificate and verify the source artifact.",
            True,
        ))

    try:
        signature_hash = certificate.signature_hash_algorithm
        if signature_hash is None:
            signature_name = certificate.signature_algorithm_oid._name.lower()
            if signature_name not in {"ed25519", "ed448"}:
                findings.append(_finding(
                    "crypto.unsupported_signature_algorithm",
                    "HIGH",
                    "Certificate signature algorithm is unsupported",
                    target_type,
                    target_id,
                    target_label,
                    f"Signature OID is {certificate.signature_algorithm_oid.dotted_string}.",
                    "Reissue using a supported signature algorithm, such as SHA-256 with RSA or ECDSA.",
                    True,
                ))
        elif signature_hash.name.lower() in WEAK_HASHES:
            severity = (
                "CRITICAL" if signature_hash.name.lower() == "md5" else "HIGH"
            )
            findings.append(_finding(
                "crypto.weak_signature_hash",
                severity,
                "Certificate uses a cryptographically weak signature hash",
                target_type,
                target_id,
                target_label,
                f"Signature hash is {signature_hash.name}.",
                "Replace the certificate using SHA-256 or a stronger approved hash.",
                True,
            ))
        elif signature_hash.name.lower() in {"sha224"}:
            findings.append(_finding(
                "crypto.signature_hash_recommendation",
                "LOW",
                "Certificate uses a legacy signature hash",
                target_type,
                target_id,
                target_label,
                f"Signature hash is {signature_hash.name}.",
                "Prefer SHA-256 or a stronger approved hash when renewing.",
                False,
            ))
    except (ValueError, UnsupportedAlgorithm):
        findings.append(_finding(
            "crypto.unsupported_signature_algorithm",
            "HIGH",
            "Certificate signature algorithm cannot be inspected",
            target_type,
            target_id,
            target_label,
            "The cryptography library does not support the certificate signature algorithm.",
            "Replace the certificate with one using a supported algorithm.",
            True,
        ))
    return findings


def _certificate_time_findings(
    certificate,
    target_type,
    target_id,
    target_label,
    now,
):
    if certificate.not_valid_before_utc > now:
        return [_finding(
            "certificate.not_yet_valid",
            "HIGH",
            "Certificate validity has not started",
            target_type,
            target_id,
            target_label,
            f"Not valid before {certificate.not_valid_before_utc.isoformat()}.",
            "Check system time and certificate issuance; reissue if the validity window is incorrect.",
            True,
        )]
    if certificate.not_valid_after_utc <= now:
        return [_finding(
            "certificate.expired",
            "HIGH",
            "Certificate has expired",
            target_type,
            target_id,
            target_label,
            f"Not valid after {certificate.not_valid_after_utc.isoformat()}.",
            "Renew or replace the certificate and update all relying systems.",
            True,
        )]
    if certificate.not_valid_after_utc <= now + timedelta(days=30):
        return [_finding(
            "certificate.expiring_soon",
            "MEDIUM",
            "Certificate expires within 30 days",
            target_type,
            target_id,
            target_label,
            f"Expires at {certificate.not_valid_after_utc.isoformat()}.",
            "Schedule renewal before expiry and confirm dependent services receive the replacement.",
            True,
        )]
    return []


def _load_certificate(authority):
    if not authority.certificate_file:
        return None, "No public certificate file is attached to the CA record."
    try:
        with authority.certificate_file.open("rb") as certificate_file:
            raw = certificate_file.read()
        if b"PRIVATE KEY" in raw:
            return None, "The CA certificate file contains private-key markers."
        return x509.load_pem_x509_certificate(raw), None
    except (OSError, ValueError, TypeError):
        return None, "The CA certificate file is missing, unreadable, or invalid PEM."


def _ca_hierarchy_findings(authorities, certificates, now):
    findings = []
    by_id = {authority.pk: authority for authority in authorities}
    for authority in authorities:
        label = f"{authority.name} (serial {authority.serial_number})"
        certificate = certificates.get(authority.pk)
        if certificate is None:
            continue
        if authority.ca_type not in {
            CertificateAuthority.Type.ROOT,
            CertificateAuthority.Type.SUBORDINATE,
        }:
            findings.append(_finding(
                "ca.invalid_type",
                "HIGH",
                "CA record has an invalid CA type",
                "CA",
                authority.pk,
                label,
                f"Stored CA type is {authority.ca_type!r}.",
                "Validate the intended hierarchy and restore a supported CA type.",
                True,
            ))
        if authority.ca_type == CertificateAuthority.Type.ROOT:
            if authority.parent_id is not None:
                findings.append(_finding(
                    "ca.root_has_parent",
                    "HIGH",
                    "Root CA has a parent reference",
                    "CA",
                    authority.pk,
                    label,
                    f"Root CA parent_id is {authority.parent_id}.",
                    "Correct the CA type/parent record after verifying the intended trust hierarchy.",
                    True,
                ))
            if certificate.subject != certificate.issuer:
                findings.append(_finding(
                    "ca.root_not_self_issued",
                    "HIGH",
                    "Root CA certificate is not self-issued",
                    "CA",
                    authority.pk,
                    label,
                    "Root CA certificate subject differs from issuer.",
                    "Review the trust-anchor registration and replace an incorrectly classified root.",
                    True,
                ))
            if not _verify_certificate_signature(certificate, certificate):
                findings.append(_finding(
                    "ca.root_signature_invalid",
                    "CRITICAL",
                    "Root CA self-signature is invalid",
                    "CA",
                    authority.pk,
                    label,
                    "The registered root certificate failed self-signature verification.",
                    "Remove it from trust after incident review and provision a valid trust anchor.",
                    True,
                ))
        elif authority.ca_type == CertificateAuthority.Type.SUBORDINATE:
            parent = by_id.get(authority.parent_id)
            if parent is None:
                findings.append(_finding(
                    "ca.subordinate_parent_missing",
                    "HIGH",
                    "Subordinate CA parent is missing",
                    "CA",
                    authority.pk,
                    label,
                    f"Parent id {authority.parent_id!r} is not present in the CA registry.",
                    "Restore the correct parent record or deactivate this CA pending investigation.",
                    True,
                ))
            elif not parent.is_active:
                findings.append(_finding(
                    "ca.parent_inactive",
                    "HIGH",
                    "Subordinate CA has an inactive parent",
                    "CA",
                    authority.pk,
                    label,
                    f"Parent CA {parent.name} is marked inactive.",
                    "Investigate the parent status and deactivate or reissue the subordinate CA as appropriate.",
                    True,
                ))
            else:
                parent_certificate = certificates.get(parent.pk)
                if parent_certificate is None:
                    findings.append(_finding(
                        "ca.parent_certificate_missing",
                        "HIGH",
                        "Subordinate CA parent certificate is unavailable",
                        "CA",
                        authority.pk,
                        label,
                        f"Parent CA {parent.name} has no readable public certificate.",
                        "Restore and validate the parent public certificate before relying on this chain.",
                        True,
                    ))
                else:
                    if certificate.issuer != parent_certificate.subject:
                        findings.append(_finding(
                            "ca.issuer_mismatch",
                            "HIGH",
                            "Subordinate CA issuer does not match its parent",
                            "CA",
                            authority.pk,
                            label,
                            "Subordinate certificate issuer differs from parent certificate subject.",
                            "Verify the parent assignment and reissue the subordinate certificate if needed.",
                            True,
                        ))
                    if not _verify_certificate_signature(
                        certificate,
                        parent_certificate,
                    ):
                        findings.append(_finding(
                            "ca.parent_signature_invalid",
                            "CRITICAL",
                            "Subordinate CA signature is invalid",
                            "CA",
                            authority.pk,
                            label,
                            "The parent public key did not verify the subordinate CA signature.",
                            "Treat the chain as untrusted; investigate signing records and replace the CA certificate.",
                            True,
                        ))
            visited = {authority.pk}
            ancestor = parent
            cycle_detected = False
            reaches_root = False
            while ancestor:
                if ancestor.pk in visited:
                    findings.append(_finding(
                        "ca.hierarchy_cycle",
                        "CRITICAL",
                        "CA hierarchy contains a cycle",
                        "CA",
                        authority.pk,
                        label,
                        f"Ancestor traversal revisited CA id {ancestor.pk}.",
                        "Quarantine affected authorities and repair the hierarchy through a reviewed migration.",
                        True,
                    ))
                    cycle_detected = True
                    break
                visited.add(ancestor.pk)
                if ancestor.ca_type == CertificateAuthority.Type.ROOT:
                    reaches_root = ancestor.parent_id is None
                    break
                ancestor = by_id.get(ancestor.parent_id)
            if not cycle_detected and not reaches_root:
                findings.append(_finding(
                    "ca.chain_incomplete",
                    "HIGH",
                    "Subordinate CA does not lead to a registered Root CA",
                    "CA",
                    authority.pk,
                    label,
                    "Following parent references did not terminate at a parentless registered Root CA.",
                    "Restore the complete verified ancestry or deactivate the orphaned CA.",
                    True,
                ))

        if authority.subject and authority.subject != certificate.subject.rfc4514_string():
            findings.append(_finding(
                "ca.registry_subject_mismatch",
                "HIGH",
                "CA registry subject differs from its certificate",
                "CA",
                authority.pk,
                label,
                "The stored CA subject does not equal the parsed certificate subject.",
                "Correct the registry from a verified certificate source; do not assume the stored value is authoritative.",
                True,
            ))
        if authority.valid_from > now:
            findings.append(_finding(
                "ca.registry_not_yet_valid",
                "HIGH",
                "CA registry validity has not started",
                "CA",
                authority.pk,
                label,
                f"Registry valid_from is {authority.valid_from.isoformat()}.",
                "Verify system time and reconcile the registry with the signed CA certificate.",
                True,
            ))
        if authority.valid_until <= now:
            findings.append(_finding(
                "ca.registry_expired",
                "HIGH",
                "CA registry validity has expired",
                "CA",
                authority.pk,
                label,
                f"Registry valid_until is {authority.valid_until.isoformat()}.",
                "Renew or retire the CA and update all relying systems.",
                True,
            ))
        if authority.serial_number != format(certificate.serial_number, "X"):
            findings.append(_finding(
                "ca.registry_serial_mismatch",
                "HIGH",
                "CA registry serial differs from its certificate",
                "CA",
                authority.pk,
                label,
                "The stored CA serial does not equal the certificate serial.",
                "Investigate the record and correct it from the verified certificate.",
                True,
            ))

        constraints_valid, constraints = _ca_constraints(certificate)
        if not constraints_valid:
            findings.append(_finding(
                "ca.signing_constraints",
                "HIGH",
                "CA certificate lacks required CA signing constraints",
                "CA",
                authority.pk,
                label,
                "BasicConstraints CA=TRUE and KeyUsage keyCertSign were not both present.",
                "Issue a CA certificate with critical CA constraints and keyCertSign; include cRLSign when signing CRLs.",
                True,
            ))
        else:
            try:
                key_usage = certificate.extensions.get_extension_for_class(
                    x509.KeyUsage
                ).value
                if not key_usage.crl_sign:
                    findings.append(_finding(
                        "ca.crl_sign_usage_missing",
                        "MEDIUM",
                        "CA certificate is not authorized to sign CRLs",
                        "CA",
                        authority.pk,
                        label,
                        "KeyUsage cRLSign is false.",
                        "If this CA is expected to issue CRLs, reissue with cRLSign; otherwise document the designated CRL issuer.",
                        True,
                    ))
            except x509.ExtensionNotFound:
                pass

        findings.extend(_certificate_time_findings(
            certificate,
            "CA",
            authority.pk,
            label,
            now,
        ))
        if not authority.is_active:
            findings.append(_finding(
                "ca.inactive",
                "INFO",
                "CA is inactive",
                "CA",
                authority.pk,
                label,
                "Registry is_active is false.",
                "Confirm this status is intentional and the authority is no longer used for issuance.",
                False,
            ))
        if not authority.can_issue and authority.is_active:
            findings.append(_finding(
                "ca.issuance_disabled",
                "INFO",
                "CA issuance is disabled",
                "CA",
                authority.pk,
                label,
                "Registry can_issue is false while is_active is true.",
                "Confirm this is an intentional key-rotation or containment state.",
                False,
            ))

        if constraints and constraints.path_length is not None:
            def deepest_subordinate_depth(parent_id, visited):
                maximum = 0
                children = [
                    item
                    for item in authorities
                    if item.parent_id == parent_id
                    and item.ca_type == CertificateAuthority.Type.SUBORDINATE
                ]
                for child_authority in children:
                    if child_authority.pk in visited:
                        continue
                    depth = 1 + deepest_subordinate_depth(
                        child_authority.pk,
                        visited | {child_authority.pk},
                    )
                    maximum = max(maximum, depth)
                return maximum

            subordinate_count = deepest_subordinate_depth(
                authority.pk,
                {authority.pk},
            )
            if subordinate_count > constraints.path_length:
                findings.append(_finding(
                    "ca.path_length_exceeded",
                    "HIGH",
                    "CA hierarchy exceeds certificate path length",
                    "CA",
                    authority.pk,
                    label,
                    f"Maximum observed subordinate CA depth is {subordinate_count}; BasicConstraints path_length is {constraints.path_length}.",
                    "Stop relying on the over-depth chain and provision a hierarchy whose depth complies with the signed constraint.",
                    True,
                ))
    return findings


def _private_key_findings(authority):
    label = f"{authority.name} (serial {authority.serial_number})"
    findings = []
    try:
        key_path = get_authority_private_key_path(authority)
    except (ImproperlyConfigured, OSError, ValueError) as exc:
        return [_finding(
            "key.path_configuration",
            "HIGH",
            "CA private-key path configuration is invalid",
            "CA",
            authority.pk,
            label,
            f"Storage validation failed: {type(exc).__name__}.",
            "Configure an absolute key path outside application, media, and static directories.",
            True,
        )]
    if not key_path.exists() or not key_path.is_file():
        return [_finding(
            "key.file_missing",
            "MEDIUM",
            "CA private-key file is unavailable",
            "CA",
            authority.pk,
            label,
            "The configured protected key path does not resolve to a file.",
            "If this CA is expected to sign, restore the key from approved protected backup; otherwise document offline custody.",
            False,
        )]

    try:
        metadata = key_path.stat()
        if os.name != "nt":
            permissions = stat.S_IMODE(metadata.st_mode)
            if permissions & 0o077:
                findings.append(_finding(
                    "key.permissions",
                    "HIGH",
                    "CA private-key file permissions are too broad",
                    "CA",
                    authority.pk,
                    label,
                    f"POSIX mode is {permissions:04o}; group or other access bits are set.",
                    "Restrict the private-key file to the service account (for example mode 0600) and its directory to mode 0700.",
                    True,
                ))
            directory_permissions = stat.S_IMODE(
                key_path.parent.stat().st_mode
            )
            if directory_permissions & 0o077:
                findings.append(_finding(
                    "key.directory_permissions",
                    "HIGH",
                    "CA private-key directory permissions are too broad",
                    "CA",
                    authority.pk,
                    label,
                    f"POSIX directory mode is {directory_permissions:04o}; group or other access bits are set.",
                    "Restrict the key directory to the service account (for example mode 0700) and review all parent directories.",
                    True,
                ))
        else:
            findings.append(_finding(
                "key.windows_acl_unverified",
                "LOW",
                "Windows key-file ACL was not assessed",
                "CA",
                authority.pk,
                label,
                "The assessment can verify path placement and availability, but does not inspect Windows ACL entries.",
                "Review file and parent-directory ACLs and grant access only to the service identity and approved operators.",
                False,
            ))
        with key_path.open("rb") as key_file:
            header = key_file.read(256)
    except OSError as exc:
        findings.append(_finding(
            "key.file_unreadable",
            "MEDIUM",
            "CA private-key metadata is unavailable",
            "CA",
            authority.pk,
            label,
            f"File metadata could not be inspected ({type(exc).__name__}).",
            "Check service-account access to the protected key store.",
            False,
        ))
        return findings

    encrypted = (
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in header
        or b"Proc-Type: 4,ENCRYPTED" in header
    )
    if not encrypted:
        findings.append(_finding(
            "key.encryption_not_detected",
            "HIGH",
            "CA private key does not appear encrypted",
            "CA",
            authority.pk,
            label,
            "The private-key PEM header does not indicate encryption; key material was not returned or logged.",
            "Encrypt the key with an approved secret and rotate it if exposure cannot be ruled out.",
            True,
        ))
    return findings


def _revocation_findings(authorities, certificates, now):
    findings = []
    for crl_record in CRLRecord.objects.filter(authority__isnull=True):
        findings.append(_finding(
            "revocation.crl_issuer_missing",
            "MEDIUM",
            "CRL record has no associated issuing CA",
            "CRL",
            crl_record.pk,
            f"CRL #{crl_record.crl_number}",
            "The CRLRecord.authority field is empty, so issuer-specific signature and validity checks cannot be selected.",
            "Associate the CRL with its verified issuer after examining the signed CRL issuer and certificate chain.",
            False,
        ))
    for authority in authorities:
        label = f"{authority.name} (serial {authority.serial_number})"
        certificate = certificates.get(authority.pk)
        ca_revocation = RevocationRecord.objects.filter(
            revoked_authority=authority
        ).first()
        if ca_revocation:
            findings.append(_finding(
                "ca.revoked",
                "CRITICAL",
                "Certificate Authority is revoked",
                "CA",
                authority.pk,
                label,
                f"Revocation record exists with reason {ca_revocation.reason!r} at {ca_revocation.revoked_at.isoformat()}.",
                "Treat this CA and all certificates issued beneath it as untrusted; investigate and replace the affected chain.",
                True,
            ))
        latest = (
            CRLRecord.objects.filter(authority=authority)
            .order_by("-generated_at", "-pk")
            .first()
        )
        if latest is None:
            if authority.is_active:
                findings.append(_finding(
                    "revocation.crl_missing",
                    "MEDIUM",
                    "No issuer-specific CRL is recorded",
                    "CA",
                    authority.pk,
                    label,
                    "No CRLRecord is associated with this CA.",
                    "Generate and publish a signed CRL for this issuer, or document why it is not an issuer in use.",
                    False,
                ))
        elif latest is not None and certificate is None:
            findings.append(_finding(
                "revocation.crl_unverifiable",
                "HIGH",
                "Issuer CRL cannot be verified without its CA certificate",
                "CA",
                authority.pk,
                label,
                f"CRL record #{latest.pk} exists but the CA certificate is unavailable.",
                "Restore the public issuer certificate and verify the CRL signature and dates.",
                True,
            ))
        elif latest is not None and not latest.crl_file:
            findings.append(_finding(
                "revocation.crl_missing_file",
                "HIGH",
                "Issuer CRL record has no CRL file",
                "CRL",
                latest.pk,
                label,
                f"CRL record #{latest.pk} has an empty crl_file.",
                "Restore or regenerate the issuer-specific CRL and verify it before distribution.",
                True,
            ))
        else:
            try:
                with latest.crl_file.open("rb") as crl_file:
                    crl = x509.load_pem_x509_crl(crl_file.read())
                valid, reason = verify_crl(crl, certificate, now)
                if not valid:
                    findings.append(_finding(
                        "revocation.crl_invalid",
                        "HIGH",
                        "Issuer CRL failed signature, issuer, or validity checks",
                        "CRL",
                        latest.pk,
                        label,
                        reason,
                        "Generate a new CRL using the matching issuing CA and verify its issuer, signature, and nextUpdate.",
                        True,
                    ))
                elif (
                    abs(
                        (latest.next_update - crl.next_update_utc).total_seconds()
                    ) > 1
                ):
                    findings.append(_finding(
                        "revocation.crl_metadata_mismatch",
                        "MEDIUM",
                        "CRL registry metadata differs from signed CRL",
                        "CRL",
                        latest.pk,
                        label,
                        "CRLRecord.next_update does not match the signed CRL nextUpdate extension.",
                        "Reconcile the record from the verified signed CRL and investigate storage changes.",
                        True,
                    ))
                elif latest.next_update <= now:
                    findings.append(_finding(
                        "revocation.crl_record_stale",
                        "HIGH",
                        "CRL registry nextUpdate is expired",
                        "CRL",
                        latest.pk,
                        label,
                        f"CRLRecord.next_update is {latest.next_update.isoformat()}.",
                        "Generate and publish a current issuer-specific CRL.",
                        True,
                    ))
            except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
                findings.append(_finding(
                    "revocation.crl_unreadable",
                    "HIGH",
                    "Issuer CRL could not be read",
                    "CRL",
                    latest.pk,
                    label,
                    f"CRL parsing failed ({type(exc).__name__}).",
                    "Restore or regenerate the CRL; do not distribute an unreadable file.",
                    True,
                ))

        try:
            _configured_ocsp_password(authority)
        except (ImproperlyConfigured, OSError, ValueError):
            configured = False
        else:
            configured = True
        if authority.is_active and not configured:
            findings.append(_finding(
                "revocation.ocsp_signing_unconfigured",
                "MEDIUM",
                "OCSP signing password is not configured for this CA",
                "CA",
                authority.pk,
                label,
                "No issuer-specific OCSP signing password is available in settings or the environment.",
                "Configure the issuer password through the protected deployment secret store; never store it in this report.",
                False,
            ))
        elif authority.is_active:
            findings.append(_finding(
                "revocation.ocsp_signing_configured",
                "INFO",
                "OCSP signing configuration is present",
                "CA",
                authority.pk,
                label,
                "An issuer-specific password setting or environment variable is present; its value is not serialized into the report.",
                "Monitor responder availability and verify responses operationally without exposing the signing secret.",
                False,
            ))
    return findings


def _certificate_findings(authorities, now):
    findings = []
    for record in Certificate.objects.select_related("authority").all():
        label = f"Certificate {record.serial_number}"
        try:
            with record.certificate_file.open("rb") as cert_file:
                certificate = x509.load_pem_x509_certificate(cert_file.read())
        except (OSError, ValueError, TypeError):
            findings.append(_finding(
                "certificate.unavailable",
                "HIGH",
                "Issued certificate is missing or unreadable",
                "Certificate",
                record.pk,
                label,
                "Stored public certificate could not be parsed from its configured storage.",
                "Restore the verified certificate artifact or mark the database record for investigation.",
                True,
            ))
            continue

        if record.status == Certificate.Status.REVOKED:
            findings.append(_finding(
                "certificate.revoked",
                "HIGH",
                "Certificate is marked revoked",
                "Certificate",
                record.pk,
                label,
                f"Database status is {record.status}.",
                "Confirm revocation is reflected in the issuer CRL and relying systems.",
                True,
            ))
        active_suspension = CertificateSuspension.objects.filter(
            certificate=record,
            reactivated_at__isnull=True,
        ).exists()
        if (
            record.status == Certificate.Status.SUSPENDED
            and not active_suspension
        ):
            findings.append(_finding(
                "certificate.suspension_status_mismatch",
                "HIGH",
                "Certificate is marked suspended without an active suspension record",
                "Certificate",
                record.pk,
                label,
                "Database status is SUSPENDED but no unreactivated CertificateSuspension exists.",
                "Reconcile the status with the immutable lifecycle history before treating the certificate as suspended.",
                True,
            ))
        elif (
            active_suspension
            and record.status != Certificate.Status.SUSPENDED
        ):
            findings.append(_finding(
                "certificate.suspension_status_mismatch",
                "HIGH",
                "Active suspension conflicts with certificate status",
                "Certificate",
                record.pk,
                label,
                f"An active suspension exists while database status is {record.status}.",
                "Reconcile the certificate status with the active suspension record and verify relying-system behavior.",
                True,
            ))
        if RevocationRecord.objects.filter(certificate=record).exists() and (
            record.status != Certificate.Status.REVOKED
        ):
            findings.append(_finding(
                "certificate.revocation_record_status_mismatch",
                "HIGH",
                "Revocation record conflicts with certificate status",
                "Certificate",
                record.pk,
                label,
                f"A RevocationRecord exists while database status is {record.status}.",
                "Reconcile lifecycle state with the immutable revocation record and ensure CRLs contain the serial.",
                True,
            ))
        if record.status == Certificate.Status.EXPIRED and certificate.not_valid_after_utc > now:
            findings.append(_finding(
                "certificate.status_mismatch",
                "MEDIUM",
                "Certificate database status conflicts with certificate validity",
                "Certificate",
                record.pk,
                label,
                "Database status is EXPIRED while certificate notAfter is in the future.",
                "Reconcile lifecycle state with the signed certificate and audit history.",
                True,
            ))
        if record.status == Certificate.Status.VALID and certificate.not_valid_after_utc <= now:
            findings.append(_finding(
                "certificate.status_mismatch",
                "HIGH",
                "Expired certificate remains marked valid",
                "Certificate",
                record.pk,
                label,
                "Database status is VALID while the certificate notAfter has passed.",
                "Correct lifecycle state and prevent use of the expired certificate.",
                True,
            ))
        findings.extend(_certificate_time_findings(
            certificate,
            "Certificate",
            record.pk,
            label,
            now,
        ))
        findings.extend(_algorithm_findings(
            certificate,
            "Certificate",
            record.pk,
            label,
        ))
        chain_result = verify_certificate_chain(
            certificate,
            authorities,
            now=now,
        )
        if not chain_result["chain_complete"]:
            findings.append(_finding(
                "chain.incomplete_or_untrusted",
                "HIGH",
                "Certificate chain is incomplete or untrusted",
                "Certificate",
                record.pk,
                label,
                "; ".join(chain_result["errors"]) or "No registered trusted Root CA terminates the chain.",
                "Register and validate the full parent chain, then verify every signature and certificate constraint.",
                True,
            ))
        elif not chain_result["overall_valid"]:
            findings.append(_finding(
                "chain.invalid",
                "HIGH",
                "Certificate chain contains an invalid certificate",
                "Certificate",
                record.pk,
                label,
                "; ".join(chain_result["errors"]) or "One or more chain components failed validation.",
                "Resolve the specific chain failure and reissue or replace affected certificates.",
                True,
            ))
        if any(
            item["revocation_status"] == "REVOKED"
            for item in chain_result["chain"]
        ) and record.status != Certificate.Status.REVOKED:
            findings.append(_finding(
                "certificate.revocation_status_mismatch",
                "HIGH",
                "Certificate is revoked by issuer evidence but not by database status",
                "Certificate",
                record.pk,
                label,
                "The issuer CRL or revocation record lists this certificate, but the row is not marked REVOKED.",
                "Reconcile the certificate lifecycle state and verify that revocation is propagated.",
                True,
            ))
    return findings


def _suspension_findings():
    findings = []
    active_suspensions = CertificateSuspension.objects.filter(
        reactivated_at__isnull=True
    ).select_related("certificate")
    for suspension in active_suspensions:
        certificate = suspension.certificate
        findings.append(_finding(
            "certificate.suspended",
            "MEDIUM",
            "Certificate is currently suspended",
            "Certificate",
            certificate.pk,
            f"Certificate {certificate.serial_number}",
            f"Active suspension created at {suspension.suspended_at.isoformat()}.",
            "Confirm the suspension reason is still valid and reactivate only after authorized review.",
            True,
        ))
    return findings


def _rbac_findings():
    findings = []
    valid_roles = {role for role, _ in UserProfile.Role.choices}
    users = UserProfile.objects.select_related("user").all()
    profiled_user_ids = set()
    for profile in users:
        profiled_user_ids.add(profile.user_id)
        label = f"User {profile.user.get_username()}"
        if profile.role not in valid_roles:
            findings.append(_finding(
                "rbac.invalid_role",
                "HIGH",
                "User profile has an invalid application role",
                "User",
                profile.user_id,
                label,
                f"Stored role value {profile.role!r} is not a configured role.",
                "Assign the correct least-privilege UserProfile role after verifying the account owner.",
                True,
            ))
        if profile.user.is_staff and profile.role != UserProfile.Role.ADMIN:
            permission_count = (
                profile.user.get_all_permissions().__len__()
            )
            if permission_count:
                findings.append(_finding(
                    "rbac.staff_permissions_mismatch",
                    "HIGH",
                    "Django staff account has model permissions but is not an application administrator",
                    "User",
                    profile.user_id,
                    label,
                    f"is_staff=True, application role={profile.role}, and {permission_count} Django permission(s) are assigned.",
                    "Review the Django admin permissions and remove unintended privileges or assign the approved application role.",
                    True,
                ))
            else:
                findings.append(_finding(
                    "rbac.staff_role_separation",
                    "INFO",
                    "Django staff flag is separate from application role",
                    "User",
                    profile.user_id,
                    label,
                    f"is_staff=True while application role is {profile.role}; no Django model permissions were found.",
                    "Keep Django admin access and application RBAC grants separately reviewed.",
                    False,
                ))
    user_model = get_user_model()
    for user in user_model.objects.exclude(
        pk__in=profiled_user_ids
    ).filter(is_superuser=False):
        findings.append(_finding(
            "rbac.profile_missing",
            "HIGH",
            "User has no application role profile",
            "User",
            user.pk,
            f"User {user.get_username()}",
            "No UserProfile record exists for this account.",
            "Provision the default APPLICANT profile; assign elevated roles only through an authorized process.",
            True,
        ))

    expected_roles = {
        "ca-management": {"ADMIN", "EVALUATOR"},
        "ca-detail": {"ADMIN", "EVALUATOR"},
        "download-ca-certificate": {"ADMIN", "EVALUATOR"},
        "download-authority-certificate": {"ADMIN", "EVALUATOR"},
        "create-subordinate-ca": {"ADMIN"},
        "rotate-ca-key": {"ADMIN"},
        "request-issuance": {"ADMIN", "APPLICANT"},
        "verification": {"ADMIN", "APPLICANT", "EVALUATOR"},
        "revocation-crl": {"ADMIN"},
        "download-crl": {"ADMIN"},
        "review-certificate-request": {"ADMIN"},
        "download-certificate": {"ADMIN", "APPLICANT"},
        "lifecycle": {"ADMIN", "APPLICANT"},
        "renew-certificate": {"ADMIN"},
        "suspend-certificate": {"ADMIN"},
        "reactivate-certificate": {"ADMIN"},
        "audit-logs": {"ADMIN", "EVALUATOR"},
        "security-assessment": {"ADMIN"},
    }
    for route_name, required_roles in expected_roles.items():
        try:
            if route_name == "download-ca-certificate":
                route_url = reverse(
                    route_name,
                    kwargs={"file_format": "pem"},
                )
            elif route_name == "download-authority-certificate":
                route_url = reverse(
                    route_name,
                    kwargs={"pk": 1, "file_format": "pem"},
                )
            elif route_name in {
                "ca-detail",
                "download-crl",
                "review-certificate-request",
                "download-certificate",
                "renew-certificate",
                "suspend-certificate",
                "reactivate-certificate",
                "rotate-ca-key",
            }:
                route_url = reverse(route_name, kwargs={"pk": 1})
            else:
                route_url = reverse(route_name)
            callback = resolve(route_url).func
        except NoReverseMatch:
            findings.append(_finding(
                "rbac.expected_route_missing",
                "MEDIUM",
                "Expected protected endpoint is not registered",
                "Endpoint",
                route_name,
                route_name,
                "The configured assessment policy references a route name that Django cannot reverse.",
                "Confirm the endpoint is intentionally removed or restore the route with its server-side role policy.",
                False,
            ))
            continue
        actual_roles = getattr(callback, "allowed_roles", None)
        if actual_roles is None or set(actual_roles) != required_roles:
            findings.append(_finding(
                "rbac.route_policy_mismatch",
                "HIGH",
                "Sensitive endpoint role policy differs from the expected policy",
                "Endpoint",
                route_name,
                route_name,
                (
                    f"Expected roles: {', '.join(sorted(required_roles))}; "
                    f"configured roles: {', '.join(sorted(actual_roles or [])) or 'no role decorator'}."
                ),
                "Review the endpoint's server-side role decorator and authorization tests.",
                True,
            ))
    return findings


def _audit_findings():
    try:
        verified, message = verify_audit_chain()
    except (OSError, ImproperlyConfigured, ValueError, TypeError) as exc:
        verified = False
        message = f"Audit integrity verification failed ({type(exc).__name__})."
    return [_finding(
        "audit.integrity",
        "INFO" if verified else "CRITICAL",
        "Audit chain integrity verified" if verified else "Audit chain integrity failed",
        "Audit",
        None,
        "Audit log chain",
        message,
        (
            "Continue protecting the audit key and external anchor."
            if verified
            else "Preserve the current database, audit key, and external anchor for investigation; do not rewrite history."
        ),
        not verified,
    )]


def _deployment_findings():
    findings = []
    if settings.DEBUG:
        findings.append(_finding(
            "deployment.debug_enabled",
            "MEDIUM",
            "Django DEBUG mode is enabled",
            "Deployment",
            None,
            "Django settings",
            "settings.DEBUG is True.",
            "Disable DEBUG in deployed environments; retain it only in an explicitly isolated development environment.",
            False,
        ))
    insecure_settings = [
        (name, getattr(settings, name, False))
        for name in (
            "SESSION_COOKIE_SECURE",
            "CSRF_COOKIE_SECURE",
            "SECURE_SSL_REDIRECT",
        )
        if not getattr(settings, name, False)
    ]
    if insecure_settings:
        findings.append(_finding(
            "deployment.https_cookie_settings",
            "MEDIUM",
            "HTTPS-only deployment settings are not enabled",
            "Deployment",
            None,
            "Django transport settings",
            "False settings: " + ", ".join(name for name, _ in insecure_settings) + ".",
            "For HTTPS deployments, enable secure session and CSRF cookies and enforce HTTPS at the trusted proxy/application boundary.",
            False,
        ))
    return findings


def run_security_assessment(now=None):
    now = now or timezone.now()
    authorities = list(
        CertificateAuthority.objects.select_related("parent").order_by("pk")
    )
    findings = []
    if not authorities:
        findings.append(_finding(
            "ca.none_registered",
            "MEDIUM",
            "No Certificate Authorities are registered",
            "Infrastructure",
            None,
            "CA registry",
            "CertificateAuthority contains no records.",
            "Register the verified Root CA and its chain before enabling issuance or trusted verification.",
            True,
        ))
    parsed_authorities = {}
    for authority in authorities:
        label = f"{authority.name} (serial {authority.serial_number})"
        certificate, error = _load_certificate(authority)
        if error:
            findings.append(_finding(
                "ca.certificate_unavailable",
                "HIGH",
                "CA public certificate is missing, corrupted, or unavailable",
                "CA",
                authority.pk,
                label,
                error,
                "Restore the verified public certificate from an approved source and validate the database reference.",
                True,
            ))
            continue
        parsed_authorities[authority.pk] = certificate
        findings.extend(_algorithm_findings(
            certificate,
            "CA",
            authority.pk,
            label,
        ))
        findings.extend(_private_key_findings(authority))

    if authorities and not any(
        authority.ca_type == CertificateAuthority.Type.ROOT
        and authority.is_active
        for authority in authorities
    ):
        findings.append(_finding(
            "ca.no_active_root",
            "MEDIUM",
            "No active Root CA is registered",
            "Infrastructure",
            None,
            "CA registry",
            "No CertificateAuthority record has type ROOT and is_active=True.",
            "Restore or provision the intended trust anchor and validate its certificate before enabling issuance.",
            False,
        ))
    findings.extend(_ca_hierarchy_findings(
        authorities,
        parsed_authorities,
        now,
    ))
    findings.extend(_revocation_findings(
        authorities,
        parsed_authorities,
        now,
    ))
    findings.extend(_certificate_findings(authorities, now))
    findings.extend(_suspension_findings())
    findings.extend(_rbac_findings())
    findings.extend(_audit_findings())
    findings.extend(_deployment_findings())
    severity_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
    }
    findings.sort(
        key=lambda finding: (
            severity_order[finding["severity"]],
            finding["target_label"].casefold(),
            finding["rule_id"],
        )
    )
    return findings
