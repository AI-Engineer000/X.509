from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    padding,
    rsa,
)

from certificates.models import Certificate, CertificateAuthority, RevocationRecord
from .revocation_service import check_certificate_revocation


def _verify_certificate_signature(certificate, issuer_certificate):
    if certificate.issuer != issuer_certificate.subject:
        return False
    public_key = issuer_certificate.public_key()
    try:
        hash_algorithm = certificate.signature_hash_algorithm
        parameters = certificate.signature_algorithm_parameters
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                parameters or padding.PKCS1v15(),
                hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                parameters or ec.ECDSA(hash_algorithm),
            )
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                hash_algorithm,
            )
        elif isinstance(
            public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
            )
        else:
            return False
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm):
        return False
    return True


def _load_authorities(authorities):
    loaded = []
    for authority in authorities:
        if not authority.certificate_file:
            continue
        try:
            with authority.certificate_file.open("rb") as certificate_file:
                certificate = x509.load_pem_x509_certificate(
                    certificate_file.read()
                )
        except (OSError, ValueError, TypeError):
            continue
        loaded.append((authority, certificate))
    return loaded


def _validity(certificate, now):
    return (
        certificate.not_valid_before_utc
        <= now
        < certificate.not_valid_after_utc
    )


def _ca_constraints(certificate):
    try:
        basic_constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        key_usage = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound:
        return False, None
    return basic_constraints.ca and key_usage.key_cert_sign, basic_constraints


def _component(
    certificate,
    label,
    issuer_matches,
    signature_valid,
    currently_valid,
    constraints_valid,
    revocation_status,
    errors,
):
    return {
        "label": label,
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial_number": format(certificate.serial_number, "X"),
        "issuer_matches": issuer_matches,
        "signature_valid": signature_valid,
        "currently_valid": currently_valid,
        "constraints_valid": constraints_valid,
        "revocation_status": revocation_status,
        "ocsp_status": revocation_status,
        "errors": errors,
        "valid": (
            issuer_matches
            and signature_valid
            and currently_valid
            and constraints_valid
            and revocation_status not in {"REVOKED", "SUSPENDED", "INVALID"}
            and not errors
        ),
    }


def verify_certificate_chain(certificate, authorities, now=None):
    now = now or datetime.now(timezone.utc)
    loaded = _load_authorities(authorities)
    chain = []
    errors = []
    seen_authorities = set()
    current_certificate = certificate
    current_ca_authority = None
    subordinate_ca_count_below = 0

    try:
        end_entity_constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        end_entity_key_usage = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
        is_end_entity = (
            not end_entity_constraints.ca
            and end_entity_key_usage.digital_signature
        )
    except x509.ExtensionNotFound:
        is_end_entity = False

    if not is_end_entity:
        errors.append(
            "The uploaded certificate is not a valid end-entity certificate."
        )

    chain_complete = False
    for _ in range(len(loaded) + 1):
        candidates = [
            (authority, issuer_certificate)
            for authority, issuer_certificate in loaded
            if issuer_certificate.subject == current_certificate.issuer
            and authority.pk not in seen_authorities
            and (
                current_ca_authority is None
                or authority.pk == current_ca_authority.parent_id
            )
        ]
        selected = next(
            (
                candidate
                for candidate in candidates
                if _verify_certificate_signature(
                    current_certificate,
                    candidate[1],
                )
            ),
            None,
        )
        if selected is None:
            has_issuer = bool(candidates)
            error = (
                "Certificate signature is invalid."
                if has_issuer
                else "The certificate chain is incomplete or has no trusted registered issuer."
            )
            errors.append(error)
            current_is_ca = current_ca_authority is not None
            if current_is_ca:
                target_constraints_valid, _ = _ca_constraints(
                    current_certificate
                )
                label = "Subordinate CA"
            else:
                target_constraints_valid = is_end_entity
                label = "End Entity"
            chain.append(
                _component(
                    current_certificate,
                    label,
                    has_issuer,
                    False,
                    _validity(current_certificate, now),
                    target_constraints_valid,
                    "UNKNOWN",
                    [error],
                )
            )
            break

        authority, issuer_certificate = selected
        if authority.pk in seen_authorities:
            errors.append("The CA hierarchy contains a cycle.")
            break
        seen_authorities.add(authority.pk)

        now_valid = _validity(current_certificate, now)
        issuer_matches = current_certificate.issuer == issuer_certificate.subject
        signature_valid = _verify_certificate_signature(
            current_certificate,
            issuer_certificate,
        )
        target_is_ca = current_certificate is not certificate
        if target_is_ca:
            target_constraints_valid, _ = _ca_constraints(current_certificate)
        else:
            target_constraints_valid = is_end_entity
        issuer_constraints_valid, issuer_constraints = _ca_constraints(
            issuer_certificate
        )
        step_errors = []
        if not authority.is_active:
            step_errors.append("Issuing CA is inactive.")
        if RevocationRecord.objects.filter(revoked_authority=authority).exists():
            step_errors.append("Issuing CA has been revoked.")
        if not (authority.valid_from <= now < authority.valid_until):
            step_errors.append("Issuing CA is outside its validity period.")
        if authority.subject and authority.subject != (
            issuer_certificate.subject.rfc4514_string()
        ):
            step_errors.append("CA registry subject does not match its certificate.")
        if authority.serial_number != format(
            issuer_certificate.serial_number,
            "X",
        ):
            step_errors.append("CA registry serial does not match its certificate.")
        if current_ca_authority is not None:
            if (
                current_ca_authority.subject
                and current_ca_authority.subject
                != current_certificate.subject.rfc4514_string()
            ):
                step_errors.append(
                    "Subordinate CA registry subject does not match its certificate."
                )
            if current_ca_authority.serial_number != format(
                current_certificate.serial_number,
                "X",
            ):
                step_errors.append(
                    "Subordinate CA registry serial does not match its certificate."
                )
            if not current_ca_authority.is_active:
                step_errors.append("Subordinate CA is inactive.")
            if not (
                current_ca_authority.valid_from
                <= now
                < current_ca_authority.valid_until
            ):
                step_errors.append(
                    "Subordinate CA registry entry is outside its validity period."
                )
        if current_ca_authority is None:
            registered_certificate = Certificate.objects.filter(
                serial_number__iexact=format(certificate.serial_number, "X")
            ).first()
            if (
                registered_certificate
                and registered_certificate.authority_id != authority.pk
            ):
                step_errors.append(
                    "Registered end-entity issuer does not match the CA chain."
                )
        if not issuer_constraints_valid:
            step_errors.append(
                "Issuing CA lacks CA constraints or keyCertSign usage."
            )
        if (
            issuer_constraints is not None
            and issuer_constraints.path_length is not None
            and (
                subordinate_ca_count_below + int(target_is_ca)
                > issuer_constraints.path_length
            )
        ):
            step_errors.append("CA path-length constraint is exceeded.")
        if not issuer_matches:
            step_errors.append("Certificate issuer does not match the CA subject.")
        if not signature_valid:
            step_errors.append("Certificate signature is invalid.")
        if not now_valid:
            step_errors.append("Certificate is outside its validity period.")

        if not target_is_ca:
            label = "End Entity"
        else:
            label = "Subordinate CA"
            if not target_constraints_valid:
                step_errors.append(
                    "Subordinate certificate lacks CA constraints or keyCertSign usage."
                )

        is_root = authority.ca_type == CertificateAuthority.Type.ROOT
        revocation = check_certificate_revocation(
            current_certificate,
            authority,
            issuer_certificate,
        )
        if revocation["status"] in {"REVOKED", "INVALID"}:
            step_errors.append(revocation["message"])
        elif revocation["status"] == "SUSPENDED":
            step_errors.append("Certificate is suspended by certificateHold.")
        chain.append(
            _component(
                current_certificate,
                label,
                issuer_matches,
                signature_valid,
                now_valid,
                target_constraints_valid,
                revocation["status"],
                step_errors,
            )
        )

        if is_root:
            root_errors = []
            if authority.parent_id is not None:
                root_errors.append("Registered Root CA has a parent.")
            if issuer_certificate.subject != issuer_certificate.issuer:
                root_errors.append("Trusted Root CA is not self-issued.")
            if not _verify_certificate_signature(
                issuer_certificate,
                issuer_certificate,
            ):
                root_errors.append("Trusted Root CA self-signature is invalid.")
            root_constraints_valid, _ = _ca_constraints(issuer_certificate)
            if not root_constraints_valid:
                root_errors.append("Trusted Root CA lacks CA signing constraints.")
            if not _validity(issuer_certificate, now):
                root_errors.append("Trusted Root CA is outside its validity period.")
            if not (
                authority.valid_from <= now < authority.valid_until
            ):
                root_errors.append("Trusted Root CA registry entry is not current.")
            if root_errors:
                chain[-1]["errors"].extend(
                    error
                    for error in root_errors
                    if error not in chain[-1]["errors"]
                )
                chain[-1]["valid"] = False
            errors.extend(step_errors)
            errors.extend(root_errors)
            chain.append(
                _component(
                    issuer_certificate,
                    "Trusted Root CA",
                    issuer_certificate.subject == issuer_certificate.issuer,
                    _verify_certificate_signature(
                        issuer_certificate,
                        issuer_certificate,
                    ),
                    _validity(issuer_certificate, now),
                    root_constraints_valid,
                    "TRUST_ANCHOR",
                    root_errors[:],
                )
            )
            chain_complete = not root_errors
            break

        errors.extend(step_errors)
        if authority.ca_type != CertificateAuthority.Type.SUBORDINATE:
            errors.append("The chain does not terminate at a registered Root CA.")
            break
        if authority.parent_id is None:
            errors.append("Registered Subordinate CA has no parent CA.")
            break
        if label == "Subordinate CA":
            subordinate_ca_count_below += 1
        current_ca_authority = authority
        current_certificate = issuer_certificate
    else:
        errors.append("The CA chain exceeded the registered hierarchy depth.")

    overall_valid = (
        is_end_entity
        and chain_complete
        and not errors
        and all(component["valid"] for component in chain)
    )
    leaf_result = chain[0] if chain else {}
    return {
        "overall_valid": overall_valid,
        "chain_complete": chain_complete,
        "is_end_entity": is_end_entity,
        "issuer_matches": leaf_result.get("issuer_matches", False),
        "signature_valid": leaf_result.get("signature_valid", False),
        "currently_valid": leaf_result.get("currently_valid", False),
        "digital_signature_allowed": is_end_entity,
        "chain": chain,
        "errors": list(dict.fromkeys(errors)),
    }
