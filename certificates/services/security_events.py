import re

from django.utils import timezone


_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_SECRET_ASSIGNMENT = re.compile(
    r"\b(password|passwd|passphrase|token|secret|private[_ -]?key)\b"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.IGNORECASE,
)
_BEARER_TOKEN = re.compile(r"\bBearer\s+\S+", re.IGNORECASE)


def redact_audit_text(value):
    text = str(value or "")
    text = _PRIVATE_KEY_BLOCK.sub("[REDACTED PRIVATE KEY]", text)
    text = _BEARER_TOKEN.sub("Bearer [REDACTED]", text)
    return _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)


def record_security_event(
    *,
    actor=None,
    action,
    description="",
    result="SUCCESS",
    severity=None,
    resource_type="",
    resource_identifier="",
    actor_label="",
):
    """Persist one security event through the existing immutable audit chain."""
    from certificates.models import AuditLog

    if severity is None:
        severity = (
            AuditLog.Severity.MEDIUM
            if result == AuditLog.Result.FAILURE
            else AuditLog.Severity.INFO
        )
    event = AuditLog(
        user=actor if getattr(actor, "is_authenticated", False) else None,
        action=action,
        description=description,
        result=result,
        severity=severity,
        resource_type=resource_type,
        resource_identifier=str(resource_identifier or "")[:150],
        actor_label=actor_label,
        timestamp=timezone.now(),
    )
    event.save(force_insert=True)
    return event
