import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from datetime import timezone as dt_timezone

GENESIS = "0" * 64


def _paths():
    configured = os.environ.get("X509_AUDIT_HMAC_KEY_PATH")
    if configured:
        key_path = Path(configured).expanduser()
        if not key_path.is_absolute():
            raise ImproperlyConfigured("X509_AUDIT_HMAC_KEY_PATH must be absolute.")
    else:
        app_data_value = os.environ.get("APPDATA")
        if app_data_value:
            app_data = Path(app_data_value)
        elif os.name == "nt":
            app_data = Path(tempfile.gettempdir()).parent
        else:
            app_data = Path.home() / ".local" / "share"
        key_path = app_data / "X509Project" / "audit-integrity.key"
    key_path = key_path.resolve()
    protected = [Path(settings.BASE_DIR).resolve()]
    for name in ("MEDIA_ROOT", "STATIC_ROOT"):
        value = getattr(settings, name, None)
        if value:
            protected.append(Path(value).resolve())
    if any(key_path.is_relative_to(root) for root in protected):
        raise ImproperlyConfigured("Audit integrity key must be outside application and public file directories.")
    return key_path, key_path.with_suffix(".anchor.json")


def _load_key(path, create=True):
    if not create and not path.exists():
        raise ImproperlyConfigured("Audit integrity key is missing.")
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            path.parent.chmod(0o700)
    if not path.exists():
        if not create:
            raise ImproperlyConfigured("Audit integrity key is missing.")
        from certificates.models import AuditChainState
        state = AuditChainState.objects.filter(pk=1).first()
        if state and state.last_record_id:
            raise ImproperlyConfigured("Audit integrity key is missing; refusing to replace it.")
        try:
            from .storage import write_private_key_exclusive
            write_private_key_exclusive(path, secrets.token_bytes(32))
        except FileExistsError:
            pass
    key = path.read_bytes()
    if len(key) < 32:
        raise ImproperlyConfigured("Audit integrity key is invalid or too short.")
    return key


def _canonical(record):
    payload = {
        "id": record.pk,
        "user_id": record.user_id,
        "action": record.action,
        "description": record.description,
        "timestamp": record.timestamp.astimezone(dt_timezone.utc).isoformat(),
        "result": record.result,
        "previous_hash": record.previous_hash,
    }
    has_structured_metadata = (
        getattr(record, "metadata_version", 0) >= 1
        and (
            bool(record.resource_type)
            or bool(record.resource_identifier)
            or bool(record.actor_label)
            or record.severity != "INFO"
        )
    )
    if has_structured_metadata:
        payload.update({
            "metadata_version": record.metadata_version,
            "severity": record.severity,
            "resource_type": record.resource_type,
            "resource_identifier": record.resource_identifier,
            "actor_label": record.actor_label,
        })
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _write_anchor(anchor_path, record_id, digest):
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"record_id": record_id, "hash": digest}, sort_keys=True)
    descriptor, temporary = tempfile.mkstemp(prefix="audit-anchor-", dir=anchor_path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as anchor:
            anchor.write(payload)
            anchor.flush()
            os.fsync(anchor.fileno())
        Path(temporary).replace(anchor_path)
        if os.name != "nt":
            anchor_path.chmod(0o600)
    finally:
        Path(temporary).unlink(missing_ok=True)


def save_audit_record(record, *args, **kwargs):
    from certificates.models import AuditChainState, AuditLog
    key_path, anchor_path = _paths()
    key = _load_key(key_path)
    with transaction.atomic():
        try:
            state = AuditChainState.objects.select_for_update().get(pk=1)
        except AuditChainState.DoesNotExist:
            try:
                with transaction.atomic():
                    state = AuditChainState.objects.create(pk=1)
            except IntegrityError:
                state = AuditChainState.objects.select_for_update().get(pk=1)
        record.timestamp = record.timestamp or timezone.now()
        record.previous_hash = state.last_hash or GENESIS
        record.record_hash = ""
        models_save = super(AuditLog, record).save
        models_save(*args, **kwargs)
        record.record_hash = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
        AuditLog.objects.filter(pk=record.pk).update(
            previous_hash=record.previous_hash, record_hash=record.record_hash
        )
        state.last_record_id = record.pk
        state.last_hash = record.record_hash
        state.save(update_fields=["last_record_id", "last_hash"])
        transaction.on_commit(
            lambda record_id=record.pk, digest=record.record_hash: _write_anchor(
                anchor_path, record_id, digest
            )
        )


def verify_audit_chain():
    from certificates.models import AuditChainState, AuditLog
    key_path, anchor_path = _paths()
    state = AuditChainState.objects.filter(pk=1).first()
    signed_rows = AuditLog.objects.exclude(record_hash="")
    if not signed_rows.exists():
        if state and state.last_record_id:
            return False, "Audit-chain state references missing signed records."
        if anchor_path.exists():
            try:
                anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                return False, "External audit anchor is unreadable."
            if anchor.get("record_id") or anchor.get("hash"):
                return False, "External audit anchor references missing signed records."
        return True, "Audit chain integrity verified (no signed records yet)."
    try:
        key = _load_key(key_path, create=False)
    except ImproperlyConfigured as exc:
        return False, str(exc)
    expected = GENESIS
    chain_started = False
    previous_id = 0
    for record in AuditLog.objects.order_by("pk"):
        if not record.record_hash:
            if chain_started:
                return False, f"Unchained audit row {record.pk} follows the signed chain."
            continue
        chain_started = True
        if record.previous_hash != expected:
            return False, f"Audit chain link is broken at row {record.pk}."
        actual = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual, record.record_hash):
            return False, f"Audit record {record.pk} failed integrity verification."
        expected = record.record_hash
        previous_id = record.pk
    state = AuditChainState.objects.filter(pk=1).first()
    state_id, state_hash = (state.last_record_id, state.last_hash) if state else (0, "")
    if (previous_id, expected if chain_started else "") != (state_id, state_hash):
        return False, "Database audit-chain tail does not match the chain state."
    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        if state_id:
            return False, "External audit anchor is missing or unreadable."
        anchor = {"record_id": 0, "hash": ""}
    if (anchor.get("record_id"), anchor.get("hash")) != (state_id, state_hash):
        return False, "External audit anchor does not match the database chain tail."
    return True, "Audit chain integrity verified."


def backfill_legacy_audit_chain(apps, schema_editor):
    """Sign existing audit rows once during migration without discarding history."""
    AuditLog = apps.get_model("certificates", "AuditLog")
    AuditChainState = apps.get_model("certificates", "AuditChainState")
    rows = list(AuditLog.objects.order_by("pk"))
    if not rows:
        AuditChainState.objects.get_or_create(pk=1)
        return
    key_path, anchor_path = _paths()
    key = _load_key(key_path)
    previous = GENESIS
    for record in rows:
        record.previous_hash = previous
        digest = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
        AuditLog.objects.filter(pk=record.pk).update(
            previous_hash=previous, record_hash=digest
        )
        previous = digest
    AuditChainState.objects.update_or_create(
        pk=1, defaults={"last_record_id": rows[-1].pk, "last_hash": previous}
    )
    transaction.on_commit(lambda: _write_anchor(anchor_path, rows[-1].pk, previous))
