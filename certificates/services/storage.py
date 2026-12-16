import os
import re
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


def _configured_path(setting_name, default=None):
    value = os.environ.get(setting_name, default)
    if not value:
        raise ImproperlyConfigured(
            f"{setting_name} must point to a protected server-side path."
        )

    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ImproperlyConfigured(f"{setting_name} must be an absolute path.")

    resolved = path.resolve()
    protected_roots = [
        Path(settings.BASE_DIR).resolve(),
    ]
    for setting in ("MEDIA_ROOT", "STATIC_ROOT"):
        root = getattr(settings, setting, None)
        if root:
            protected_roots.append(Path(root).resolve())

    if any(resolved.is_relative_to(root) for root in protected_roots):
        raise ImproperlyConfigured(
            f"{setting_name} must be outside the application, media, and static directories."
        )
    return resolved


def get_ca_private_key_path():
    return _configured_path("X509_CA_PRIVATE_KEY_PATH")


def get_subordinate_ca_private_key_path(serial_number):
    if not re.fullmatch(r"[0-9A-F]+", serial_number):
        raise ValueError("Invalid subordinate CA serial number.")

    path = (
        get_ca_private_key_path().parent
        / "subordinate_ca_keys"
        / f"subordinate_ca_{serial_number}.key.pem"
    ).resolve()
    protected_roots = [Path(settings.BASE_DIR).resolve()]
    for setting in ("MEDIA_ROOT", "STATIC_ROOT"):
        root = getattr(settings, setting, None)
        if root:
            protected_roots.append(Path(root).resolve())
    if any(path.is_relative_to(root) for root in protected_roots):
        raise ImproperlyConfigured(
            "Subordinate CA private keys must be stored outside the "
            "application, media, and static directories."
        )
    return path


def get_root_versioned_private_key_path(serial_number):
    if not re.fullmatch(r"[0-9A-F]+", serial_number):
        raise ValueError("Invalid Root CA serial number.")
    path = (get_ca_private_key_path().parent / "root_ca_keys"
            / f"root_ca_{serial_number}.key.pem").resolve()
    protected_roots = [Path(settings.BASE_DIR).resolve()]
    for setting in ("MEDIA_ROOT", "STATIC_ROOT"):
        root = getattr(settings, setting, None)
        if root:
            protected_roots.append(Path(root).resolve())
    if any(path.is_relative_to(root) for root in protected_roots):
        raise ImproperlyConfigured(
            "Root CA private keys must be stored outside the application, media, and static directories."
        )
    return path


def get_authority_private_key_path(authority):
    if authority.ca_type == "ROOT":
        versioned = get_root_versioned_private_key_path(authority.serial_number)
        return versioned if versioned.exists() else get_ca_private_key_path()
    return get_subordinate_ca_private_key_path(authority.serial_number)


def get_ca_certificate_path():
    key_path = get_ca_private_key_path()
    certificate_path = _configured_path(
        "X509_CA_CERTIFICATE_PATH",
        str(key_path.parent / "root_ca_certificate.pem"),
    )
    if certificate_path == key_path:
        raise ImproperlyConfigured(
            "The CA certificate path must not be the private key path."
        )
    return certificate_path


def get_revocations_path():
    key_path = get_ca_private_key_path()
    return _configured_path(
        "X509_REVOCATIONS_PATH",
        str(key_path.parent / "revocations.json"),
    )


def ensure_protected_parent(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.parent.chmod(0o700)


def write_private_key(path, data):
    ensure_protected_parent(path)
    path.write_bytes(data)
    if os.name != "nt":
        path.chmod(0o600)


def write_private_key_exclusive(path, data):
    ensure_protected_parent(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as key_file:
            key_file.write(data)
            key_file.flush()
            os.fsync(key_file.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if os.name != "nt":
        path.chmod(0o600)
