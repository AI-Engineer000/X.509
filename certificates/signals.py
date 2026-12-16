import logging
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.utils import timezone

from .models import AuditLog, UserProfile
from .services.security_events import record_security_event

logger = logging.getLogger(__name__)


def ensure_user_profile(user):
    UserProfile.objects.get_or_create(
        user=user,
        defaults={"role": UserProfile.Role.APPLICANT},
    )


@receiver(post_save, sender=get_user_model())
def create_user_profile(sender, instance, raw=False, **kwargs):
    if not raw:
        ensure_user_profile(instance)


def _record_auth_event(**event):
    try:
        record_security_event(**event)
    except Exception as audit_error:
        logger.error(
            "Authentication security event could not be added to the audit chain "
            "(action=%r, error_type=%s).",
            event.get("action", "unknown"),
            type(audit_error).__name__,
        )


@receiver(user_logged_in)
def record_login_success(sender, request, user, **kwargs):
    _record_auth_event(
        actor=user,
        action="AUTHENTICATION_SUCCESS",
        description="User authentication succeeded.",
        result=AuditLog.Result.SUCCESS,
        severity=AuditLog.Severity.INFO,
        resource_type="Authentication",
        resource_identifier="login",
    )


@receiver(user_login_failed)
def record_login_failure(sender, credentials, request, **kwargs):
    recent_failures = 0
    try:
        username_field = get_user_model().USERNAME_FIELD
        identifier = credentials.get(username_field)
        if identifier is None:
            identifier = credentials.get("username", "")
        actor_label = str(identifier).strip()[:150]
        if actor_label:
            recent_failures = AuditLog.objects.filter(
                action__in=(
                    "AUTHENTICATION_FAILURE",
                    "SUSPICIOUS_AUTHENTICATION_ACTIVITY",
                ),
                actor_label=actor_label,
                timestamp__gte=timezone.now() - timedelta(minutes=15),
            ).count()
    except Exception as audit_error:
        logger.error(
            "Authentication activity could not be evaluated for suspicious patterns "
            "(error_type=%s).",
            type(audit_error).__name__,
        )
        actor_label = ""
    suspicious = recent_failures >= 4
    _record_auth_event(
        action=(
            "SUSPICIOUS_AUTHENTICATION_ACTIVITY"
            if suspicious
            else "AUTHENTICATION_FAILURE"
        ),
        description=(
            "Repeated failed authentication attempts were detected."
            if suspicious
            else "Authentication failed."
        ),
        result=AuditLog.Result.FAILURE,
        severity=(
            AuditLog.Severity.HIGH
            if suspicious
            else AuditLog.Severity.MEDIUM
        ),
        resource_type="Authentication",
        resource_identifier="login",
        actor_label=actor_label,
    )


@receiver(user_logged_out)
def record_logout(sender, request, user, **kwargs):
    _record_auth_event(
        actor=user,
        action="AUTHENTICATION_LOGOUT",
        description="User logged out.",
        result=AuditLog.Result.SUCCESS,
        severity=AuditLog.Severity.INFO,
        resource_type="Authentication",
        resource_identifier="logout",
    )
