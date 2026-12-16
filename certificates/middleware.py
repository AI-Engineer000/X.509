import logging

from django.http import Http404

from .models import AuditLog
from .services.security_events import record_security_event

logger = logging.getLogger(__name__)


class ApplicationErrorAuditMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if isinstance(exception, Http404):
            return None

        match = getattr(request, "resolver_match", None)
        endpoint = match.url_name if match else "unresolved"
        user = getattr(request, "user", None)
        try:
            record_security_event(
                actor=user,
                action="APPLICATION_ERROR",
                description=(
                    "An unhandled application exception occurred. "
                    "Details are available only in protected server diagnostics."
                ),
                result=AuditLog.Result.FAILURE,
                severity=AuditLog.Severity.HIGH,
                resource_type="Endpoint",
                resource_identifier=endpoint,
            )
        except Exception as audit_error:
            logger.critical(
                "Application error audit event could not be stored "
                "(endpoint=%s, audit_error=%s).",
                endpoint,
                type(audit_error).__name__,
            )
        logger.error(
            "Unhandled application exception (endpoint=%s, error_type=%s).",
            endpoint,
            type(exception).__name__,
        )
        return None
