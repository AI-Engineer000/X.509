import logging
from datetime import timedelta
from functools import wraps
from django.conf import settings
from django.core.exceptions import ValidationError
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.db.models import Q
from django.shortcuts import render, redirect, get_object_or_404
from django.shortcuts import resolve_url
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.contrib import messages
from django.views.decorators.http import require_POST
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509.extensions import ExtensionNotFound
from .forms import (
    CertificateUploadForm,
    SubordinateCAForm,
    UserRegistrationForm,
)
from cryptography.hazmat.primitives.asymmetric import rsa
from django.http import HttpResponseForbidden, FileResponse, Http404, HttpResponse
from django.urls import reverse
from django.db import IntegrityError, transaction
from pathlib import Path
from django.core.files.base import ContentFile
from .forms import (
    AuditLogFilterForm,
    CSRUploadForm,
    CertificateReviewForm,
    CertificateRevocationForm,
    CRLGenerationForm,
    CertificateRenewalForm,
    CARotationForm,
)
from .services.lifecycle_service import (
    sync_expired_certificates, change_certificate_state,
    deliver_lifecycle_notification,
)
from .services.revocation_service import (
    generate_signed_crl,
    validate_revocation,
    RevocationError,
    next_crl_number,
    build_ocsp_response,
    verify_crl,
)
from .services.chain_verification_service import verify_certificate_chain
from .services.csr_submission_service import (
    validate_uploaded_csr,
    CSRValidationError,
)
from .services.certificate_service import issue_certificate
from .services.subordinate_ca_service import (
    SubordinateCAError,
    create_subordinate_ca,
    rotate_ca_key,
)
from .models import (
    AuditLog,
    Certificate,
    CertificateAuthority,
    CertificateRequest,
    CRLRecord,
    RevocationRecord,
    CertificateSuspension,
    SecurityAssessment,
    UserProfile,
)
from .signals import ensure_user_profile
from .services.security_events import record_security_event
logger = logging.getLogger(__name__)


def _record_event_safely(**event):
    try:
        return record_security_event(**event)
    except Exception as audit_error:
        logger.error(
            "Security event could not be added to the audit chain "
            "(action=%r, error_type=%s).",
            event.get("action", "unknown"),
            type(audit_error).__name__,
        )
        return None


def role_required(*allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        def authorized_view(request, *args, **kwargs):
            profile = UserProfile.objects.filter(
                user=request.user
            ).first()
            is_superuser_admin = (
                request.user.is_superuser
                and UserProfile.Role.ADMIN in allowed_roles
            )
            if (
                not is_superuser_admin
                and (not profile or profile.role not in allowed_roles)
            ):
                endpoint = (
                    request.resolver_match.url_name
                    if request.resolver_match
                    else "unknown"
                )
                _record_event_safely(
                    actor=request.user,
                    action="RBAC_ACCESS_DENIED",
                    description="An authenticated user attempted an unauthorized endpoint.",
                    result=AuditLog.Result.FAILURE,
                    severity=AuditLog.Severity.HIGH,
                    resource_type="Endpoint",
                    resource_identifier=endpoint,
                )
                return HttpResponseForbidden(
                    "You do not have permission to access this page."
                )
            return view_func(request, *args, **kwargs)

        login_protected_view = login_required(authorized_view)

        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                endpoint = (
                    request.resolver_match.url_name
                    if request.resolver_match
                    else "unknown"
                )
                _record_event_safely(
                    action="RBAC_ACCESS_DENIED",
                    description="An anonymous user attempted an authenticated endpoint.",
                    result=AuditLog.Result.FAILURE,
                    severity=AuditLog.Severity.MEDIUM,
                    resource_type="Endpoint",
                    resource_identifier=endpoint,
                    actor_label="Anonymous",
                )
            return login_protected_view(request, *args, **kwargs)

        wrapper.allowed_roles = frozenset(allowed_roles)
        return wrapper
    return decorator


def _is_admin(user):
    if not user.is_authenticated:
        return False
    return (
        user.is_superuser
        or UserProfile.objects.filter(
            user=user,
            role=UserProfile.Role.ADMIN,
        ).exists()
    )


def _shared_context(request, active_page, page_title, page_actions=None):
    authority = CertificateAuthority.objects.filter(is_active=True).first()
    user = request.user
    profile = None
    user_role = ""
    if user.is_authenticated:
        profile = UserProfile.objects.filter(user=user).first()
        if _is_admin(user):
            user_role = UserProfile.Role.ADMIN
        elif profile:
            user_role = profile.role
    if user.is_authenticated:
        display_user = user.get_full_name() or user.get_username()
        display_role = (
            UserProfile.Role.ADMIN.label
            if user_role == UserProfile.Role.ADMIN
            else profile.get_role_display()
            if profile
            else "Authenticated user"
        )
    else:
        display_user = "Guest"
        display_role = "Read-only access"
    return {
        "active_page": active_page,
        "page_title": page_title,
        "page_actions": page_actions or [],
        "active_authorities": CertificateAuthority.objects.filter(
            is_active=True,
            can_issue=True,
        ).count(),
        "authority": authority,
        "authority_name": authority.name if authority else "",
        "display_user": display_user,
        "display_role": display_role,
        "user_role": user_role,
    }


@role_required(
    UserProfile.Role.ADMIN,
    UserProfile.Role.EVALUATOR,
    UserProfile.Role.APPLICANT,
)
def dashboard(request):
    now = timezone.now()
    sync_expired_certificates(now=now, actor=request.user)
    soon = now + timedelta(days=30)
    certificates = Certificate.objects.all()
    profile = UserProfile.objects.filter(user=request.user).first()
    is_admin = _is_admin(request.user)
    dashboard_role = (
        UserProfile.Role.ADMIN if is_admin else profile.role
    )

    if dashboard_role == UserProfile.Role.APPLICANT:
        certificates = certificates.filter(applicant=request.user)

    valid_certificates = certificates.filter(
        status=Certificate.Status.VALID,
        expiry_date__gt=now,
    )
    revoked_certificates = certificates.filter(
        status=Certificate.Status.REVOKED
    )
    expired_certificates = certificates.filter(
        Q(status=Certificate.Status.EXPIRED) | Q(expiry_date__lte=now)
    ).exclude(status=Certificate.Status.REVOKED)
    expiring_soon = valid_certificates.filter(expiry_date__lte=soon)
    total = certificates.count()
    valid_count = valid_certificates.count()
    pending_requests = None
    recent_activities = None
    applicant_requests = None

    if dashboard_role == UserProfile.Role.ADMIN:
        pending_requests = CertificateRequest.objects.filter(
            status=CertificateRequest.Status.PENDING
        ).count()
        recent_activities = (
            AuditLog.objects.select_related("user")
            .exclude(
                Q(resource_type__iexact="Authentication")
                | Q(action__startswith="AUTHENTICATION_")
                | Q(action__startswith="SUSPICIOUS_AUTHENTICATION_")
            )
            .order_by("-timestamp")[:5]
        )
    elif dashboard_role == UserProfile.Role.APPLICANT:
        applicant_requests = CertificateRequest.objects.filter(
            applicant=request.user
        ).order_by("-submitted_at")
        pending_requests = applicant_requests.filter(
            status=CertificateRequest.Status.PENDING
        ).count()

    if dashboard_role == UserProfile.Role.ADMIN:
        page_actions = [
            {
                "label": "Certificate Requests",
                "href": reverse("request-issuance"),
                "primary": True,
            },
            {"label": "CRL Status", "href": reverse("revocation-crl")},
        ]
    elif dashboard_role == UserProfile.Role.EVALUATOR:
        page_actions = [
            {
                "label": "CA Management",
                "href": reverse("ca-management"),
                "primary": True,
            },
            {"label": "Audit Logs", "href": reverse("audit-logs")},
        ]
    else:
        page_actions = [
            {
                "label": "My Certificate Requests",
                "href": reverse("request-issuance"),
                "primary": True,
            },
        ]

    context = _shared_context(
        request,
        "dashboard",
        "Dashboard",
        page_actions,
    )
    context.update({
        "dashboard_role": dashboard_role,
        "total_certificates": total,
        "valid_certificates": valid_count,
        "valid_percentage": round(valid_count * 100 / total) if total else 0,
        "revoked_certificates": revoked_certificates.count(),
        "expired_certificates": expired_certificates.count(),
        "expiring_soon": expiring_soon.count(),
        "pending_requests": pending_requests,
        "recent_activities": recent_activities,
        "applicant_requests": applicant_requests,
        "applicant_certificates": (
            certificates.order_by("-issued_at")
            if dashboard_role == UserProfile.Role.APPLICANT
            else None
        ),
        "valid_chart": valid_count,
        "revoked_chart": revoked_certificates.count(),
        "expired_chart": expired_certificates.count(),
        "valid_share": round(valid_count * 100 / total) if total else 0,
        "revoked_share": round(revoked_certificates.count() * 100 / total) if total else 0,
        "expired_share": round(expired_certificates.count() * 100 / total) if total else 0,
    })
    return render(request, "certificates/dashboard.html", context)


def _get_registered_authority():
    return (
        CertificateAuthority.objects.filter(
            ca_type=CertificateAuthority.Type.ROOT,
            is_active=True,
            can_issue=True,
        ).order_by("-created_at", "-pk").first()
        or CertificateAuthority.objects.filter(
            ca_type=CertificateAuthority.Type.ROOT
        ).order_by("-created_at").first()
    )


def _load_public_ca_certificate(authority):
    """
    Safely read and parse the public X.509 certificate for a registered CA.
    Never reads or returns private-key material.
    """
    if authority is None:
        return None, None, "No Root CA is registered in the database."

    if not authority.certificate_file:
        return (
            None,
            None,
            "The registered Root CA has no certificate file attached.",
        )

    try:
        with authority.certificate_file.open("rb") as cert_file:
            cert_bytes = cert_file.read()
    except OSError:
        return (
            None,
            None,
            "The registered Root CA certificate file is unavailable on disk.",
        )

    if b"PRIVATE KEY" in cert_bytes:
        return (
            None,
            None,
            "Invalid CA certificate file: private key material is forbidden.",
        )

    try:
        certificate = x509.load_pem_x509_certificate(cert_bytes)
    except (ValueError, TypeError):
        return (
            None,
            None,
            "The registered Root CA certificate file is not valid PEM X.509 data.",
        )

    public_pem = certificate.public_bytes(serialization.Encoding.PEM).decode(
        "utf-8"
    )
    return certificate, public_pem, None


def _ca_status(authority, now):
    if authority.valid_from > now:
        return "Not yet valid"
    if authority.valid_until <= now:
        return "Expired"
    if not authority.is_active:
        return "Inactive"
    if not authority.can_issue:
        return "Rotated (verification only)"
    if not authority.certificate_file:
        return "Certificate unavailable"
    return "Active"


def _build_ca_hierarchy(authorities, now):
    authorities_by_id = {authority.pk: authority for authority in authorities}
    nodes = {
        authority.pk: {
            "authority": authority,
            "status": _ca_status(authority, now),
            "children": [],
        }
        for authority in authorities
    }
    roots = []

    def creates_cycle(authority_id, parent_id):
        visited = set()
        current_id = parent_id
        while current_id is not None:
            if current_id == authority_id or current_id in visited:
                return True
            visited.add(current_id)
            current = authorities_by_id.get(current_id)
            current_id = current.parent_id if current is not None else None
        return False

    for authority in authorities:
        node = nodes[authority.pk]
        parent_node = nodes.get(authority.parent_id)
        if (
            parent_node is None
            or parent_node is node
            or creates_cycle(authority.pk, authority.parent_id)
        ):
            roots.append(node)
        else:
            parent_node["children"].append(node)

    def sort_nodes(items):
        items.sort(
            key=lambda item: (
                item["authority"].ca_type != CertificateAuthority.Type.ROOT,
                item["authority"].name.casefold(),
            )
        )
        for item in items:
            sort_nodes(item["children"])

    sort_nodes(roots)

    return roots


def _certificate_detail_context(authority, certificate):
    public_key = certificate.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        key_info = f"RSA {public_key.key_size}-bit"
    else:
        key_info = type(public_key).__name__

    extensions = []
    for extension in certificate.extensions:
        value = extension.value
        if isinstance(value, x509.BasicConstraints):
            description = (
                f"CA={value.ca}, path length={value.path_length}"
            )
        elif isinstance(value, x509.KeyUsage):
            usages = [
                label
                for attribute, label in (
                    ("digital_signature", "digitalSignature"),
                    ("content_commitment", "contentCommitment"),
                    ("key_encipherment", "keyEncipherment"),
                    ("data_encipherment", "dataEncipherment"),
                    ("key_agreement", "keyAgreement"),
                    ("key_cert_sign", "keyCertSign"),
                    ("crl_sign", "cRLSign"),
                )
                if getattr(value, attribute)
            ]
            description = ", ".join(usages) or "No usages"
        elif isinstance(value, x509.SubjectKeyIdentifier):
            description = value.digest.hex().upper()
        elif isinstance(value, x509.AuthorityKeyIdentifier):
            description = (
                value.key_identifier.hex().upper()
                if value.key_identifier
                else "Unavailable"
            )
        else:
            description = str(value)
        extensions.append({
            "oid": extension.oid.dotted_string,
            "name": extension.oid._name or extension.oid.dotted_string,
            "critical": extension.critical,
            "value": description,
        })

    return {
        "authority": authority,
        "parent": authority.parent,
        "certificate": certificate,
        "key_info": key_info,
        "signature_algorithm": (
            certificate.signature_hash_algorithm.name.upper()
            if certificate.signature_hash_algorithm
            else "Unknown"
        ),
        "extensions": extensions,
        "status": _ca_status(authority, timezone.now()),
    }


@role_required("ADMIN", "EVALUATOR")
def ca_management(request):
    authorities = list(
        CertificateAuthority.objects.select_related("parent").order_by(
            "created_at",
            "pk",
        )
    )
    now = timezone.now()
    hierarchy = _build_ca_hierarchy(authorities, now)
    ca_authority = next(
        (
            authority
            for authority in reversed(authorities)
            if authority.ca_type == CertificateAuthority.Type.ROOT and authority.can_issue
        ),
        next((a for a in authorities if a.ca_type == CertificateAuthority.Type.ROOT), None),
    )
    certificate, ca_pem_content, ca_error_message = _load_public_ca_certificate(
        ca_authority
    )

    ca_key_info = None
    ca_signature_algorithm = None
    ca_issuer = None
    if certificate is not None:
        public_key = certificate.public_key()
        if isinstance(public_key, rsa.RSAPublicKey):
            ca_key_info = f"RSA {public_key.key_size}-bit"
        else:
            ca_key_info = type(public_key).__name__
        ca_signature_algorithm = (
            certificate.signature_hash_algorithm.name.upper()
            if certificate.signature_hash_algorithm
            else "Unknown"
        )
        ca_issuer = certificate.issuer.rfc4514_string()

    if ca_pem_content:
        page_actions = [
            {
                "label": "Download Root CA (.crt)",
                "href": reverse(
                    "download-ca-certificate",
                    kwargs={"file_format": "crt"},
                ),
                "primary": True,
            },
            {
                "label": "Download PEM (.pem)",
                "href": reverse(
                    "download-ca-certificate",
                    kwargs={"file_format": "pem"},
                ),
            },
        ]
    else:
        page_actions = [
            {
                "label": "Root CA Certificate (.crt) — unavailable",
                "disabled": True,
            },
            {"label": "Download PEM — unavailable", "disabled": True},
        ]
    if _is_admin(request.user):
        page_actions.append(
            {"label": "Inspect CRL", "href": reverse("revocation-crl")}
        )
        page_actions.append(
            {
                "label": "Create Subordinate CA",
                "href": reverse("create-subordinate-ca"),
                "primary": True,
            }
        )

    context = _shared_context(
        request,
        "ca-management",
        "CA Management",
        page_actions,
    )
    context.update({
        "ca_authority": ca_authority,
        "ca_hierarchy": hierarchy,
        "ca_pem_content": ca_pem_content,
        "ca_error_message": ca_error_message,
        "ca_key_info": ca_key_info,
        "ca_signature_algorithm": ca_signature_algorithm,
        "ca_issuer": ca_issuer,
        "latest_crl": CRLRecord.objects.order_by("-generated_at").first(),
        "revoked_count": RevocationRecord.objects.count(),
    })
    return render(
        request,
        "certificates/workspace.html",
        context | {"workspace": "ca"},
    )


@role_required("ADMIN", "EVALUATOR")
def ca_detail(request, pk):
    authority = get_object_or_404(
        CertificateAuthority.objects.select_related("parent"),
        pk=pk,
    )
    certificate, _, error_message = _load_public_ca_certificate(authority)
    context = _shared_context(
        request,
        "ca-management",
        f"CA Details: {authority.name}",
        [
            {
                "label": "Download PEM",
                "href": reverse(
                    "download-authority-certificate",
                    kwargs={"pk": authority.pk, "file_format": "pem"},
                ),
                "primary": True,
            },
            {
                "label": "Download CRT",
                "href": reverse(
                    "download-authority-certificate",
                    kwargs={"pk": authority.pk, "file_format": "crt"},
                ),
            },
            {"label": "Back to CA Management", "href": reverse("ca-management")},
        ],
    )
    context.update(
        _certificate_detail_context(authority, certificate)
        if certificate is not None
        else {
            "authority": authority,
            "parent": authority.parent,
            "certificate": None,
            "extensions": [],
            "status": _ca_status(authority, timezone.now()),
        }
    )
    context["ca_error_message"] = error_message
    return render(request, "certificates/ca/detail.html", context)


@role_required("ADMIN")
def create_subordinate_ca_view(request):
    form = SubordinateCAForm(request.POST or None)
    if request.method == "POST":
        if form.is_valid():
            try:
                authority = create_subordinate_ca(
                    parent=form.cleaned_data["parent"],
                    name=form.cleaned_data["name"],
                    common_name=form.cleaned_data["common_name"],
                    organization=form.cleaned_data["organization"],
                    country=form.cleaned_data["country"],
                    parent_password=form.cleaned_data["parent_password"],
                    subordinate_key_password=form.cleaned_data[
                        "subordinate_key_password"
                    ],
                )
            except SubordinateCAError as exc:
                logger.warning(
                    "Subordinate CA creation was rejected for user %s.",
                    request.user.pk,
                )
                AuditLog.objects.create(
                    user=request.user,
                    action="Subordinate CA creation failed",
                    description="Subordinate CA creation failed validation.",
                    result=AuditLog.Result.FAILURE,
                    resource_type="CA",
                    resource_identifier=str(form.cleaned_data["parent"].pk),
                )
                form.add_error(None, str(exc))
            except Exception as exc:
                logger.error(
                    "Unexpected subordinate CA creation failure "
                    "(user=%s, error_type=%s).",
                    request.user.pk,
                    type(exc).__name__,
                )
                AuditLog.objects.create(
                    user=request.user,
                    action="Subordinate CA creation failed",
                    description="Unexpected error during subordinate CA creation.",
                    result=AuditLog.Result.FAILURE,
                    resource_type="CA",
                    resource_identifier=str(form.cleaned_data["parent"].pk),
                )
                form.add_error(
                    None,
                    "Subordinate CA creation failed. Check server configuration and logs.",
                )
            else:
                AuditLog.objects.create(
                    user=request.user,
                    action="Subordinate CA created",
                    description=(
                        f"Subordinate CA {authority.serial_number} created "
                        f"under parent CA {authority.parent.serial_number}."
                    ),
                    result=AuditLog.Result.SUCCESS,
                    resource_type="CA",
                    resource_identifier=authority.serial_number,
                )
                messages.success(
                    request,
                    f"Subordinate CA '{authority.name}' was created successfully.",
                )
                return redirect("ca-management")
        else:
            AuditLog.objects.create(
                user=request.user,
                action="Subordinate CA creation failed",
                description="Invalid subordinate CA creation form submitted.",
                result=AuditLog.Result.FAILURE,
                resource_type="CA",
            )

    context = _shared_context(
        request,
        "ca-management",
        "Create Subordinate CA",
        [{"label": "Back to CA Management", "href": reverse("ca-management")}],
    )
    context["form"] = form
    return render(
        request,
        "certificates/ca/create_subordinate.html",
        context,
    )


@role_required("ADMIN", "EVALUATOR")
def download_ca_certificate(request, file_format):
    fmt = file_format.lower()
    if fmt not in {"pem", "crt"}:
        raise Http404("Unsupported certificate format.")

    ca_authority = _get_registered_authority()
    certificate, _, _ = _load_public_ca_certificate(ca_authority)
    if certificate is None:
        raise Http404("Root CA certificate is unavailable.")

    public_pem_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    content_type = (
        "application/x-pem-file"
        if fmt == "pem"
        else "application/x-x509-ca-cert"
    )
    response = HttpResponse(public_pem_bytes, content_type=content_type)
    response["Content-Disposition"] = (
        f'attachment; filename="root_ca_certificate.{fmt}"'
    )
    return response


@role_required("ADMIN", "EVALUATOR")
def download_authority_certificate(request, pk, file_format):
    fmt = file_format.lower()
    if fmt not in {"pem", "crt"}:
        raise Http404("Unsupported certificate format.")

    authority = get_object_or_404(CertificateAuthority, pk=pk)
    certificate, _, _ = _load_public_ca_certificate(authority)
    if certificate is None:
        raise Http404("CA certificate is unavailable.")

    response = HttpResponse(
        certificate.public_bytes(serialization.Encoding.PEM),
        content_type=(
            "application/x-pem-file"
            if fmt == "pem"
            else "application/x-x509-ca-cert"
        ),
    )
    response["Content-Disposition"] = (
        f'attachment; filename="ca_certificate_{authority.pk}.{fmt}"'
    )
    return response


@role_required("ADMIN", "APPLICANT")
def request_issuance(request):
    csr_form = CSRUploadForm()

    if request.method == "POST":
        if not request.user.is_authenticated:
            return HttpResponseForbidden(
                "Login is required to submit a certificate request."
            )

        csr_form = CSRUploadForm(
            request.POST,
            request.FILES,
        )

        if csr_form.is_valid():
            uploaded_csr = csr_form.cleaned_data["csr_file"]

            try:
                csr, subject = validate_uploaded_csr(uploaded_csr)

                with transaction.atomic():
                    certificate_request = CertificateRequest.objects.create(
                        applicant=request.user,
                        submission_method=(
                            CertificateRequest.SubmissionMethod.UPLOAD
                        ),
                        csr_file=uploaded_csr,
                        subject=subject,
                        status=CertificateRequest.Status.PENDING,
                    )

                    AuditLog.objects.create(
                        user=request.user,
                        action="CSR submitted",
                        description=(
                            f"Certificate request #{certificate_request.id} "
                            f"submitted. Subject: {subject}"
                        ),
                        result=AuditLog.Result.SUCCESS,
                    )

                messages.success(
                    request,
                    f"CSR submitted successfully. Request ID: "
                    f"#{certificate_request.id}",
                )

                return redirect("request-issuance")

            except CSRValidationError as error:
                csr_form.add_error("csr_file", str(error))

            except Exception:
                messages.error(
                    request,
                    "Unable to submit the CSR. Please try again.",
                )

    # Keep your existing GET/queryset/context logic below.
    context = _shared_context(
        request,
        "request-issuance",
        "Certificate Requests & Issuance",
        [{"label": "Submit CSR", "href": "#submit-csr", "primary": True}],
    )

    if _is_admin(request.user):
        pending_requests = CertificateRequest.objects.filter(
            status=CertificateRequest.Status.PENDING
        )
    elif request.user.is_authenticated:
        pending_requests = CertificateRequest.objects.filter(
            applicant=request.user
        )
    else:
        pending_requests = CertificateRequest.objects.none()

    context.update({
        "csr_form": csr_form,
        "review_form": CertificateReviewForm(),
        "pending_requests": pending_requests.select_related(
            "applicant"
        ).order_by("-submitted_at")[:20],
        "pending_requests_list": pending_requests.select_related(
            "applicant"
        ).order_by("-submitted_at")[:20],
        "issued_certificates": (
            Certificate.objects.filter(applicant=request.user)
            .order_by("-issued_at")
            if request.user.is_authenticated
            else Certificate.objects.none()
        ),
    })
    return render(request, "certificates/workspace.html", context | {"workspace": "requests"})

@role_required("ADMIN", "APPLICANT", "EVALUATOR")
def verification(request):
    context = _shared_context(
        request,
        "verification",
        "Verification & Validation",
        [{"label": "Upload certificate", "href": "#verify-certificate", "primary": True}],
    )

    verification_form = CertificateUploadForm()
    verification_result = None
    verification_error = None
    verification_checks = None
    verification_summary = None
    root_authority = CertificateAuthority.objects.filter(
        ca_type=CertificateAuthority.Type.ROOT,
        is_active=True,
    ).first()
    context["authority"] = root_authority
    context["authority_name"] = root_authority.name if root_authority else ""

    if request.method == "POST":
        verification_form = CertificateUploadForm(request.POST, request.FILES)
        if verification_form.is_valid():
            uploaded_file = verification_form.cleaned_data["certificate_file"]
            try:
                certificate = x509.load_pem_x509_certificate(
                    uploaded_file.read()
                )
                authorities = list(
                    CertificateAuthority.objects.select_related("parent")
                    .all()
                )
                verification_result = verify_certificate_chain(
                    certificate,
                    authorities,
                )
                chain = verification_result["chain"]
                leaf = chain[0] if chain else {}
                signature_valid = verification_result["signature_valid"]
                currently_valid = verification_result["currently_valid"]
                issuer_trusted = (
                    verification_result["chain_complete"]
                    and verification_result["issuer_matches"]
                )
                revocation_clear = bool(chain) and all(
                    item["revocation_status"]
                    not in {"REVOKED", "SUSPENDED", "INVALID"}
                    for item in chain
                )
                key_usage_valid = (
                    verification_result["digital_signature_allowed"]
                    and bool(leaf.get("constraints_valid"))
                )
                verification_checks = [
                    {
                        "label": "Signature Integrity",
                        "passed": signature_valid,
                        "explanation": (
                            "The certificate signature matches its issuer."
                            if signature_valid
                            else "The certificate signature could not be validated."
                        ),
                    },
                    {
                        "label": "Validity Period",
                        "passed": currently_valid,
                        "explanation": (
                            "The certificate is within its validity dates."
                            if currently_valid
                            else "The certificate is outside its validity dates."
                        ),
                    },
                    {
                        "label": "Issuer & Chain of Trust",
                        "passed": issuer_trusted,
                        "explanation": (
                            "The issuer and registered certificate chain are trusted."
                            if issuer_trusted
                            else "The issuer or registered certificate chain could not be trusted."
                        ),
                    },
                    {
                        "label": "Revocation/CRL Status",
                        "passed": revocation_clear,
                        "explanation": (
                            "No certificate in the evaluated chain is marked revoked or invalid."
                            if revocation_clear
                            else "A revocation or CRL issue was found, or the chain could not be checked."
                        ),
                    },
                    {
                        "label": "Key Usage & Security Configuration",
                        "passed": key_usage_valid,
                        "explanation": (
                            "Key usage and certificate constraints permit the requested role."
                            if key_usage_valid
                            else "Key usage or certificate constraints do not permit the requested role."
                        ),
                    },
                ]
                verification_summary = {
                    "subject": leaf.get("subject")
                    or certificate.subject.rfc4514_string(),
                    "issuer": leaf.get("issuer")
                    or certificate.issuer.rfc4514_string(),
                    "serial_number": leaf.get(
                        "serial_number", format(certificate.serial_number, "X")
                    ),
                }
                crl_failure = any(
                    component.get("revocation_status") == "INVALID"
                    for component in verification_result["chain"]
                )
                if crl_failure:
                    _record_event_safely(
                        actor=request.user,
                        action="CRL_VERIFICATION_FAILED",
                        description=(
                            "Certificate chain verification could not validate "
                            "an issuer CRL."
                        ),
                        result=AuditLog.Result.FAILURE,
                        severity=AuditLog.Severity.HIGH,
                        resource_type="CRL",
                        resource_identifier="issuer-chain",
                    )
                valid = verification_result["overall_valid"]
                _record_event_safely(
                    actor=request.user,
                    action=(
                        "CERTIFICATE_VERIFICATION_SUCCEEDED"
                        if valid
                        else "CERTIFICATE_VERIFICATION_FAILED"
                    ),
                    description=(
                        "Certificate chain verification completed."
                        if valid
                        else "Certificate chain verification rejected the uploaded certificate."
                    ),
                    result=(
                        AuditLog.Result.SUCCESS
                        if valid
                        else AuditLog.Result.FAILURE
                    ),
                    severity=(
                        AuditLog.Severity.INFO
                        if valid
                        else AuditLog.Severity.HIGH
                    ),
                    resource_type="Certificate",
                    resource_identifier=format(certificate.serial_number, "X"),
                )
            except (
                ValueError,
                InvalidSignature,
                UnsupportedAlgorithm,
                ExtensionNotFound,
            ):
                _record_event_safely(
                    actor=request.user,
                    action="CERTIFICATE_VERIFICATION_FAILED",
                    description="Uploaded certificate was malformed or could not be verified.",
                    result=AuditLog.Result.FAILURE,
                    severity=AuditLog.Severity.MEDIUM,
                    resource_type="Certificate",
                    resource_identifier="uploaded-certificate",
                )
                verification_error = (
                    "Certificate could not be verified. "
                    "Check that the uploaded file is a valid supported PEM "
                    "certificate and that registered CA certificates are usable."
                )
        else:
            _record_event_safely(
                actor=request.user,
                action="CERTIFICATE_VERIFICATION_FAILED",
                description="Certificate verification form submission was invalid.",
                result=AuditLog.Result.FAILURE,
                severity=AuditLog.Severity.MEDIUM,
                resource_type="Certificate",
                resource_identifier="uploaded-certificate",
            )
    context.update({
        "workspace": "verification",
        "verification_form": verification_form,
        "verification_result": verification_result,
        "verification_error": verification_error,
        "verification_checks": verification_checks,
        "verification_summary": verification_summary,
    })
    return render(request, "certificates/workspace.html", context)


@require_POST
def ocsp_responder(request):
    if request.content_type != "application/ocsp-request":
        _record_event_safely(
            action="OCSP_REQUEST_REJECTED",
            description="OCSP request used an unsupported content type.",
            result=AuditLog.Result.FAILURE,
            severity=AuditLog.Severity.LOW,
            resource_type="OCSP",
            resource_identifier="responder",
        )
        return HttpResponse(
            "Expected application/ocsp-request.",
            status=415,
            content_type="text/plain",
        )
    if not request.body or len(request.body) > 65536:
        _record_event_safely(
            action="OCSP_REQUEST_REJECTED",
            description="OCSP request payload size was outside the accepted range.",
            result=AuditLog.Result.FAILURE,
            severity=AuditLog.Severity.MEDIUM,
            resource_type="OCSP",
            resource_identifier="responder",
        )
        return HttpResponse(
            "OCSP request must be between 1 and 65536 bytes.",
            status=400,
            content_type="text/plain",
        )
    try:
        response = build_ocsp_response(
            request.body,
            CertificateAuthority.objects.all(),
        )
    except RevocationError as exc:
        logger.error(
            "OCSP response could not be created (error_type=%s).",
            type(exc).__name__,
        )
        _record_event_safely(
            action="OCSP_RESPONSE_FAILED",
            description="OCSP response signing or status lookup failed.",
            result=AuditLog.Result.FAILURE,
            severity=AuditLog.Severity.HIGH,
            resource_type="OCSP",
            resource_identifier="responder",
        )
        return HttpResponse(
            "OCSP response signing is unavailable for this issuer.",
            status=503,
            content_type="text/plain",
        )
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        logger.error(
            "OCSP request could not be processed (error_type=%s).",
            type(exc).__name__,
        )
        _record_event_safely(
            action="OCSP_REQUEST_FAILED",
            description="OCSP request was malformed or unsupported.",
            result=AuditLog.Result.FAILURE,
            severity=AuditLog.Severity.MEDIUM,
            resource_type="OCSP",
            resource_identifier="responder",
        )
        return HttpResponse(
            "The OCSP request is malformed or unsupported.",
            status=400,
            content_type="text/plain",
        )
    return HttpResponse(
        response.public_bytes(serialization.Encoding.DER),
        content_type="application/ocsp-response",
    )


@role_required("ADMIN")
def revocation_crl(request):
    context = _shared_context(
        request,
        "revocation-crl",
        "Revocation & CRL Management",
        [
            {
                "label": "Revoke Certificate",
                "href": "#revoke-certificate",
                "primary": True,
            },
            {
                "label": "Generate CRL",
                "href": "#crl-publisher",
            },
        ],
    )

    revocation_form = CertificateRevocationForm()
    crl_form = CRLGenerationForm()

    success_message = None
    error_message = None

    if request.method == "POST":
        action = request.POST.get("action")

        if action == "revoke":

            revocation_form = CertificateRevocationForm(
                request.POST
            )

            if revocation_form.is_valid():
                certificate = revocation_form.cleaned_data["certificate"]
                revoked_authority = revocation_form.cleaned_data[
                    "revoked_authority"
                ]
                reason = revocation_form.cleaned_data["reason"]
                password = revocation_form.cleaned_data["ca_password"]
                authority = (
                    certificate.authority
                    if certificate
                    else revoked_authority.parent
                )
                if authority is None or not authority.certificate_file:
                    error_message = "The issuing CA certificate is unavailable."
                else:
                    try:
                        target = certificate or revoked_authority
                        duplicate = (
                            RevocationRecord.objects.filter(
                                certificate=certificate
                            ).exists()
                            if certificate
                            else RevocationRecord.objects.filter(
                                revoked_authority=revoked_authority
                            ).exists()
                        )
                        if duplicate:
                            raise RevocationError(
                                "This certificate or CA is already revoked."
                            )
                        with authority.certificate_file.open("rb") as ca_file:
                            ca_certificate = x509.load_pem_x509_certificate(
                                ca_file.read()
                            )
                        with target.certificate_file.open("rb") as target_file:
                            target_certificate = x509.load_pem_x509_certificate(
                                target_file.read()
                            )
                        revocation = validate_revocation(
                            target_certificate,
                            authority,
                            ca_certificate,
                            password,
                            reason,
                        )
                        with transaction.atomic():
                            authority = CertificateAuthority.objects.select_for_update().get(pk=authority.pk)
                            if (not authority.is_active
                                    or RevocationRecord.objects.filter(revoked_authority=authority).exists()):
                                raise RevocationError("Issuing CA became unavailable during revocation.")
                            record_fields = {
                                "reason": revocation["reason"],
                                "revoked_by": request.user,
                            }
                            if certificate:
                                certificate = Certificate.objects.select_for_update().get(pk=certificate.pk)
                                if (certificate.status in {Certificate.Status.REVOKED, Certificate.Status.SUSPENDED}
                                        or RevocationRecord.objects.filter(certificate=certificate).exists()):
                                    raise RevocationError("Certificate state changed during revocation.")
                                record_fields["certificate"] = certificate
                                certificate.status = Certificate.Status.REVOKED
                                certificate.save(update_fields=["status"])
                                CertificateSuspension.objects.filter(
                                    certificate=certificate,
                                    reactivated_at__isnull=True,
                                ).update(
                                    reactivated_at=timezone.now(),
                                    reactivated_by=request.user,
                                )
                            else:
                                revoked_authority = CertificateAuthority.objects.select_for_update().get(pk=revoked_authority.pk)
                                if (not revoked_authority.is_active
                                        or RevocationRecord.objects.filter(revoked_authority=revoked_authority).exists()):
                                    raise RevocationError("CA state changed during revocation.")
                                record_fields["revoked_authority"] = (
                                    revoked_authority
                                )
                                revoked_authority.is_active = False
                                revoked_authority.save(update_fields=["is_active"])
                            RevocationRecord.objects.create(**record_fields)
                            AuditLog.objects.create(
                                user=request.user,
                                action="CERTIFICATE_REVOKED",
                                description=(
                                    f"Serial {revocation['serial_number']} "
                                    f"revoked by CA {authority.serial_number}; "
                                    f"reason: {reason}."
                                ),
                                result=AuditLog.Result.SUCCESS,
                                resource_type=(
                                    "Certificate" if certificate else "CA"
                                ),
                                resource_identifier=(
                                    revocation["serial_number"]
                                ),
                            )
                        if certificate:
                            deliver_lifecycle_notification("REVOKED", certificate=certificate)
                        elif revoked_authority:
                            deliver_lifecycle_notification("REVOKED", authority=revoked_authority)
                        success_message = "Certificate successfully revoked."
                    except (
                        IntegrityError,
                        RevocationError,
                        OSError,
                        ValueError,
                        TypeError,
                    ) as exc:
                        logger.error(
                            "Certificate revocation failed (error_type=%s).",
                            type(exc).__name__,
                        )
                        error_message = (
                            "Revocation failed. Check the CA password, "
                            "certificate and selected issuer."
                        )
            else:
                error_message = "Revocation request is invalid. Check the selected target and required fields."

        elif action == "generate_crl":
            crl_form = CRLGenerationForm(request.POST)
            if crl_form.is_valid():
                authority = crl_form.cleaned_data["authority"]
                password = crl_form.cleaned_data["ca_password"]
                try:
                    with authority.certificate_file.open("rb") as ca_file:
                        ca_certificate = x509.load_pem_x509_certificate(
                            ca_file.read()
                        )
                    next_number = next_crl_number()
                    records = RevocationRecord.objects.filter(
                        Q(certificate__authority=authority)
                        | Q(revoked_authority__parent=authority)
                    ).select_related("certificate", "revoked_authority")
                    suspensions = CertificateSuspension.objects.filter(
                        certificate__authority=authority,
                        reactivated_at__isnull=True,
                    ).select_related("certificate")
                    crl = generate_signed_crl(
                        authority,
                        ca_certificate,
                        password,
                        records,
                        next_number,
                        suspensions=suspensions,
                    )
                    crl_data = crl.public_bytes(
                        serialization.Encoding.PEM
                    )
                    crl_record = CRLRecord(
                        authority=authority,
                        crl_number=next_number,
                        generated_at=timezone.now(),
                        next_update=crl.next_update_utc,
                        generated_by=request.user,
                    )
                    crl_record.crl_file.save(
                        f"ca_{authority.pk}_crl_{next_number}.pem",
                        ContentFile(crl_data),
                        save=False,
                    )
                    stored_crl_name = crl_record.crl_file.name
                    try:
                        with transaction.atomic():
                            crl_record.save()
                            AuditLog.objects.create(
                                user=request.user,
                                action="CRL_GENERATED",
                                description=(
                                    f"CRL number {next_number} generated for "
                                    f"CA {authority.serial_number}."
                                ),
                                result=AuditLog.Result.SUCCESS,
                                resource_type="CRL",
                                resource_identifier=str(next_number),
                            )
                    except Exception:
                        crl_record.crl_file.storage.delete(stored_crl_name)
                        raise
                    success_message = "Signed CRL generated successfully."
                except (
                    IntegrityError,
                    RevocationError,
                    OSError,
                    ValueError,
                    TypeError,
                ) as exc:
                    logger.error(
                        "CRL generation failed (error_type=%s).",
                        type(exc).__name__,
                    )
                    error_message = (
                        "CRL generation failed. Check CA password "
                        "and server logs."
                    )

    if request.method == "POST" and error_message:
        AuditLog.objects.create(
            user=request.user,
            action="REVOCATION_ACTION_FAILED",
            description=f"Revocation or CRL action {request.POST.get('action', '')!r} failed.",
            result=AuditLog.Result.FAILURE,
        )

    context.update({
        "workspace": "revocation",
        "revocation_records": RevocationRecord.objects.select_related(
            "certificate", "revoked_authority", "revoked_by"
        ).order_by("-revoked_at")[:50],
        "crl_records": CRLRecord.objects.select_related(
            "authority"
        ).order_by("-generated_at")[:30],
        "latest_crl": CRLRecord.objects.order_by("-generated_at").first(),
        "revoked_count": RevocationRecord.objects.count(),
        "revocation_form": revocation_form,
        "crl_form": crl_form,
        "success_message": success_message,
        "error_message": error_message,
    })

    return render(
        request,
        "certificates/workspace.html",
        context,
    )
@role_required("ADMIN")
def download_crl(request, pk):

    crl_record = get_object_or_404(
        CRLRecord.objects.select_related("authority"),
        pk=pk,
    )

    if not crl_record.crl_file or crl_record.authority is None:
        raise Http404("CRL file not found.")

    try:
        with crl_record.authority.certificate_file.open("rb") as cert_file:
            ca_certificate = x509.load_pem_x509_certificate(cert_file.read())
        with crl_record.crl_file.open("rb") as crl_file:
            crl_data = crl_file.read()
        crl = x509.load_pem_x509_crl(crl_data)
        valid, _ = verify_crl(crl, ca_certificate)
        if not valid:
            raise Http404("CRL is invalid or expired.")
        response = HttpResponse(crl_data, content_type="application/x-pem-file")
        response["Content-Disposition"] = (
            f'attachment; filename="ca_{crl_record.authority_id}_crl.pem"'
        )
        return response
    except Http404:
        raise
    except (OSError, ValueError, TypeError):
        raise Http404("CRL file is unavailable.")

@role_required("ADMIN", "APPLICANT")
def lifecycle(request):
    now = timezone.now()
    soon = now + timedelta(days=30)
    expired_updated = sync_expired_certificates(now=now, actor=request.user)
    if expired_updated and request.user.is_authenticated:
        messages.info(
            request,
            f"{expired_updated} expired certificate(s) automatically updated to EXPIRED.",
        )

    is_admin = _is_admin(request.user)
    if is_admin:
        base_qs = Certificate.objects.select_related(
            "authority", "applicant", "request", "renewed_from"
        ).order_by("-issued_at")
    else:
        base_qs = Certificate.objects.select_related(
            "authority", "applicant", "request", "renewed_from"
        ).filter(applicant=request.user).order_by("-issued_at")

    status_filter = (request.GET.get("status") or "ALL").upper()
    if status_filter == "EXPIRING_SOON":
        filtered_qs = base_qs.filter(
            status=Certificate.Status.VALID,
            expiry_date__lte=soon,
        )
    elif status_filter in {
        Certificate.Status.VALID,
        Certificate.Status.EXPIRED,
        Certificate.Status.REVOKED,
        Certificate.Status.SUSPENDED,
    }:
        filtered_qs = base_qs.filter(status=status_filter)
    else:
        status_filter = "ALL"
        filtered_qs = base_qs

    lifecycle_entries = []
    for cert in filtered_qs[:100]:
        days_remaining = (cert.expiry_date - now).days
        is_expiring_soon = (
            cert.status == Certificate.Status.VALID and cert.expiry_date <= soon
        )
        if cert.status == Certificate.Status.REVOKED:
            eligibility = "Revoked — not renewable"
        elif cert.status == Certificate.Status.EXPIRED:
            eligibility = "Expired — renewal recommended"
        elif is_expiring_soon:
            eligibility = "Expiring soon — renewal recommended"
        else:
            eligibility = "Valid"

        lifecycle_entries.append({
            "certificate": cert,
            "days_remaining": days_remaining,
            "is_expiring_soon": is_expiring_soon,
            "eligibility": eligibility,
            "can_renew": (
                is_admin
                and cert.status in {Certificate.Status.VALID, Certificate.Status.EXPIRED}
            ),
            "can_suspend": is_admin and cert.status == Certificate.Status.VALID,
            "can_reactivate": is_admin and cert.status == Certificate.Status.SUSPENDED,
        })

    lifecycle_history = (
        AuditLog.objects.filter(
            Q(action__icontains="issu")
            | Q(action__icontains="renew")
            | Q(action__icontains="expir")
        ).select_related("user").order_by("-timestamp")[:15]
        if is_admin
        else AuditLog.objects.none()
    )

    context = _shared_context(
        request,
        "lifecycle",
        "Lifecycle & Monitoring",
        [{"label": "Refresh Lifecycle", "href": reverse("lifecycle")}],
    )
    context.update({
        "lifecycle_certificates": [entry["certificate"] for entry in lifecycle_entries],
        "lifecycle_entries": lifecycle_entries,
        "status_filter": status_filter,
        "total_count": base_qs.count(),
        "valid_count": base_qs.filter(status=Certificate.Status.VALID).count(),
        "expiring_soon_count": base_qs.filter(
            status=Certificate.Status.VALID,
            expiry_date__lte=soon,
        ).count(),
        "expired_count": base_qs.filter(status=Certificate.Status.EXPIRED).count(),
        "revoked_count": base_qs.filter(status=Certificate.Status.REVOKED).count(),
        "suspended_count": base_qs.filter(status=Certificate.Status.SUSPENDED).count(),
        "renewal_form": CertificateRenewalForm(),
        "lifecycle_history": lifecycle_history,
        "now": now,
    })
    return render(
        request,
        "certificates/workspace.html",
        context | {"workspace": "lifecycle"},
    )


def _renewal_issuer(original_authority, now):
    """Keep the issuing CA, following an explicitly linked rotated version only when needed."""
    revoked_authorities = set(
        RevocationRecord.objects.exclude(revoked_authority__isnull=True)
        .values_list("revoked_authority_id", flat=True)
    )
    seen = set()
    current = original_authority
    while current and current.pk not in seen:
        seen.add(current.pk)
        if (current.is_active and current.can_issue
                and current.pk not in revoked_authorities
                and current.valid_from <= now < current.valid_until):
            return current
        current = current.rotated_versions.filter(
            is_active=True, can_issue=True,
            valid_from__lte=now, valid_until__gt=now,
        ).order_by("-created_at", "-pk").first()
    return None


@role_required("ADMIN")
def renew_certificate(request, pk):
    if request.method != "POST":
        return redirect("lifecycle")

    old_certificate = get_object_or_404(
        Certificate.objects.select_related("applicant", "request", "authority"),
        pk=pk,
    )

    now = timezone.now()
    sync_expired_certificates(now=now, actor=request.user)
    old_certificate.refresh_from_db()

    if (
        old_certificate.status not in {Certificate.Status.VALID, Certificate.Status.EXPIRED}
        or RevocationRecord.objects.filter(certificate=old_certificate).exists()
    ):
        AuditLog.objects.create(
            user=request.user,
            action="Certificate renewal failed",
            description=(
                f"Renewal rejected for {old_certificate.status.lower()} certificate "
                f"{old_certificate.serial_number}."
            ),
            result=AuditLog.Result.FAILURE,
            resource_type="Certificate",
            resource_identifier=old_certificate.serial_number,
        )
        messages.error(request, "Only valid or expired certificates can be renewed.")
        return redirect("lifecycle")

    form = CertificateRenewalForm(request.POST, request.FILES)
    if not form.is_valid():
        error_text = "; ".join(
            str(err)
            for field_errors in form.errors.values()
            for err in field_errors
        ) or "Invalid renewal submission."
        AuditLog.objects.create(
            user=request.user,
            action="Certificate renewal failed",
            description=(
                f"Invalid renewal form for certificate "
                f"{old_certificate.serial_number}: {error_text}"
            ),
            result=AuditLog.Result.FAILURE,
            resource_type="Certificate",
            resource_identifier=old_certificate.serial_number,
        )
        messages.error(request, f"Renewal failed: {error_text}")
        return redirect("lifecycle")

    authority = _renewal_issuer(old_certificate.authority, now)
    if authority is None:
        AuditLog.objects.create(
            user=request.user,
            action="Certificate renewal failed",
            description=(
                f"Renewal failed for {old_certificate.serial_number}: "
                "no active Certificate Authority configured."
            ),
            result=AuditLog.Result.FAILURE,
            resource_type="Certificate",
            resource_identifier=old_certificate.serial_number,
        )
        messages.error(request, "No active Certificate Authority is configured.")
        return redirect("lifecycle")

    ca_password = form.cleaned_data["ca_password"]
    uploaded_csr = form.cleaned_data.get("csr_file")
    staging_path = None
    new_request = None
    renewed_certificate = None
    committed = False

    try:
        if uploaded_csr is not None:
            csr, subject = validate_uploaded_csr(uploaded_csr)
            csr_filename = uploaded_csr.name
        else:
            if not old_certificate.request or not old_certificate.request.csr_file:
                raise CSRValidationError(
                    "Original CSR file is unavailable. Upload a new CSR file."
                )
            with old_certificate.request.csr_file.open("rb") as orig_csr:
                csr, subject = validate_uploaded_csr(orig_csr)
            csr_filename = f"renewal_{old_certificate.serial_number}.csr"

        csr_pem = csr.public_bytes(serialization.Encoding.PEM)
        with transaction.atomic():
            old_certificate = Certificate.objects.select_for_update().get(pk=pk)
            if (
                old_certificate.status not in {Certificate.Status.VALID, Certificate.Status.EXPIRED}
                or RevocationRecord.objects.filter(certificate=old_certificate).exists()
            ):
                raise ValueError("Certificate state changed; renewal is no longer allowed.")
            if old_certificate.renewals.exists():
                raise ValueError("This certificate already has a replacement certificate.")
            authority = CertificateAuthority.objects.select_for_update().get(pk=authority.pk)
            if (not authority.can_issue or not authority.is_active
                    or authority.valid_until <= timezone.now()
                    or RevocationRecord.objects.filter(revoked_authority=authority).exists()):
                raise ValueError("The selected issuing CA became unavailable during renewal.")
            new_certificate, staging_path = issue_certificate(
                csr, ca_password.encode("utf-8"), authority=authority
            )
            new_cert_pem = new_certificate.public_bytes(serialization.Encoding.PEM)
            new_serial_number = format(new_certificate.serial_number, "X")
            new_request = CertificateRequest(
                applicant=old_certificate.applicant,
                submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
                subject=subject,
                status=CertificateRequest.Status.APPROVED,
                reviewed_by=request.user,
                reviewed_at=timezone.now(),
            )
            new_request.csr_file.save(
                csr_filename,
                ContentFile(csr_pem),
                save=False,
            )
            new_request.save()

            renewed_certificate = Certificate(
                applicant=old_certificate.applicant,
                request=new_request,
                authority=authority,
                renewed_from=old_certificate,
                serial_number=new_serial_number,
                subject=new_certificate.subject.rfc4514_string(),
                issuer=new_certificate.issuer.rfc4514_string(),
                issued_at=new_certificate.not_valid_before_utc,
                expiry_date=new_certificate.not_valid_after_utc,
                status=Certificate.Status.VALID,
            )
            renewed_certificate.certificate_file.save(
                f"certificate_{new_serial_number}.pem",
                ContentFile(new_cert_pem),
                save=False,
            )
            renewed_certificate.save()

            AuditLog.objects.create(
                user=request.user,
                action="Certificate renewed",
                description=(
                    f"Certificate {old_certificate.serial_number} renewed "
                    f"by {request.user.get_username()}. "
                    f"New serial: {new_serial_number}."
                ),
                result=AuditLog.Result.SUCCESS,
                resource_type="Certificate",
                resource_identifier=new_serial_number,
            )

        committed = True
        deliver_lifecycle_notification("RENEWED", certificate=renewed_certificate)
        messages.success(
            request,
            f"Certificate renewed successfully. New Serial: {new_serial_number}",
        )

    except (CSRValidationError, ValueError, TypeError, FileNotFoundError, OSError) as error:
        AuditLog.objects.create(
            user=request.user,
            action="Certificate renewal failed",
            description=(
                f"Renewal failed for certificate "
                f"{old_certificate.serial_number}: {error}"
            ),
            result=AuditLog.Result.FAILURE,
            resource_type="Certificate",
            resource_identifier=old_certificate.serial_number,
        )
        messages.error(request, f"Certificate renewal failed: {error}")

    except Exception as exc:
        logger.error(
            "Certificate renewal failed (certificate=%s, error_type=%s).",
            old_certificate.pk,
            type(exc).__name__,
        )
        AuditLog.objects.create(
            user=request.user,
            action="Certificate renewal failed",
            description=(
                f"Unexpected error renewing certificate "
                f"{old_certificate.serial_number}."
            ),
            result=AuditLog.Result.FAILURE,
        )
        messages.error(
            request,
            "Certificate renewal failed. Check CA configuration, password, and server logs.",
        )
    finally:
        if staging_path:
            Path(staging_path).unlink(missing_ok=True)
        if not committed:
            for file_field in (
                getattr(new_request, "csr_file", None),
                getattr(renewed_certificate, "certificate_file", None),
            ):
                if file_field and file_field.name:
                    file_field.storage.delete(file_field.name)

    return redirect("lifecycle")


@role_required("ADMIN")
@require_POST
def certificate_lifecycle_action(request, pk, action):
    try:
        certificate = change_certificate_state(
            pk, action, request.user, request.POST.get("ca_password", "")
        )
        messages.success(request, f"Certificate {certificate.serial_number} {action}d.")
    except (Certificate.DoesNotExist, IntegrityError, ValueError, ValidationError) as exc:
        AuditLog.objects.create(
            user=request.user,
            action=f"Certificate {action} failed",
            description=f"Lifecycle transition for certificate #{pk} rejected: {exc}",
            result=AuditLog.Result.FAILURE,
        )
        messages.error(request, str(exc))
    return redirect("lifecycle")


@role_required("ADMIN")
@require_POST
def rotate_ca_key_view(request, pk):
    authority = get_object_or_404(CertificateAuthority, pk=pk)
    form = CARotationForm(request.POST)
    try:
        if not form.is_valid():
            raise SubordinateCAError("Provide the signer password and a new key password of at least 12 characters.")
        rotated = rotate_ca_key(
            authority,
            form.cleaned_data["signer_password"],
            form.cleaned_data["new_key_password"],
            request.user,
        )
        messages.success(request, f"CA key rotation completed. New CA serial: {rotated.serial_number}.")
    except (SubordinateCAError, OSError, ValueError, TypeError) as exc:
        AuditLog.objects.create(
            user=request.user,
            action="CA key rotation failed",
            description=f"Rotation rejected for CA {authority.serial_number}: {exc}",
            result=AuditLog.Result.FAILURE,
            resource_type="CA",
            resource_identifier=authority.serial_number,
            severity=AuditLog.Severity.HIGH,
        )
        messages.error(request, f"CA key rotation failed: {exc}")
    return redirect("ca-management")


@role_required("ADMIN", "EVALUATOR")
def audit_logs(request):
    context = _shared_context(
        request,
        "audit-logs",
        "Audit & Security Assessment",
        [{"label": "Refresh", "href": ""}],
    )
    filter_form = AuditLogFilterForm(request.GET or None)
    events = AuditLog.objects.select_related("user").order_by("-timestamp")
    if filter_form.is_valid():
        filters = filter_form.cleaned_data
        authentication_events = (
            Q(resource_type__iexact="Authentication")
            | Q(action__startswith="AUTHENTICATION_")
            | Q(action__startswith="SUSPICIOUS_AUTHENTICATION_")
        )
        if filters["category"] == "PKI":
            events = events.exclude(authentication_events)
        elif filters["category"] == "AUTHENTICATION":
            events = events.filter(authentication_events)
        if filters["user"]:
            events = events.filter(
                Q(user__username__icontains=filters["user"])
                | Q(user__first_name__icontains=filters["user"])
                | Q(user__last_name__icontains=filters["user"])
            )
        if filters["event"]:
            events = events.filter(action__icontains=filters["event"])
        if filters["severity"]:
            events = events.filter(severity=filters["severity"])
        if filters["outcome"]:
            events = events.filter(result=filters["outcome"])
        if filters["resource"]:
            events = events.filter(
                Q(resource_type__icontains=filters["resource"])
                | Q(resource_identifier__icontains=filters["resource"])
            )
        if filters["start_date"]:
            events = events.filter(timestamp__date__gte=filters["start_date"])
        if filters["end_date"]:
            events = events.filter(timestamp__date__lte=filters["end_date"])
        if filters["search"]:
            events = events.filter(
                Q(action__icontains=filters["search"])
                | Q(description__icontains=filters["search"])
                | Q(user__username__icontains=filters["search"])
                | Q(actor_label__icontains=filters["search"])
                | Q(resource_type__icontains=filters["search"])
                | Q(resource_identifier__icontains=filters["search"])
            )
    context.update({
        "filter_form": filter_form,
        "audit_events": events[:100],
        "audit_total": events.count(),
        "critical_alerts": AuditLog.objects.filter(
            severity=AuditLog.Severity.CRITICAL
        ).select_related("user").order_by("-timestamp")[:10],
        "critical_alert_count": AuditLog.objects.filter(
            severity=AuditLog.Severity.CRITICAL
        ).count(),
        "latest_crl": CRLRecord.objects.order_by("-generated_at").first(),
        "audit_failures": events.filter(result=AuditLog.Result.FAILURE).count(),
        "issuance_events": events.filter(action__icontains="issu").count(),
        "revocation_events": events.filter(action__icontains="revok").count(),
        "verification_events": events.filter(action__icontains="verif").count(),
    })
    return render(request, "certificates/workspace.html", context | {"workspace": "audit"})


@role_required("ADMIN")
def security_assessment(request):
    from .services.security_assessment import run_security_assessment

    assessment = None
    assessment_error = None
    if request.method == "POST":
        try:
            findings = run_security_assessment()
            assessment = SecurityAssessment.objects.create(
                initiated_by=request.user,
                findings=findings,
            )
        except (OSError, ValidationError, ValueError, TypeError) as exc:
            logger.error(
                "Security assessment could not be completed "
                "(user=%s, error_type=%s).",
                request.user.pk,
                type(exc).__name__,
            )
            _record_event_safely(
                actor=request.user,
                action="SECURITY_ASSESSMENT_FAILED",
                description="Security assessment failed before a report could be saved.",
                result=AuditLog.Result.FAILURE,
                severity=AuditLog.Severity.HIGH,
                resource_type="SecurityAssessment",
                resource_identifier="assessment-run",
            )
            assessment_error = (
                "Assessment could not be completed. Review server logs for the "
                "underlying operational error."
            )
        else:
            try:
                critical_count = sum(
                    finding.get("severity") == AuditLog.Severity.CRITICAL
                    for finding in findings
                )
                record_security_event(
                    actor=request.user,
                    action="Security assessment completed",
                    description=(
                        f"Assessment #{assessment.pk} completed with "
                        f"{len(findings)} finding(s), including "
                        f"{critical_count} critical finding(s)."
                    ),
                    result=AuditLog.Result.SUCCESS,
                    severity=(
                        AuditLog.Severity.CRITICAL
                        if critical_count
                        else AuditLog.Severity.INFO
                    ),
                    resource_type="SecurityAssessment",
                    resource_identifier=assessment.pk,
                )
            except Exception as audit_error:
                logger.critical(
                    "Security assessment audit event could not be stored "
                    "(assessment=%s, audit_error=%s).",
                    assessment.pk,
                    type(audit_error).__name__,
                )
                assessment_error = (
                    "Assessment was saved, but its audit event could not be "
                    "recorded. Review the audit-chain integrity finding."
                )

    latest = assessment or SecurityAssessment.objects.order_by(
        "-assessed_at",
        "-pk",
    ).first()
    history = SecurityAssessment.objects.select_related(
        "initiated_by"
    ).order_by("-assessed_at", "-pk")[:20]
    context = _shared_context(
        request,
        "security-assessment",
        "Security Assessment",
        [
            {
                "label": "Run Assessment",
                "href": "#run-assessment",
                "primary": True,
            }
        ],
    )
    context.update({
        "workspace": "security-assessment",
        "assessment": latest,
        "assessment_history": history,
        "assessment_error": assessment_error,
    })
    return render(
        request,
        "certificates/security_assessment.html",
        context,
    )


@role_required("ADMIN")
def review_certificate_request(request, pk):
    certificate_request = get_object_or_404(
        CertificateRequest,
        pk=pk,
    )

    if request.method != "POST":
        return redirect("request-issuance")

    if certificate_request.status != CertificateRequest.Status.PENDING:
        messages.error(request, "This request has already been reviewed.")
        return redirect("request-issuance")

    action = request.POST.get("action")
    form = CertificateReviewForm(request.POST)
    if action == "approve":
        form.fields["rejection_reason"].required = False
    elif action == "reject":
        form.fields["ca_password"].required = False

    if action == "reject":
        if not form.is_valid():
            messages.error(request, "Please check the rejection form.")
            return redirect("request-issuance")

        reason = form.cleaned_data["rejection_reason"].strip()

        if not reason:
            messages.error(request, "A rejection reason is required.")
            return redirect("request-issuance")

        with transaction.atomic():
            certificate_request = CertificateRequest.objects.select_for_update().get(pk=pk)
            if certificate_request.status != CertificateRequest.Status.PENDING:
                messages.error(request, "This request has already been reviewed.")
                return redirect("request-issuance")
            certificate_request.status = CertificateRequest.Status.REJECTED
            certificate_request.reviewed_by = request.user
            certificate_request.reviewed_at = timezone.now()
            certificate_request.rejection_reason = reason
            certificate_request.save()
            AuditLog.objects.create(
                user=request.user,
                action="CSR rejected",
                description=f"Request #{certificate_request.pk} rejected. Reason: {reason}",
                result=AuditLog.Result.SUCCESS,
                resource_type="CertificateRequest",
                resource_identifier=str(certificate_request.pk),
            )

        messages.success(request, "Certificate request rejected.")
        return redirect("request-issuance")

    if action != "approve":
        messages.error(request, "Invalid review action.")
        return redirect("request-issuance")

    if not form.is_valid():
        messages.error(request, "Please provide a valid review form.")
        return redirect("request-issuance")

    ca_password = form.cleaned_data["ca_password"]

    if not ca_password:
        messages.error(request, "CA private key password is required.")
        return redirect("request-issuance")

    authority = CertificateAuthority.objects.filter(
        ca_type=CertificateAuthority.Type.ROOT,
        is_active=True,
        can_issue=True,
        valid_from__lte=timezone.now(),
        valid_until__gt=timezone.now(),
    ).first()

    if authority is None:
        messages.error(
            request,
            "No active Certificate Authority is configured.",
        )
        return redirect("request-issuance")

    certificate_path = None
    issued_certificate = None
    committed = False
    try:
        with certificate_request.csr_file.open("rb") as csr_file:
            csr, subject = validate_uploaded_csr(csr_file)
        with transaction.atomic():
            certificate_request = CertificateRequest.objects.select_for_update().get(pk=pk)
            if certificate_request.status != CertificateRequest.Status.PENDING:
                raise ValueError("This request has already been reviewed.")
            authority = CertificateAuthority.objects.select_for_update().get(pk=authority.pk)
            if (not authority.is_active or not authority.can_issue
                    or authority.valid_until <= timezone.now()
                    or RevocationRecord.objects.filter(revoked_authority=authority).exists()):
                raise ValueError("Selected issuing CA became unavailable.")
            certificate, certificate_path = issue_certificate(
                csr, ca_password.encode("utf-8"), authority=authority
            )
            certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
            serial_number = format(certificate.serial_number, "X")
            issued_certificate = Certificate(
                applicant=certificate_request.applicant,
                request=certificate_request,
                authority=authority,
                serial_number=serial_number,
                subject=certificate.subject.rfc4514_string(),
                issuer=certificate.issuer.rfc4514_string(),
                issued_at=certificate.not_valid_before_utc,
                expiry_date=certificate.not_valid_after_utc,
                status=Certificate.Status.VALID,
            )

            issued_certificate.certificate_file.save(
                f"certificate_{serial_number}.pem",
                ContentFile(certificate_pem),
                save=False,
            )
            issued_certificate.save()

            certificate_request.status = (
                CertificateRequest.Status.APPROVED
            )
            certificate_request.reviewed_by = request.user
            certificate_request.reviewed_at = timezone.now()
            certificate_request.save()

            AuditLog.objects.create(
                user=request.user,
                action="Certificate issued",
                description=(
                    f"Certificate issued for request "
                    f"#{certificate_request.pk}. "
                    f"Serial: {serial_number}"
                ),
                result=AuditLog.Result.SUCCESS,
                resource_type="Certificate",
                resource_identifier=serial_number,
            )

        committed = True

        messages.success(
            request,
            f"Certificate issued successfully. Serial: {serial_number}",
        )

    except (CSRValidationError, ValueError, TypeError) as error:
        AuditLog.objects.create(
            user=request.user, action="Certificate issuance failed",
            description=f"Issuance rejected for request #{pk}: {error}",
            result=AuditLog.Result.FAILURE,
            resource_type="CertificateRequest",
            resource_identifier=str(pk),
        )
        messages.error(request, f"Certificate issuance failed: {error}")

    except Exception as exc:
        logger.error(
            "Certificate issuance failed (request=%s, error_type=%s).",
            certificate_request.pk,
            type(exc).__name__,
        )
        AuditLog.objects.create(
            user=request.user, action="Certificate issuance failed",
            description=f"Unexpected issuance failure for request #{pk}.",
            result=AuditLog.Result.FAILURE,
            resource_type="CertificateRequest",
            resource_identifier=str(pk),
        )
        messages.error(
            request,
            "Certificate issuance failed. Check CA configuration, "
            "password, and server logs.",
        )

    finally:
        if certificate_path:
            Path(certificate_path).unlink(missing_ok=True)
        if not committed and issued_certificate and issued_certificate.certificate_file.name:
            issued_certificate.certificate_file.storage.delete(issued_certificate.certificate_file.name)

    return redirect("request-issuance")


@role_required("ADMIN", "APPLICANT")
def download_certificate(request, pk):
    issued_certificate = get_object_or_404(
        Certificate.objects.select_related("applicant"),
        pk=pk,
    )

    if (
        not _is_admin(request.user)
        and issued_certificate.applicant_id != request.user.id
    ):
        _record_event_safely(
            actor=request.user,
            action="RBAC_ACCESS_DENIED",
            description="An applicant attempted to download another applicant's certificate.",
            result=AuditLog.Result.FAILURE,
            severity=AuditLog.Severity.HIGH,
            resource_type="Certificate",
            resource_identifier=issued_certificate.serial_number,
        )
        return HttpResponseForbidden("You cannot access this certificate.")

    if not issued_certificate.certificate_file:
        raise Http404("Certificate file is unavailable.")

    return FileResponse(
        issued_certificate.certificate_file.open("rb"),
        as_attachment=True,
        filename=f"certificate_{issued_certificate.serial_number}.pem",
        content_type="application/x-pem-file",
    )


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        form = UserRegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Registration successful.")
            return redirect("dashboard")
    else:
        form = UserRegistrationForm()

    context = _shared_context(request, "register", "Create Account")
    context.update({"form": form})
    return render(request, "certificates/auth/register.html", context)


def user_login(request):
    if request.user.is_authenticated:
        ensure_user_profile(request.user)
        return redirect("dashboard")

    redirect_to = request.POST.get("next") or request.GET.get("next")

    if request.method == "POST":
        form = AuthenticationForm(
            request,
            data=request.POST,
        )
        if form.is_valid():
            user = form.get_user()
            ensure_user_profile(user)
            login(request, user)
            if not url_has_allowed_host_and_scheme(
                url=redirect_to,
                allowed_hosts={request.get_host()},
                require_https=request.is_secure(),
            ):
                redirect_to = resolve_url(settings.LOGIN_REDIRECT_URL)
            return redirect(redirect_to)
    else:
        form = AuthenticationForm()

    context = _shared_context(request, "login", "Sign In")
    context.update({"form": form, "next": redirect_to})
    return render(request, "certificates/auth/login.html", context)


@login_required
@require_POST
def user_logout(request):
    logout(request)
    return redirect("login")
