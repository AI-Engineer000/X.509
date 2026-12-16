from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import F, Q
from django.contrib.auth.models import User
from django.utils import timezone
# 1. USER PROFILE


class UserProfile(models.Model):
    class Role(models.TextChoices):
        ADMIN = "ADMIN", "CA Administrator"
        APPLICANT = "APPLICANT", "Applicant"
        EVALUATOR = "EVALUATOR", "Evaluator"
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE
    )
    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.APPLICANT
    )

    def __str__(self):
        return f"{self.user.username} - {self.role}"
# 2. CERTIFICATE AUTHORITY


class CertificateAuthority(models.Model):
    class Type(models.TextChoices):
        ROOT = "ROOT", "Root CA"
        SUBORDINATE = "SUBORDINATE", "Subordinate CA"

    name = models.CharField(max_length=200)
    subject = models.CharField(max_length=500, blank=True)
    ca_type = models.CharField(
        max_length=12,
        choices=Type.choices,
        default=Type.ROOT,
    )
    parent = models.ForeignKey(
        "self",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="subordinate_authorities",
    )
    rotated_from = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.PROTECT,
        related_name="rotated_versions",
    )

    serial_number = models.CharField(
        max_length=100,
        unique=True
    )

    valid_from = models.DateTimeField()
    valid_until = models.DateTimeField()

    certificate_file = models.FileField(
        upload_to="ca_certificates/"
    )

    is_active = models.BooleanField(default=True)
    can_issue = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(ca_type="ROOT", parent_id__isnull=True)
                    | Q(ca_type="SUBORDINATE", parent_id__isnull=False)
                ),
                name="ca_type_matches_parent_presence",
            ),
            models.CheckConstraint(
                condition=Q(parent_id__isnull=True) | ~Q(id=F("parent_id")),
                name="ca_cannot_be_own_parent",
            ),
        ]

    def clean(self):
        super().clean()
        errors = {}
        valid_types = {choice for choice, _ in self.Type.choices}

        if self.ca_type not in valid_types:
            errors["ca_type"] = "Select a valid Certificate Authority type."
        elif self.ca_type == self.Type.ROOT and self.parent_id is not None:
            errors["parent"] = "A Root CA cannot have a parent CA."
        elif self.ca_type == self.Type.SUBORDINATE and self.parent_id is None:
            errors["parent"] = "A Subordinate CA must have a parent CA."

        if self.parent_id is not None:
            if self.pk is not None and self.parent_id == self.pk:
                errors["parent"] = "A CA cannot be its own parent."
            else:
                self._validate_parent_hierarchy(errors)

        if self.rotated_from_id:
            previous = CertificateAuthority.objects.filter(pk=self.rotated_from_id).first()
            if previous is None:
                errors["rotated_from"] = "The previous CA version does not exist."
            elif previous.ca_type != self.ca_type or previous.parent_id != self.parent_id:
                errors["rotated_from"] = (
                    "A rotated CA must retain its CA type and parent issuer."
                )
            else:
                seen_versions = {self.pk} if self.pk else set()
                version = previous
                while version is not None:
                    if version.pk in seen_versions:
                        errors["rotated_from"] = "CA rotation history cannot contain a cycle."
                        break
                    seen_versions.add(version.pk)
                    version = version.rotated_from

        if errors:
            raise ValidationError(errors)

    def _validate_parent_hierarchy(self, errors):
        now = timezone.now()
        ancestors = {self.pk} if self.pk is not None else set()
        parent_id = self.parent_id

        while parent_id is not None:
            if parent_id in ancestors:
                errors["parent"] = "CA hierarchy cannot contain a cycle."
                return
            ancestors.add(parent_id)

            parent = CertificateAuthority.objects.filter(pk=parent_id).first()
            if parent is None:
                errors["parent"] = "The selected parent CA does not exist."
                return
            if not parent.is_active:
                errors["parent"] = "The selected parent CA must be active."
                return
            if parent.valid_from > now or parent.valid_until <= now:
                errors["parent"] = "The selected parent CA must be currently valid."
                return
            if parent.ca_type == self.Type.ROOT:
                if parent.parent_id is not None:
                    errors["parent"] = "A Root CA cannot have a parent CA."
                return
            if parent.ca_type != self.Type.SUBORDINATE:
                errors["parent"] = "The selected parent has an invalid CA type."
                return
            if parent.parent_id is None:
                errors["parent"] = "The selected Subordinate CA has no parent CA."
                return
            parent_id = parent.parent_id

    def save(self, *args, **kwargs):
        self.clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return self.name


# 3. CERTIFICATE REQUEST
class CertificateRequest(models.Model):

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"

    class SubmissionMethod(models.TextChoices):
        UPLOAD = "UPLOAD", "Uploaded CSR"
        GENERATED = "GENERATED", "Website Generated CSR"

    applicant = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="certificate_requests"
    )

    submission_method = models.CharField(
        max_length=15,
        choices=SubmissionMethod.choices
    )

    csr_file = models.FileField(
        upload_to="certificate_requests/"
    )

    subject = models.CharField(max_length=500, blank=True)

    status = models.CharField(
        max_length=10,
        choices=Status.choices,
        default=Status.PENDING
    )

    submitted_at = models.DateTimeField(auto_now_add=True)

    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_requests"
    )

    reviewed_at = models.DateTimeField(null=True, blank=True)
    rejection_reason = models.TextField(blank=True)

    def __str__(self):
        return f"Request #{self.id} - {self.status}"


# 4. ISSUED CERTIFICATE
class Certificate(models.Model):

    class Status(models.TextChoices):
        VALID = "VALID", "Valid"
        EXPIRED = "EXPIRED", "Expired"
        REVOKED = "REVOKED", "Revoked"
        SUSPENDED = "SUSPENDED", "Suspended"

    applicant = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="issued_certificates"
    )

    request = models.OneToOneField(
        CertificateRequest,
        on_delete=models.PROTECT,
        related_name="issued_certificate"
    )

    authority = models.ForeignKey(
        CertificateAuthority,
        on_delete=models.PROTECT,
        related_name="issued_certificates"
    )

    renewed_from = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="renewals",
    )

    serial_number = models.CharField(
        max_length=100,
        unique=True
    )

    subject = models.CharField(max_length=500)
    issuer = models.CharField(max_length=500)

    issued_at = models.DateTimeField()
    expiry_date = models.DateTimeField()

    certificate_file = models.FileField(
        upload_to="issued_certificates/"
    )

    status = models.CharField(
        max_length=12,
        choices=Status.choices,
        default=Status.VALID
    )

    def __str__(self):
        return f"Certificate #{self.serial_number}"

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["renewed_from"],
                condition=Q(renewed_from__isnull=False),
                name="one_renewal_per_certificate",
            ),
        ]


# 5. REVOCATION RECORD
class RevocationRecord(models.Model):

    certificate = models.OneToOneField(
        Certificate,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="revocation_record"
    )
    revoked_authority = models.OneToOneField(
        CertificateAuthority,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="revocation_record",
    )

    reason = models.CharField(max_length=50)
    revoked_at = models.DateTimeField(auto_now_add=True)

    revoked_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT
    )

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(certificate__isnull=False, revoked_authority__isnull=True)
                    | Q(certificate__isnull=True, revoked_authority__isnull=False)
                ),
                name="revocation_record_has_one_target",
            ),
        ]

    def __str__(self):
        target = self.certificate or self.revoked_authority
        return f"Revocation - {target.serial_number}"


class CertificateSuspension(models.Model):
    certificate = models.ForeignKey(
        Certificate, on_delete=models.PROTECT, related_name="suspensions"
    )
    suspended_at = models.DateTimeField(default=timezone.now)
    suspended_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.PROTECT,
        related_name="certificate_suspensions",
    )
    reactivated_at = models.DateTimeField(null=True, blank=True)
    reactivated_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.PROTECT,
        related_name="certificate_reactivations",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["certificate"], condition=Q(reactivated_at__isnull=True),
                name="one_active_certificate_suspension",
            ),
        ]


# 6. CERTIFICATE REVOCATION LIST
class CRLRecord(models.Model):

    crl_number = models.PositiveBigIntegerField(unique=True)
    authority = models.ForeignKey(
        CertificateAuthority,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="crl_records",
    )

    generated_at = models.DateTimeField()
    next_update = models.DateTimeField()

    crl_file = models.FileField(
        upload_to="crl_files/"
    )

    generated_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT
    )

    def __str__(self):
        return f"CRL #{self.crl_number}"


class CRLNumberSequence(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    value = models.PositiveBigIntegerField(default=0)


# 7. AUDIT LOG
class AuditChainState(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    last_record_id = models.PositiveBigIntegerField(default=0)
    last_hash = models.CharField(max_length=64, default="")


class AuditLog(models.Model):

    class Result(models.TextChoices):
        SUCCESS = "SUCCESS", "Success"
        FAILURE = "FAILURE", "Failure"

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"
        INFO = "INFO", "Info"

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )

    action = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    severity = models.CharField(
        max_length=10,
        choices=Severity.choices,
        default=Severity.INFO,
        db_index=True,
    )
    resource_type = models.CharField(max_length=80, blank=True)
    resource_identifier = models.CharField(max_length=150, blank=True)
    actor_label = models.CharField(max_length=150, blank=True)
    metadata_version = models.PositiveSmallIntegerField(default=1, editable=False)

    timestamp = models.DateTimeField(auto_now_add=True)

    result = models.CharField(
        max_length=10,
        choices=Result.choices,
        default=Result.SUCCESS
    )
    previous_hash = models.CharField(max_length=64, blank=True, default="")
    record_hash = models.CharField(max_length=64, blank=True, default="", db_index=True)

    def __str__(self):
        return f"{self.action} - {self.timestamp}"

    def save(self, *args, **kwargs):
        if self.pk and type(self).objects.filter(pk=self.pk).exists():
            raise ValidationError("Audit records are immutable.")
        from .services.security_events import redact_audit_text
        self.action = redact_audit_text(self.action)[:100]
        self.description = redact_audit_text(self.description)
        self.actor_label = redact_audit_text(self.actor_label)[:150]
        if not self.resource_type:
            action = self.action.casefold()
            action_words = set(action.replace("_", " ").split())
            if "assessment" in action:
                self.resource_type = "SecurityAssessment"
            elif "auth" in action or "login" in action or "logout" in action:
                self.resource_type = "Authentication"
            elif "ocsp" in action:
                self.resource_type = "OCSP"
            elif "crl" in action:
                self.resource_type = "CRL"
            elif "ca" in action_words or "authority" in action_words:
                self.resource_type = "CA"
            elif "revocation" in action or "revok" in action:
                self.resource_type = "Revocation"
            elif "certificate" in action or "csr" in action or "issu" in action:
                self.resource_type = "Certificate"
            elif "lifecycle" in action or "notification" in action:
                self.resource_type = "Lifecycle"
            elif "access" in action or "unauthorized" in action:
                self.resource_type = "Endpoint"
            else:
                self.resource_type = "Application"
        if self.result == self.Result.FAILURE and self.severity == self.Severity.INFO:
            action = self.action.casefold()
            self.severity = (
                self.Severity.HIGH
                if "unauthorized" in action or "suspicious" in action
                else self.Severity.MEDIUM
            )
        from .services.audit_integrity import save_audit_record
        save_audit_record(self, *args, **kwargs)


class SecurityAssessment(models.Model):
    initiated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="security_assessments",
    )
    assessed_at = models.DateTimeField(auto_now_add=True)
    findings = models.JSONField(default=list)

    def __str__(self):
        return f"Security assessment #{self.pk} - {self.assessed_at}"

    @property
    def finding_counts(self):
        counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }
        for finding in self.findings:
            severity = finding.get("severity")
            if severity in counts:
                counts[severity] += 1
        return counts


class LifecycleNotification(models.Model):
    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        SENDING = "SENDING", "Sending"
        SENT = "SENT", "Sent"
    class Event(models.TextChoices):
        UPCOMING = "UPCOMING", "Upcoming expiry"
        EXPIRED = "EXPIRED", "Expired"
        RENEWED = "RENEWED", "Renewed"
        REVOKED = "REVOKED", "Revoked"

    certificate = models.ForeignKey(
        Certificate, null=True, blank=True, on_delete=models.CASCADE
    )
    authority = models.ForeignKey(
        CertificateAuthority, null=True, blank=True, on_delete=models.CASCADE
    )
    event = models.CharField(max_length=12, choices=Event.choices)
    sent_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveIntegerField(default=0)
    last_attempt_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(Q(certificate__isnull=False, authority__isnull=True)
                           | Q(certificate__isnull=True, authority__isnull=False)),
                name="lifecycle_notification_one_target",
            ),
            models.UniqueConstraint(
                fields=["certificate", "event"], condition=Q(certificate__isnull=False),
                name="unique_certificate_lifecycle_notification",
            ),
            models.UniqueConstraint(
                fields=["authority", "event"], condition=Q(authority__isnull=False),
                name="unique_authority_lifecycle_notification",
            ),
        ]
