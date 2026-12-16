from django import forms
from django.core.validators import RegexValidator
from django.utils import timezone

from .models import AuditLog, Certificate, CertificateAuthority

class AuditLogFilterForm(forms.Form):
    category = forms.ChoiceField(
        required=False,
        choices=[
            ("", "All events"),
            ("PKI", "PKI"),
            ("AUTHENTICATION", "Authentication"),
        ],
    )
    user = forms.CharField(required=False, max_length=150)
    event = forms.CharField(required=False, max_length=100)
    severity = forms.ChoiceField(
        required=False,
        choices=[("", "All severities"), *AuditLog.Severity.choices],
    )
    outcome = forms.ChoiceField(
        required=False,
        choices=[("", "All outcomes"), *AuditLog.Result.choices],
    )
    resource = forms.CharField(required=False, max_length=150)
    search = forms.CharField(required=False, max_length=200)
    start_date = forms.DateField(required=False, input_formats=["%Y-%m-%d"])
    end_date = forms.DateField(required=False, input_formats=["%Y-%m-%d"])

    def clean(self):
        cleaned_data = super().clean()
        start_date = cleaned_data.get("start_date")
        end_date = cleaned_data.get("end_date")
        if start_date and end_date and start_date > end_date:
            raise forms.ValidationError(
                "Start date must be on or before end date."
            )
        return cleaned_data


class CSRUploadForm(forms.Form):
    csr_file = forms.FileField(
        label="Certificate Signing Request",
        help_text="Upload a PEM-encoded .csr or .pem file.",
    )

    def clean_csr_file(self):
        uploaded_file = self.cleaned_data["csr_file"]

        allowed_extensions = (".csr", ".pem")
        if not uploaded_file.name.lower().endswith(allowed_extensions):
            raise forms.ValidationError(
                "Upload a valid .csr or .pem file."
            )

        max_size = 1024 * 100  # 100 KB
        if uploaded_file.size > max_size:
            raise forms.ValidationError(
                "CSR file must not exceed 100 KB."
            )

        return uploaded_file


class CertificateReviewForm(forms.Form):
    ca_password = forms.CharField(
        label="CA Private Key Password",
        widget=forms.PasswordInput,
        required=True,
    )
    rejection_reason = forms.CharField(
        label="Reason for Rejection",
        widget=forms.Textarea(attrs={"rows": 3}),
        required=True,
    )

class CertificateUploadForm(forms.Form):
    certificate_file = forms.FileField(
        label="Upload X.509 Certificate",
        help_text="Upload a PEM-encoded .pem, .crt or .cer certificate.",
        widget=forms.ClearableFileInput(
            attrs={"accept": ".pem,.crt,.cer"}
        ),
    )
    def clean_certificate_file(self):
        uploaded_file = self.cleaned_data["certificate_file"]
        allowed_extensions = (".pem", ".crt", ".cer")
        if not uploaded_file.name.lower().endswith(allowed_extensions):
            raise forms.ValidationError(
                "Upload a valid .pem, .crt or .cer certificate."
            )
        if uploaded_file.size > 1024 * 100:
            raise forms.ValidationError(
                "Certificate file must not exceed 100 KB."
            )
        return uploaded_file
class CertificateRevocationForm(forms.Form):
    certificate = forms.ModelChoiceField(
        queryset=Certificate.objects.none(),
        label="Select Certificate",
        empty_label="Choose a certificate",
        required=False,
    )
    revoked_authority = forms.ModelChoiceField(
        queryset=CertificateAuthority.objects.none(),
        label="Or select a subordinate CA",
        empty_label="Choose a subordinate CA",
        required=False,
    )
    reason = forms.ChoiceField(
        label="Revocation Reason",
        choices=[
            ("key_compromise", "Key Compromise"),
            ("ca_compromise", "CA Compromise"),
            ("affiliation_changed", "Affiliation Changed"),
            ("superseded", "Superseded"),
            ("cessation_of_operation", "Cessation of Operation"),
        ],
    )
    ca_password = forms.CharField(
        label="CA Private Key Password",
        widget=forms.PasswordInput,
    )
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["certificate"].queryset = Certificate.objects.filter(
            status__in=("VALID", "SUSPENDED")
        ).order_by("-issued_at")
        self.fields["revoked_authority"].queryset = (
            CertificateAuthority.objects.filter(
                ca_type=CertificateAuthority.Type.SUBORDINATE,
                is_active=True,
            )
            .select_related("parent")
            .order_by("name")
        )

    def clean(self):
        cleaned_data = super().clean()
        certificate = cleaned_data.get("certificate")
        revoked_authority = cleaned_data.get("revoked_authority")
        if bool(certificate) == bool(revoked_authority):
            raise forms.ValidationError(
                "Choose exactly one certificate or subordinate CA to revoke."
            )
        return cleaned_data


class CRLGenerationForm(forms.Form):
    authority = forms.ModelChoiceField(
        queryset=CertificateAuthority.objects.none(),
        label="Issuing CA",
    )
    ca_password = forms.CharField(
        label="CA Private Key Password",
        widget=forms.PasswordInput,
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        now = timezone.now()
        self.fields["authority"].queryset = (
            CertificateAuthority.objects.filter(
                is_active=True,
                valid_from__lte=now,
                valid_until__gt=now,
            )
            .order_by("name")
        )


class CertificateRenewalForm(forms.Form):
    csr_file = forms.FileField(
        label="New CSR File (Optional)",
        required=False,
        help_text=(
            "Upload a new PEM-encoded .csr or .pem file, or leave blank "
            "to reuse the original request CSR."
        ),
    )
    ca_password = forms.CharField(
        label="CA Private Key Password",
        widget=forms.PasswordInput,
    )

    def clean_csr_file(self):
        uploaded_file = self.cleaned_data.get("csr_file")
        if not uploaded_file:
            return None

        allowed_extensions = (".csr", ".pem")
        if not uploaded_file.name.lower().endswith(allowed_extensions):
            raise forms.ValidationError(
                "Upload a valid .csr or .pem file."
            )

        max_size = 1024 * 100  # 100 KB
        if uploaded_file.size > max_size:
            raise forms.ValidationError(
                "CSR file must not exceed 100 KB."
            )

        return uploaded_file


from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User


class UserRegistrationForm(UserCreationForm):
    email = forms.EmailField(required=True)

    class Meta:
        model = User
        fields = ("username", "email", "password1", "password2")

    def save(self, commit=True):
        user = super().save(commit=False)
        user.email = self.cleaned_data["email"]
        if commit:
            user.save()
        return user


class SubordinateCAForm(forms.Form):
    parent = forms.ModelChoiceField(
        queryset=CertificateAuthority.objects.none(),
        label="Signing Parent CA",
    )
    name = forms.CharField(max_length=200, label="CA Name")
    common_name = forms.CharField(max_length=64, label="Common Name")
    organization = forms.CharField(
        max_length=64,
        required=True,
        label="Organization",
    )
    country = forms.CharField(
        max_length=2,
        min_length=2,
        initial="IN",
        validators=[
            RegexValidator(
                regex=r"^[A-Za-z]{2}$",
                message="Enter a two-letter country code.",
            ),
        ],
    )
    parent_password = forms.CharField(
        label="Parent CA Private Key Password",
        widget=forms.PasswordInput,
    )
    subordinate_key_password = forms.CharField(
        label="New Subordinate CA Private Key Password",
        widget=forms.PasswordInput,
        min_length=12,
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        now = timezone.now()
        self.fields["parent"].queryset = CertificateAuthority.objects.filter(
            is_active=True,
            can_issue=True,
            valid_from__lte=now,
            valid_until__gt=now,
        ).order_by("name")


class CARotationForm(forms.Form):
    signer_password = forms.CharField(
        label="CA or Parent CA Password", widget=forms.PasswordInput
    )
    new_key_password = forms.CharField(
        label="New CA Private Key Password", widget=forms.PasswordInput,
        min_length=12,
    )

    def clean_country(self):
        return self.cleaned_data["country"].upper()
