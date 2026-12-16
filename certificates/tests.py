import os
import tempfile
from types import SimpleNamespace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from django.urls import reverse

from .models import (
    AuditLog,
    Certificate,
    CertificateAuthority,
    CertificateRequest,
    CRLRecord,
    RevocationRecord,
    UserProfile,
)


def _create_user_with_role(username, role, is_staff=False, password="test-password-123"):
    from django.contrib.auth import get_user_model

    user = get_user_model().objects.create_user(
        username=username,
        password=password,
        is_staff=is_staff,
    )
    UserProfile.objects.update_or_create(user=user, defaults={"role": role})
    return user


class PKIDashboardPageTests(TestCase):
    def test_dashboard_and_workspace_routes_render(self):
        admin = _create_user_with_role("route-admin", UserProfile.Role.ADMIN, is_staff=True)
        self.client.force_login(admin)
        route_names = (
            "dashboard",
            "ca-management",
            "request-issuance",
            "verification",
            "revocation-crl",
            "lifecycle",
            "audit-logs",
            "security-assessment",
        )

        for route_name in route_names:
            with self.subTest(route=route_name):
                response = self.client.get(reverse(route_name))
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, "X.509 PKI Platform")
                self.assertContains(
                    response,
                    "Private keys stay server-side and are never downloadable.",
                )
                if route_name in {"ca-management", "security-assessment"}:
                    self.assertContains(response, 'class="security-strip"')
                else:
                    self.assertNotContains(response, 'class="security-strip"')
                self.assertNotContains(response, 'class="security-banner"')
                if route_name == "verification":
                    self.assertContains(response, "No verification result yet")
                    self.assertContains(response, "Signature Integrity")
                    self.assertContains(response, "Key Usage &amp; Security Configuration")

    def test_empty_dashboard_displays_zero_counts_and_empty_state(self):
        admin = _create_user_with_role(
            "empty-dashboard-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(admin)
        response = self.client.get(reverse("dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["total_certificates"], 0)
        self.assertEqual(response.context["valid_certificates"], 0)
        self.assertContains(response, "No active Certificate Authority")
        self.assertContains(response, "No certificates issued yet")
        self.assertContains(response, "No PKI activity yet")
        self.assertNotContains(response, "Authentication Success")

    def test_root_route_remains_available(self):
        admin = _create_user_with_role(
            "root-route-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(admin)
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Dashboard")

    def test_horizontal_navigation_uses_existing_routes_and_unavailable_states(self):
        admin = _create_user_with_role(
            "navigation-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(admin)
        response = self.client.get(reverse("dashboard"))

        self.assertContains(
            response,
            '<a class="" href="/ca-management/">CA Management</a>',
            html=True,
        )
        self.assertContains(
            response,
            '<a class="" href="/certificates/request-issuance/">Certificate Requests &amp; Issuance</a>',
            html=True,
        )
        self.assertContains(response, 'aria-controls="nav-ca-management"')
        self.assertContains(response, 'aria-controls="nav-requests"')
        self.assertContains(response, "Signature Verification")
        self.assertContains(response, "Download CRL")
        self.assertContains(response, "Not available")

    def test_navigation_matches_each_role_and_anonymous_auth_options(self):
        admin = _create_user_with_role("nav-admin", UserProfile.Role.ADMIN)
        applicant = _create_user_with_role(
            "nav-applicant",
            UserProfile.Role.APPLICANT,
        )
        evaluator = _create_user_with_role(
            "nav-evaluator",
            UserProfile.Role.EVALUATOR,
        )
        expected = {
            "admin": (
                admin,
                (
                    "dashboard",
                    "ca-management",
                    "request-issuance",
                    "verification",
                    "revocation-crl",
                    "lifecycle",
                    "audit-logs",
                ),
                (),
            ),
            "applicant": (
                applicant,
                ("dashboard", "request-issuance", "verification", "lifecycle"),
                ("ca-management", "revocation-crl", "audit-logs"),
            ),
            "evaluator": (
                evaluator,
                ("dashboard", "ca-management", "verification", "audit-logs"),
                ("request-issuance", "revocation-crl", "lifecycle"),
            ),
        }

        for label, (user, allowed, denied) in expected.items():
            with self.subTest(role=label):
                self.client.force_login(user)
                response = self.client.get(reverse("dashboard"))
                navigation = response.content.decode().split(
                    '<nav class="main-nav"',
                    1,
                )[1].split("</nav>", 1)[0]
                for route_name in allowed:
                    self.assertIn(reverse(route_name), navigation)
                for route_name in denied:
                    self.assertNotIn(reverse(route_name), navigation)
                self.assertIn('method="post"', response.content.decode())
                self.assertContains(response, 'name="csrfmiddlewaretoken"')

        self.client.logout()
        anonymous_response = self.client.get(reverse("login"))
        navigation = anonymous_response.content.decode().split(
            '<nav class="main-nav"',
            1,
        )[1].split("</nav>", 1)[0]
        self.assertIn(reverse("login"), navigation)
        self.assertIn(reverse("register"), navigation)
        for route_name in (
            "dashboard",
            "ca-management",
            "request-issuance",
            "verification",
            "revocation-crl",
            "lifecycle",
            "audit-logs",
        ):
            self.assertNotIn(reverse(route_name), navigation)
        self.assertNotIn(reverse("logout"), navigation)

    def test_anonymous_dashboard_redirects_to_login(self):
        response = self.client.get(reverse("dashboard"))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('dashboard')}",
        )

    def test_applicant_dashboard_contains_only_own_certificate_and_request_data(self):
        applicant = _create_user_with_role(
            "dashboard-applicant",
            UserProfile.Role.APPLICANT,
        )
        other_applicant = _create_user_with_role(
            "dashboard-other-applicant",
            UserProfile.Role.APPLICANT,
        )
        authority = CertificateAuthority.objects.create(
            name="Dashboard Test CA",
            subject="CN=Dashboard Test CA",
            serial_number="DASHBOARD-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/dashboard-test.pem",
            is_active=True,
        )
        own_certificate = self._create_certificate(
            applicant,
            authority,
            "DASHBOARD-OWN",
            Certificate.Status.VALID,
            timezone.now() + timedelta(days=30),
            timezone.now(),
        )
        other_certificate = self._create_certificate(
            other_applicant,
            authority,
            "DASHBOARD-OTHER",
            Certificate.Status.VALID,
            timezone.now() + timedelta(days=30),
            timezone.now(),
        )
        AuditLog.objects.create(
            user=other_applicant,
            action="Private other applicant activity",
            description="Other applicant audit details",
        )

        self.client.force_login(applicant)
        response = self.client.get(reverse("dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["dashboard_role"], UserProfile.Role.APPLICANT)
        self.assertEqual(response.context["total_certificates"], 1)
        self.assertEqual(
            list(response.context["applicant_certificates"]),
            [own_certificate],
        )
        self.assertEqual(
            list(response.context["applicant_requests"]),
            [own_certificate.request],
        )
        self.assertIsNone(response.context["recent_activities"])
        self.assertContains(response, own_certificate.serial_number)
        self.assertNotContains(response, other_certificate.serial_number)
        self.assertNotContains(response, "Private other applicant activity")
        self.assertNotContains(response, "Other applicant audit details")
        self.assertNotContains(response, "Certificate Authority Details")

    def test_evaluator_dashboard_shows_overview_without_audit_or_pending_details(self):
        evaluator = _create_user_with_role(
            "dashboard-evaluator",
            UserProfile.Role.EVALUATOR,
        )
        applicant = _create_user_with_role(
            "evaluator-dashboard-applicant",
            UserProfile.Role.APPLICANT,
        )
        authority = CertificateAuthority.objects.create(
            name="Evaluator Dashboard CA",
            subject="CN=Evaluator Dashboard CA",
            serial_number="EVALUATOR-DASHBOARD-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/evaluator-dashboard.pem",
            is_active=True,
        )
        self._create_certificate(
            applicant,
            authority,
            "EVALUATOR-OVERVIEW-CERT",
            Certificate.Status.VALID,
            timezone.now() + timedelta(days=30),
            timezone.now(),
        )
        AuditLog.objects.create(
            user=applicant,
            action="Evaluator hidden audit event",
            description="Evaluator hidden audit details",
        )

        self.client.force_login(evaluator)
        response = self.client.get(reverse("dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["dashboard_role"], UserProfile.Role.EVALUATOR)
        self.assertEqual(response.context["total_certificates"], 1)
        self.assertIsNone(response.context["pending_requests"])
        self.assertIsNone(response.context["recent_activities"])
        self.assertContains(response, "Certificate Distribution by Status")
        self.assertNotContains(response, "Evaluator hidden audit event")
        self.assertNotContains(response, "Evaluator hidden audit details")
        self.assertNotContains(response, "pending approval")

    def test_admin_dashboard_includes_global_metrics_pending_requests_and_audit(self):
        admin = _create_user_with_role(
            "dashboard-admin",
            UserProfile.Role.ADMIN,
        )
        applicant = _create_user_with_role(
            "admin-dashboard-applicant",
            UserProfile.Role.APPLICANT,
        )
        authority = CertificateAuthority.objects.create(
            name="Admin Dashboard CA",
            subject="CN=Admin Dashboard CA",
            serial_number="ADMIN-DASHBOARD-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/admin-dashboard.pem",
            is_active=True,
        )
        self._create_certificate(
            applicant,
            authority,
            "ADMIN-OVERVIEW-CERT",
            Certificate.Status.VALID,
            timezone.now() + timedelta(days=30),
            timezone.now(),
        )
        AuditLog.objects.create(
            user=applicant,
            action="Admin visible audit event",
            description="Admin visible audit details",
        )

        self.client.force_login(admin)
        response = self.client.get(reverse("dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["dashboard_role"], UserProfile.Role.ADMIN)
        self.assertEqual(response.context["total_certificates"], 1)
        self.assertEqual(response.context["pending_requests"], 1)
        self.assertContains(response, "Admin visible audit event")
        self.assertContains(response, "Admin visible audit details")

    def test_request_page_shows_csr_upload_form_to_applicant(self):
        applicant = _create_user_with_role("csr-viewer", UserProfile.Role.APPLICANT)
        self.client.force_login(applicant)
        response = self.client.get(reverse("request-issuance"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'enctype="multipart/form-data"')
        self.assertContains(response, 'name="csr_file"')
        self.assertContains(response, "csrfmiddlewaretoken")

    def test_anonymous_csr_submission_redirects_to_login(self):
        response = self.client.post(reverse("request-issuance"))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('request-issuance')}",
        )

    def test_pending_requests_are_scoped_by_user_role(self):
        applicant = _create_user_with_role("csr-applicant", UserProfile.Role.APPLICANT)
        other_applicant = _create_user_with_role("other-applicant", UserProfile.Role.APPLICANT)
        staff_user = _create_user_with_role("csr-admin", UserProfile.Role.ADMIN, is_staff=True)
        applicant_request = CertificateRequest.objects.create(
            applicant=applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/applicant.csr",
            subject="CN=Applicant",
        )
        other_request = CertificateRequest.objects.create(
            applicant=other_applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/other.csr",
            subject="CN=Other",
        )
        authority = CertificateAuthority.objects.create(
            name="Test CA",
            subject="CN=Test CA",
            serial_number="TEST-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/test.pem",
            is_active=True,
        )
        applicant_certificate = Certificate.objects.create(
            applicant=applicant,
            request=applicant_request,
            authority=authority,
            serial_number="APP-1",
            subject="CN=Applicant",
            issuer="CN=Test CA",
            issued_at=timezone.now(),
            expiry_date=timezone.now() + timedelta(days=365),
            certificate_file="issued/applicant.pem",
        )
        Certificate.objects.create(
            applicant=other_applicant,
            request=other_request,
            authority=authority,
            serial_number="OTHER-1",
            subject="CN=Other",
            issuer="CN=Test CA",
            issued_at=timezone.now(),
            expiry_date=timezone.now() + timedelta(days=365),
            certificate_file="issued/other.pem",
        )

        anonymous_response = self.client.get(reverse("request-issuance"))
        self.assertEqual(anonymous_response.status_code, 302)

        self.client.force_login(applicant)
        applicant_response = self.client.get(reverse("request-issuance"))
        self.assertEqual(
            list(applicant_response.context["pending_requests_list"]),
            [applicant_request],
        )
        self.assertEqual(
            list(applicant_response.context["pending_requests"]),
            [applicant_request],
        )
        self.assertEqual(
            list(applicant_response.context["issued_certificates"]),
            [applicant_certificate],
        )

        self.client.force_login(staff_user)
        staff_response = self.client.get(reverse("request-issuance"))
        self.assertCountEqual(
            list(staff_response.context["pending_requests_list"]),
            [applicant_request, other_request],
        )
        self.assertCountEqual(
            list(staff_response.context["pending_requests"]),
            [applicant_request, other_request],
        )

    def test_audit_log_event_filter_is_applied(self):
        evaluator = _create_user_with_role("audit-eval", UserProfile.Role.EVALUATOR)
        self.client.force_login(evaluator)
        AuditLog.objects.create(action="Certificate issued", description="Issue test")
        AuditLog.objects.create(action="CRL inspected", description="Read test")

        response = self.client.get(reverse("audit-logs"), {"event": "issued"})

        self.assertEqual(response.context["audit_total"], 1)
        self.assertContains(response, "Certificate issued")
        self.assertNotContains(response, "CRL inspected")

    def test_audit_category_filter_separates_authentication_and_pki(self):
        evaluator = _create_user_with_role("audit-category-eval", UserProfile.Role.EVALUATOR)
        AuditLog.objects.create(
            action="AUTHENTICATION_SUCCESS",
            description="Signed in",
        )
        AuditLog.objects.create(
            action="CERTIFICATE_ISSUED",
            description="Certificate issued",
        )
        self.client.force_login(evaluator)

        authentication_response = self.client.get(
            reverse("audit-logs"),
            {"category": "AUTHENTICATION"},
        )
        pki_response = self.client.get(
            reverse("audit-logs"),
            {"category": "PKI"},
        )

        self.assertGreaterEqual(authentication_response.context["audit_total"], 1)
        self.assertContains(authentication_response, "Authentication Success")
        self.assertNotContains(authentication_response, "Certificate Issued")
        self.assertEqual(pki_response.context["audit_total"], 1)
        self.assertContains(pki_response, "Certificate Issued")
        self.assertNotContains(pki_response, "Authentication Success")

    def test_dashboard_recent_activity_excludes_authentication_and_limits_to_five(self):
        admin = _create_user_with_role(
            "recent-pki-admin",
            UserProfile.Role.ADMIN,
        )
        for index in range(6):
            AuditLog.objects.create(
                action=f"CERTIFICATE_ISSUED_{index}",
                description=f"PKI event {index}",
            )
        AuditLog.objects.create(
            action="AUTHENTICATION_SUCCESS",
            description="Authentication event",
        )
        AuditLog.objects.create(
            action="AUTHENTICATION_LOGOUT",
            description="Logout event",
        )
        self.client.force_login(admin)

        response = self.client.get(reverse("dashboard"))

        recent_activities = list(response.context["recent_activities"])
        self.assertEqual(len(recent_activities), 5)
        self.assertTrue(
            all(
                not activity.action.startswith("AUTHENTICATION_")
                for activity in recent_activities
            )
        )

    def test_verification_result_renders_verdict_summary_and_checklist(self):
        admin = _create_user_with_role(
            "verification-ui-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(admin)
        certificate = SimpleNamespace(
            subject=SimpleNamespace(rfc4514_string=lambda: "CN=example.test"),
            issuer=SimpleNamespace(rfc4514_string=lambda: "CN=Example CA"),
            serial_number=123,
        )
        leaf = {
            "label": "End Entity",
            "subject": "CN=example.test",
            "issuer": "CN=Example CA",
            "serial_number": "7B",
            "issuer_matches": True,
            "signature_valid": True,
            "currently_valid": True,
            "constraints_valid": True,
            "revocation_status": "GOOD",
            "valid": True,
            "errors": [],
        }
        result = {
            "overall_valid": True,
            "chain_complete": True,
            "is_end_entity": True,
            "issuer_matches": True,
            "signature_valid": True,
            "currently_valid": True,
            "digital_signature_allowed": True,
            "chain": [leaf],
            "errors": [],
        }
        with (
            patch(
                "certificates.views.x509.load_pem_x509_certificate",
                return_value=certificate,
            ),
            patch(
                "certificates.views.verify_certificate_chain",
                return_value=result,
            ),
        ):
            response = self.client.post(
                reverse("verification"),
                {
                    "certificate_file": SimpleUploadedFile(
                        "sample.pem",
                        b"certificate placeholder",
                    )
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["verification_checks"]), 5)
        self.assertContains(response, "Certificate verified")
        self.assertContains(response, "CN=example.test")
        self.assertContains(response, "Issuer &amp; Chain of Trust")
        self.assertContains(response, "Key Usage &amp; Security Configuration")

    def test_dashboard_expiry_metrics_use_status_and_thirty_day_window(self):
        user = self._create_user()
        UserProfile.objects.update_or_create(
            user=user,
            defaults={"role": UserProfile.Role.ADMIN},
        )
        self.client.force_login(user)
        authority = CertificateAuthority.objects.create(
            name="Test Root CA",
            subject="CN=Test Root CA",
            serial_number="CA-1",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/root.pem",
            is_active=True,
        )
        now = timezone.now()
        self._create_certificate(user, authority, "VALID-SOON", "VALID", now + timedelta(days=10), now)
        self._create_certificate(user, authority, "VALID-LATER", "VALID", now + timedelta(days=40), now)
        self._create_certificate(user, authority, "REVOKED", "REVOKED", now + timedelta(days=10), now)
        self._create_certificate(user, authority, "EXPIRED", "EXPIRED", now - timedelta(days=1), now)

        response = self.client.get(reverse("dashboard"))

        self.assertEqual(response.context["total_certificates"], 4)
        self.assertEqual(response.context["valid_certificates"], 2)
        self.assertEqual(response.context["valid_percentage"], 50)
        self.assertEqual(response.context["revoked_certificates"], 1)
        self.assertEqual(response.context["expired_certificates"], 1)
        self.assertEqual(response.context["expiring_soon"], 1)

    def _create_user(self):
        from django.contrib.auth import get_user_model

        return get_user_model().objects.create_user(
            username="dashboard-test",
            password="test-password",
        )

    def _create_certificate(self, user, authority, serial, status, expiry, now):
        request = CertificateRequest.objects.create(
            applicant=user,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file=f"requests/{serial}.csr",
            subject=f"CN={serial}",
        )
        return Certificate.objects.create(
            applicant=user,
            request=request,
            authority=authority,
            serial_number=serial,
            subject=f"CN={serial}",
            issuer=authority.subject,
            issued_at=now - timedelta(days=1),
            expiry_date=expiry,
            certificate_file=f"certificates/{serial}.pem",
            status=status,
        )


class CAStorageConfigurationTests(SimpleTestCase):
    def test_private_key_path_is_required(self):
        with patch.dict(os.environ, {}, clear=True):
            from .services.storage import get_ca_private_key_path

            with self.assertRaises(ImproperlyConfigured):
                get_ca_private_key_path()

    def test_private_key_path_cannot_be_inside_project(self):
        key_path = Path(settings.BASE_DIR) / "local_secrets" / "root_ca_key.pem"
        with patch.dict(
            os.environ,
            {"X509_CA_PRIVATE_KEY_PATH": str(key_path)},
            clear=True,
        ):
            from .services.storage import get_ca_private_key_path

            with self.assertRaises(ImproperlyConfigured):
                get_ca_private_key_path()


class CertificateAuthorityHierarchyTests(TestCase):
    def create_authority(
        self,
        serial,
        ca_type=CertificateAuthority.Type.ROOT,
        parent=None,
        is_active=True,
        valid_from=None,
        valid_until=None,
    ):
        now = timezone.now()
        return CertificateAuthority.objects.create(
            name=f"Test CA {serial}",
            subject=f"CN=Test CA {serial}",
            serial_number=serial,
            valid_from=valid_from or now - timedelta(days=1),
            valid_until=valid_until or now + timedelta(days=365),
            certificate_file=f"ca_certificates/{serial}.pem",
            ca_type=ca_type,
            parent=parent,
            is_active=is_active,
        )

    def test_root_defaults_to_root_type_without_parent(self):
        authority = self.create_authority("HIERARCHY-ROOT")

        self.assertEqual(authority.ca_type, CertificateAuthority.Type.ROOT)
        self.assertIsNone(authority.parent_id)

    def test_root_cannot_have_a_parent(self):
        parent = self.create_authority("ROOT-PARENT")
        root = CertificateAuthority(
            name="Invalid Root",
            serial_number="INVALID-ROOT",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca_certificates/invalid-root.pem",
            ca_type=CertificateAuthority.Type.ROOT,
            parent=parent,
        )

        with self.assertRaises(ValidationError):
            root.save()

    def test_subordinate_requires_parent_and_cannot_be_its_own_parent(self):
        now = timezone.now()
        subordinate = CertificateAuthority(
            name="Parentless Subordinate",
            serial_number="PARENTLESS-SUB",
            valid_from=now - timedelta(days=1),
            valid_until=now + timedelta(days=365),
            certificate_file="ca_certificates/parentless-sub.pem",
            ca_type=CertificateAuthority.Type.SUBORDINATE,
        )
        with self.assertRaises(ValidationError):
            subordinate.save()

        root = self.create_authority("SELF-PARENT-ROOT")
        subordinate.parent = root
        subordinate.serial_number = "SELF-PARENT-SUB"
        subordinate.save()
        subordinate.parent = subordinate

        with self.assertRaises(ValidationError):
            subordinate.save()

    def test_subordinate_parent_must_be_active_and_currently_valid(self):
        now = timezone.now()
        invalid_parents = (
            self.create_authority("INACTIVE-PARENT", is_active=False),
            self.create_authority(
                "EXPIRED-PARENT",
                valid_from=now - timedelta(days=10),
                valid_until=now - timedelta(days=1),
            ),
            self.create_authority(
                "FUTURE-PARENT",
                valid_from=now + timedelta(days=1),
                valid_until=now + timedelta(days=365),
            ),
        )

        for index, parent in enumerate(invalid_parents):
            with self.subTest(parent=parent.serial_number):
                subordinate = CertificateAuthority(
                    name=f"Invalid Child {index}",
                    serial_number=f"INVALID-CHILD-{index}",
                    valid_from=now,
                    valid_until=now + timedelta(days=30),
                    certificate_file=f"ca_certificates/invalid-child-{index}.pem",
                    ca_type=CertificateAuthority.Type.SUBORDINATE,
                    parent=parent,
                )
                with self.assertRaises(ValidationError):
                    subordinate.save()

    def test_circular_hierarchies_are_rejected(self):
        root = self.create_authority("CYCLE-ROOT")
        intermediate = self.create_authority(
            "CYCLE-INTERMEDIATE",
            ca_type=CertificateAuthority.Type.SUBORDINATE,
            parent=root,
        )
        leaf = self.create_authority(
            "CYCLE-LEAF",
            ca_type=CertificateAuthority.Type.SUBORDINATE,
            parent=intermediate,
        )

        intermediate.parent = leaf
        with self.assertRaises(ValidationError):
            intermediate.save()

    def test_database_constraint_rejects_root_with_parent(self):
        root = self.create_authority("DB-CONSTRAINT-ROOT")

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                CertificateAuthority.objects.filter(pk=root.pk).update(
                    parent_id=root.pk
                )


class SubordinateCACreationTests(TestCase):
    parent_password = "root-ca-password-2026"
    subordinate_password = "sub-ca-password-2026"

    def setUp(self):
        self.admin = _create_user_with_role(
            "sub-ca-admin",
            UserProfile.Role.ADMIN,
        )
        self.applicant = _create_user_with_role(
            "sub-ca-applicant",
            UserProfile.Role.APPLICANT,
        )
        self.evaluator = _create_user_with_role(
            "sub-ca-evaluator",
            UserProfile.Role.EVALUATOR,
        )

    def _create_root_parent(self, temp_path, is_active=True):
        from cryptography.hazmat.primitives import serialization
        from django.core.files.base import ContentFile
        from .services.certificate_service import create_root_ca

        key_path = temp_path / "AppData" / "root_ca_key.pem"
        certificate_path = temp_path / "AppData" / "root_ca_certificate.pem"
        env = {
            "X509_CA_PRIVATE_KEY_PATH": str(key_path),
            "X509_CA_CERTIFICATE_PATH": str(certificate_path),
        }
        with patch.dict(os.environ, env, clear=True):
            certificate = create_root_ca(self.parent_password.encode())

        authority = CertificateAuthority(
            name="Subordinate Test Root",
            subject=certificate.subject.rfc4514_string(),
            serial_number=format(certificate.serial_number, "X"),
            valid_from=certificate.not_valid_before_utc,
            valid_until=certificate.not_valid_after_utc,
            is_active=is_active,
        )
        authority.certificate_file.save(
            f"root_ca_{authority.serial_number}.pem",
            ContentFile(
                certificate.public_bytes(serialization.Encoding.PEM)
            ),
            save=False,
        )
        authority.save()
        return authority, certificate, key_path, certificate_path, env

    def _post_create(self, parent, **overrides):
        data = {
            "parent": parent.pk,
            "name": "Operations Intermediate CA",
            "common_name": "operations-intermediate.example",
            "organization": "Example PKI",
            "country": "IN",
            "parent_password": self.parent_password,
            "subordinate_key_password": self.subordinate_password,
        }
        data.update(overrides)
        return self.client.post(reverse("create-subordinate-ca"), data)

    def test_admin_can_create_verified_subordinate_with_encrypted_key_and_capped_validity(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.x509.oid import ExtensionOID
        from django.core.files.base import ContentFile
        from .services.subordinate_ca_service import _verify_certificate_signature
        from .services.storage import get_subordinate_ca_private_key_path

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(
                MEDIA_ROOT=media_dir,
                SUBORDINATE_CA_VALIDITY_DAYS=5000,
            ):
                parent, parent_certificate, key_path, certificate_path, env = (
                    self._create_root_parent(temp_path)
                )
                self.client.force_login(self.admin)
                with patch.dict(os.environ, env, clear=True):
                    response = self._post_create(parent)

                    self.assertRedirects(response, reverse("ca-management"))
                    self.assertEqual(CertificateAuthority.objects.count(), 2)
                    subordinate = CertificateAuthority.objects.get(
                        ca_type=CertificateAuthority.Type.SUBORDINATE
                    )
                    self.assertEqual(subordinate.parent, parent)
                    self.assertTrue(subordinate.is_active)
                    self.assertEqual(
                        subordinate.subject,
                        "CN=operations-intermediate.example,"
                        "O=Example PKI,C=IN",
                    )
                    self.assertLessEqual(
                        subordinate.valid_from,
                        parent.valid_until,
                    )
                    self.assertGreaterEqual(
                        subordinate.valid_from,
                        parent_certificate.not_valid_before_utc,
                    )
                    self.assertEqual(
                        subordinate.valid_until,
                        parent_certificate.not_valid_after_utc,
                    )

                    with subordinate.certificate_file.open("rb") as cert_file:
                        issued_certificate = x509.load_pem_x509_certificate(
                            cert_file.read()
                        )
                    _verify_certificate_signature(
                        issued_certificate,
                        parent_certificate,
                    )
                    self.assertEqual(
                        issued_certificate.not_valid_before_utc,
                        subordinate.valid_from,
                    )
                    self.assertLessEqual(
                        issued_certificate.not_valid_after_utc,
                        parent_certificate.not_valid_after_utc,
                    )
                    constraints = issued_certificate.extensions.get_extension_for_oid(
                        ExtensionOID.BASIC_CONSTRAINTS
                    ).value
                    usage = issued_certificate.extensions.get_extension_for_oid(
                        ExtensionOID.KEY_USAGE
                    ).value
                    self.assertTrue(constraints.ca)
                    self.assertEqual(constraints.path_length, 0)
                    self.assertTrue(usage.key_cert_sign)
                    self.assertTrue(usage.crl_sign)
                    self.assertIsNotNone(
                        issued_certificate.extensions.get_extension_for_oid(
                            ExtensionOID.SUBJECT_KEY_IDENTIFIER
                        )
                    )
                    self.assertIsNotNone(
                        issued_certificate.extensions.get_extension_for_oid(
                            ExtensionOID.AUTHORITY_KEY_IDENTIFIER
                        )
                    )

                    subordinate_key_path = get_subordinate_ca_private_key_path(
                        subordinate.serial_number
                    )
                    self.assertTrue(subordinate_key_path.is_file())
                    self.assertFalse(
                        subordinate_key_path.is_relative_to(settings.BASE_DIR)
                    )
                    self.assertFalse(
                        subordinate_key_path.is_relative_to(media_dir)
                    )
                    encrypted_key = subordinate_key_path.read_bytes()
                    self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", encrypted_key)
                    loaded_key = serialization.load_pem_private_key(
                        encrypted_key,
                        password=self.subordinate_password.encode(),
                    )
                    self.assertEqual(
                        loaded_key.public_key().public_numbers(),
                        issued_certificate.public_key().public_numbers(),
                    )
                    with subordinate.certificate_file.open("rb") as cert_file:
                        self.assertNotIn(b"PRIVATE KEY", cert_file.read())
                    self.assertNotIn(
                        self.subordinate_password,
                        response.content.decode(),
                    )
                    self.assertNotIn(
                        self.parent_password,
                        response.content.decode(),
                    )
                    self.assertEqual(
                        AuditLog.objects.filter(
                            action="Subordinate CA created",
                            result=AuditLog.Result.SUCCESS,
                        ).count(),
                        1,
                    )
                self.assertTrue(key_path.is_file())
                self.assertTrue(certificate_path.is_file())

    def test_invalid_subordinate_csr_is_rejected(self):
        from types import SimpleNamespace
        from .services.subordinate_ca_service import (
            SubordinateCAError,
            validate_subordinate_csr,
        )

        with self.assertRaisesRegex(SubordinateCAError, "CSR signature is invalid"):
            validate_subordinate_csr(SimpleNamespace(is_signature_valid=False))

    def test_wrong_parent_key_does_not_register_ca_or_leave_key_file(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                parent, _, _, _, env = self._create_root_parent(temp_path)
                wrong_key_path = temp_path / "AppData" / "wrong_root_key.pem"
                wrong_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                wrong_key_path.write_bytes(
                    wrong_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.BestAvailableEncryption(
                            self.parent_password.encode()
                        ),
                    )
                )
                env["X509_CA_PRIVATE_KEY_PATH"] = str(wrong_key_path)
                self.client.force_login(self.admin)
                with patch.dict(os.environ, env, clear=True):
                    response = self._post_create(parent)

                self.assertEqual(response.status_code, 200)
                self.assertContains(response, "does not match its certificate")
                self.assertEqual(CertificateAuthority.objects.count(), 1)
                self.assertEqual(
                    list((temp_path / "AppData" / "subordinate_ca_keys").glob("*"))
                    if (temp_path / "AppData" / "subordinate_ca_keys").exists()
                    else [],
                    [],
                )
                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Subordinate CA creation failed",
                        result=AuditLog.Result.FAILURE,
                    ).count(),
                    1,
                )

    def test_inactive_and_expired_parent_cas_are_rejected(self):
        from .services.subordinate_ca_service import (
            SubordinateCAError,
            create_subordinate_ca,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                parent, _, _, _, env = self._create_root_parent(temp_path)
                self.client.force_login(self.admin)
                with patch.dict(os.environ, env, clear=True):
                    parent.is_active = False
                    parent.save(update_fields=["is_active"])
                    with self.assertRaisesRegex(
                        SubordinateCAError,
                        "parent CA is inactive",
                    ):
                        create_subordinate_ca(
                            parent=parent,
                            name="Should Not Exist",
                            common_name="inactive.example",
                            organization="Example",
                            country="IN",
                            parent_password=self.parent_password,
                            subordinate_key_password=self.subordinate_password,
                        )

                    parent.is_active = True
                    parent.valid_until = timezone.now() - timedelta(days=1)
                    parent.save(update_fields=["is_active", "valid_until"])
                    with self.assertRaisesRegex(
                        SubordinateCAError,
                        "parent CA is not currently valid",
                    ):
                        create_subordinate_ca(
                            parent=parent,
                            name="Should Not Exist",
                            common_name="expired.example",
                            organization="Example",
                            country="IN",
                            parent_password=self.parent_password,
                            subordinate_key_password=self.subordinate_password,
                        )

                self.assertEqual(CertificateAuthority.objects.count(), 1)
                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Subordinate CA created"
                    ).count(),
                    0,
                )

    def test_path_length_zero_subordinate_cannot_sign_another_subordinate(self):
        from .services.storage import get_subordinate_ca_private_key_path

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                parent, _, _, _, env = self._create_root_parent(temp_path)
                self.client.force_login(self.admin)
                with patch.dict(os.environ, env, clear=True):
                    first_response = self._post_create(parent)
                    self.assertRedirects(
                        first_response,
                        reverse("ca-management"),
                    )
                    subordinate = CertificateAuthority.objects.get(
                        ca_type=CertificateAuthority.Type.SUBORDINATE
                    )
                    self.assertLessEqual(
                        subordinate.valid_until,
                        timezone.now() + timedelta(days=1095),
                    )
                    child_key_path = get_subordinate_ca_private_key_path(
                        subordinate.serial_number
                    )
                    self.assertTrue(child_key_path.is_file())

                    second_response = self._post_create(
                        subordinate,
                        parent_password=self.subordinate_password,
                    )

                self.assertEqual(second_response.status_code, 200)
                self.assertContains(
                    second_response,
                    "path-length constraint forbids",
                )
                self.assertEqual(CertificateAuthority.objects.count(), 2)

    def test_only_application_admin_can_open_or_submit_creation_form(self):
        for user in (self.applicant, self.evaluator):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                self.assertEqual(
                    self.client.get(reverse("create-subordinate-ca")).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        reverse("create-subordinate-ca"),
                        {},
                    ).status_code,
                    403,
                )
        self.assertEqual(CertificateAuthority.objects.count(), 0)


class CertificateReviewAndDownloadTests(TestCase):
    def setUp(self):
        self.applicant = _create_user_with_role("applicant", UserProfile.Role.APPLICANT)
        self.staff_user = _create_user_with_role(
            "ca-staff",
            UserProfile.Role.ADMIN,
            is_staff=True,
        )
        self.other_user = _create_user_with_role("other-user", UserProfile.Role.APPLICANT)
        now = timezone.now()
        self.authority = CertificateAuthority.objects.create(
            name="Test Root CA",
            subject="CN=Test Root CA",
            serial_number="CA-TEST-1",
            valid_from=now - timedelta(days=1),
            valid_until=now + timedelta(days=365),
            certificate_file="ca/root.pem",
            is_active=True,
        )

    def create_request(self):
        return CertificateRequest.objects.create(
            applicant=self.applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file=SimpleUploadedFile("request.csr", b"test csr"),
            subject="CN=applicant",
        )

    def test_staff_can_reject_pending_request_and_audit_it(self):
        certificate_request = self.create_request()
        self.client.force_login(self.staff_user)

        response = self.client.post(
            reverse(
                "review-certificate-request",
                args=[certificate_request.pk],
            ),
            {"action": "reject", "rejection_reason": "Invalid request"},
        )

        certificate_request.refresh_from_db()
        self.assertRedirects(response, reverse("request-issuance"))
        self.assertEqual(
            certificate_request.status,
            CertificateRequest.Status.REJECTED,
        )
        self.assertEqual(certificate_request.reviewed_by, self.staff_user)
        self.assertEqual(
            AuditLog.objects.filter(action="CSR rejected").count(),
            1,
        )

    def test_non_staff_cannot_review_request(self):
        certificate_request = self.create_request()
        self.client.force_login(self.applicant)

        response = self.client.post(
            reverse(
                "review-certificate-request",
                args=[certificate_request.pk],
            ),
            {"action": "reject", "rejection_reason": "No"},
        )

        self.assertEqual(response.status_code, 403)
        certificate_request.refresh_from_db()
        self.assertEqual(
            certificate_request.status,
            CertificateRequest.Status.PENDING,
        )

    def test_staff_approval_persists_certificate_and_owner_can_download(self):
        now = timezone.now()
        fake_certificate = type(
            "IssuedCertificate",
            (),
            {
                "serial_number": 12345,
                "subject": type(
                    "Subject", (), {"rfc4514_string": lambda self: "CN=applicant"}
                )(),
                "issuer": type(
                    "Issuer", (), {"rfc4514_string": lambda self: "CN=Test Root CA"}
                )(),
                "not_valid_before_utc": now,
                "not_valid_after_utc": now + timedelta(days=365),
                "public_bytes": lambda self, encoding: b"test certificate pem",
            },
        )()

        with tempfile.TemporaryDirectory() as temp_dir:
            media_dir = Path(temp_dir) / "media"
            staging_path = Path(temp_dir) / "staging.pem"
            staging_path.write_bytes(b"staging")
            with override_settings(MEDIA_ROOT=media_dir):
                certificate_request = self.create_request()
                self.client.force_login(self.staff_user)
                with (
                    patch(
                        "certificates.views.validate_uploaded_csr",
                        return_value=(object(), "CN=applicant"),
                    ),
                    patch(
                        "certificates.views.issue_certificate",
                        return_value=(fake_certificate, staging_path),
                    ),
                ):
                    response = self.client.post(
                        reverse(
                            "review-certificate-request",
                            args=[certificate_request.pk],
                        ),
                        {"action": "approve", "ca_password": "test-password"},
                    )

                self.assertRedirects(response, reverse("request-issuance"))
                self.assertFalse(staging_path.exists())
                self.assertEqual(
                    [str(message) for message in response.wsgi_request._messages],
                    ["Certificate issued successfully. Serial: 3039"],
                )
                certificate_request.refresh_from_db()
                self.assertEqual(
                    certificate_request.status,
                    CertificateRequest.Status.APPROVED,
                )
                issued_certificate = Certificate.objects.get(
                    request=certificate_request
                )
                with issued_certificate.certificate_file.open("rb") as issued_file:
                    self.assertEqual(issued_file.read(), b"test certificate pem")

                self.client.logout()
                anonymous_response = self.client.get(
                    reverse(
                        "download-certificate",
                        args=[issued_certificate.pk],
                    )
                )
                self.assertEqual(anonymous_response.status_code, 302)

                self.client.force_login(self.applicant)
                download_response = self.client.get(
                    reverse(
                        "download-certificate",
                        args=[issued_certificate.pk],
                    )
                )
                self.assertEqual(download_response.status_code, 200)
                self.assertEqual(
                    b"".join(download_response.streaming_content),
                    b"test certificate pem",
                )
                download_response.close()

                self.client.force_login(self.other_user)
                forbidden_response = self.client.get(
                    reverse(
                        "download-certificate",
                        args=[issued_certificate.pk],
                    )
                )
                self.assertEqual(forbidden_response.status_code, 403)


class SyncRootCACommandTests(TestCase):
    def _create_temp_ca(self, ca_dir, password=b"test-ca-password-123"):
        from cryptography.hazmat.primitives import serialization
        from .services.certificate_service import create_root_ca

        key_path = ca_dir / "root_ca_key.pem"
        cert_path = ca_dir / "root_ca_certificate.pem"
        with patch.dict(
            os.environ,
            {
                "X509_CA_PRIVATE_KEY_PATH": str(key_path),
                "X509_CA_CERTIFICATE_PATH": str(cert_path),
            },
            clear=True,
        ):
            certificate = create_root_ca(password)
        return certificate, key_path, cert_path, serialization

    def test_sync_root_ca_registers_authority_and_stores_public_cert_only(self):
        from io import StringIO
        from django.core.management import call_command

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            ca_dir = temp_path / "ca_secrets"
            media_dir = temp_path / "media"
            certificate, key_path, cert_path, _ = self._create_temp_ca(ca_dir)

            stdout = StringIO()
            with (
                override_settings(MEDIA_ROOT=media_dir),
                patch.dict(
                    os.environ,
                    {
                        "X509_CA_PRIVATE_KEY_PATH": str(key_path),
                        "X509_CA_CERTIFICATE_PATH": str(cert_path),
                    },
                    clear=True,
                ),
                patch(
                    "certificates.management.commands.sync_root_ca.getpass",
                    return_value="test-ca-password-123",
                ),
            ):
                call_command("sync_root_ca", stdout=stdout)

                self.assertEqual(CertificateAuthority.objects.count(), 1)
                authority = CertificateAuthority.objects.get()
                expected_serial = format(certificate.serial_number, "X")
                self.assertEqual(authority.name, "X509 Demonstration Root CA")
                self.assertEqual(authority.subject, certificate.subject.rfc4514_string())
                self.assertEqual(authority.serial_number, expected_serial)
                self.assertEqual(authority.valid_from, certificate.not_valid_before_utc)
                self.assertEqual(authority.valid_until, certificate.not_valid_after_utc)
                self.assertEqual(authority.ca_type, CertificateAuthority.Type.ROOT)
                self.assertIsNone(authority.parent_id)
                self.assertTrue(authority.is_active)

                with authority.certificate_file.open("rb") as stored_file:
                    stored_bytes = stored_file.read()
                self.assertEqual(stored_bytes, cert_path.read_bytes())
                self.assertNotIn(b"PRIVATE KEY", stored_bytes)
                self.assertNotIn("test-ca-password-123", stdout.getvalue())

    def test_sync_root_ca_is_idempotent_across_repeated_runs(self):
        from io import StringIO
        from django.core.management import call_command

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            ca_dir = temp_path / "ca_secrets"
            media_dir = temp_path / "media"
            _, key_path, cert_path, _ = self._create_temp_ca(ca_dir)

            env = {
                "X509_CA_PRIVATE_KEY_PATH": str(key_path),
                "X509_CA_CERTIFICATE_PATH": str(cert_path),
            }
            with (
                override_settings(MEDIA_ROOT=media_dir),
                patch.dict(os.environ, env, clear=True),
                patch(
                    "certificates.management.commands.sync_root_ca.getpass",
                    return_value="test-ca-password-123",
                ),
            ):
                call_command("sync_root_ca", stdout=StringIO())
                first_id = CertificateAuthority.objects.get().pk
                first_file_name = CertificateAuthority.objects.get().certificate_file.name

                call_command("sync_root_ca", stdout=StringIO())

            self.assertEqual(CertificateAuthority.objects.count(), 1)
            authority = CertificateAuthority.objects.get()
            self.assertEqual(authority.pk, first_id)
            self.assertEqual(authority.certificate_file.name, first_file_name)
            registration_events = AuditLog.objects.filter(
                action="Root CA registered"
            )
            self.assertEqual(registration_events.count(), 1)
            self.assertEqual(
                registration_events.get().resource_identifier,
                authority.serial_number,
            )

    def test_sync_root_ca_rejects_invalid_configuration_and_missing_files(self):
        from django.core.management import call_command
        from django.core.management.base import CommandError

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(CommandError):
                call_command("sync_root_ca")

        inside_project = Path(settings.BASE_DIR) / "local_secrets" / "root_ca_key.pem"
        with patch.dict(
            os.environ,
            {"X509_CA_PRIVATE_KEY_PATH": str(inside_project)},
            clear=True,
        ):
            with self.assertRaises(CommandError):
                call_command("sync_root_ca")

        with tempfile.TemporaryDirectory() as temp_dir:
            missing_key = Path(temp_dir) / "missing_key.pem"
            missing_cert = Path(temp_dir) / "missing_cert.pem"
            with patch.dict(
                os.environ,
                {
                    "X509_CA_PRIVATE_KEY_PATH": str(missing_key),
                    "X509_CA_CERTIFICATE_PATH": str(missing_cert),
                },
                clear=True,
            ):
                with self.assertRaises(CommandError):
                    call_command("sync_root_ca")

    def test_sync_root_ca_rejects_certificate_key_mismatch_and_wrong_password(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from django.core.management import call_command
        from django.core.management.base import CommandError

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            ca_dir = temp_path / "ca_secrets"
            media_dir = temp_path / "media"
            _, key_path, cert_path, serialization = self._create_temp_ca(ca_dir)

            wrong_key_path = ca_dir / "wrong_key.pem"
            wrong_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            wrong_key_path.write_bytes(
                wrong_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.BestAvailableEncryption(
                        b"test-ca-password-123"
                    ),
                )
            )

            with (
                override_settings(MEDIA_ROOT=media_dir),
                patch.dict(
                    os.environ,
                    {
                        "X509_CA_PRIVATE_KEY_PATH": str(wrong_key_path),
                        "X509_CA_CERTIFICATE_PATH": str(cert_path),
                    },
                    clear=True,
                ),
                patch(
                    "certificates.management.commands.sync_root_ca.getpass",
                    return_value="test-ca-password-123",
                ),
            ):
                with self.assertRaisesRegex(CommandError, "does not match"):
                    call_command("sync_root_ca")

            with (
                override_settings(MEDIA_ROOT=media_dir),
                patch.dict(
                    os.environ,
                    {
                        "X509_CA_PRIVATE_KEY_PATH": str(key_path),
                        "X509_CA_CERTIFICATE_PATH": str(cert_path),
                    },
                    clear=True,
                ),
                patch(
                    "certificates.management.commands.sync_root_ca.getpass",
                    return_value="wrong-password",
                ),
            ):
                with self.assertRaisesRegex(CommandError, "Unable to load Root CA private key"):
                    call_command("sync_root_ca")

            self.assertEqual(CertificateAuthority.objects.count(), 0)


class CAManagementTests(TestCase):
    def setUp(self):
        self.evaluator = _create_user_with_role(
            "ca-evaluator",
            UserProfile.Role.EVALUATOR,
        )
        self.client.force_login(self.evaluator)

    def _create_registered_ca(self, temp_path, is_active=True):
        from django.core.files.base import ContentFile
        from .services.certificate_service import create_root_ca

        ca_dir = temp_path / "ca_secrets"
        key_path = ca_dir / "root_ca_key.pem"
        cert_path = ca_dir / "root_ca_certificate.pem"
        with patch.dict(
            os.environ,
            {
                "X509_CA_PRIVATE_KEY_PATH": str(key_path),
                "X509_CA_CERTIFICATE_PATH": str(cert_path),
            },
            clear=True,
        ):
            certificate = create_root_ca(b"test-ca-password-123")

        cert_bytes = cert_path.read_bytes()
        authority = CertificateAuthority(
            name="X509 Demonstration Root CA",
            subject=certificate.subject.rfc4514_string(),
            serial_number=format(certificate.serial_number, "X"),
            valid_from=certificate.not_valid_before_utc,
            valid_until=certificate.not_valid_after_utc,
            is_active=is_active,
        )
        authority.certificate_file.save(
            f"root_ca_{authority.serial_number}.pem",
            ContentFile(cert_bytes),
            save=False,
        )
        authority.save()
        return authority, cert_bytes, key_path

    def test_ca_management_displays_registered_ca_details_and_pem_preview(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                authority, cert_bytes, _ = self._create_registered_ca(temp_path)
                response = self.client.get(reverse("ca-management"))

                self.assertEqual(response.status_code, 200)
                self.assertContains(response, authority.name)
                self.assertContains(response, authority.subject)
                self.assertContains(response, authority.serial_number)
                self.assertContains(response, "RSA 2048-bit")
                self.assertContains(response, "SHA256")
                self.assertContains(response, "Active")
                self.assertContains(response, cert_bytes.decode("utf-8").strip())
                self.assertContains(
                    response,
                    reverse("download-ca-certificate", kwargs={"file_format": "pem"}),
                )
                self.assertContains(
                    response,
                    reverse("download-ca-certificate", kwargs={"file_format": "crt"}),
                )
                self.assertNotContains(response, "PRIVATE KEY")

    def test_ca_management_displays_inactive_status_for_inactive_ca(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                authority, _, _ = self._create_registered_ca(
                    temp_path,
                    is_active=False,
                )
                response = self.client.get(reverse("ca-management"))

                self.assertEqual(response.status_code, 200)
                self.assertContains(response, authority.name)
                self.assertContains(response, "INACTIVE")

    def test_ca_management_renders_nested_hierarchy_and_validity_status(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                root, _, _ = self._create_registered_ca(temp_path)
                now = timezone.now()
                intermediate = CertificateAuthority.objects.create(
                    name="Intermediate CA",
                    subject="CN=Intermediate CA",
                    ca_type=CertificateAuthority.Type.SUBORDINATE,
                    parent=root,
                    serial_number="INTERMEDIATE-1",
                    valid_from=now - timedelta(days=1),
                    valid_until=now + timedelta(days=365),
                    certificate_file="ca_certificates/intermediate.pem",
                )
                leaf_authority = CertificateAuthority.objects.create(
                    name="Nested Subordinate CA",
                    subject="CN=Nested Subordinate CA",
                    ca_type=CertificateAuthority.Type.SUBORDINATE,
                    parent=intermediate,
                    serial_number="NESTED-1",
                    valid_from=now - timedelta(days=10),
                    valid_until=now - timedelta(days=1),
                    certificate_file="ca_certificates/nested.pem",
                )
                inactive = CertificateAuthority.objects.create(
                    name="Inactive Subordinate CA",
                    subject="CN=Inactive Subordinate CA",
                    ca_type=CertificateAuthority.Type.SUBORDINATE,
                    parent=root,
                    serial_number="INACTIVE-1",
                    valid_from=now - timedelta(days=1),
                    valid_until=now + timedelta(days=365),
                    certificate_file="ca_certificates/inactive.pem",
                    is_active=False,
                )

                response = self.client.get(reverse("ca-management"))

                self.assertEqual(response.status_code, 200)
                self.assertContains(response, "Root CA")
                self.assertContains(response, "Subordinate CA")
                self.assertContains(response, "Intermediate CA")
                self.assertContains(response, "Nested Subordinate CA")
                self.assertContains(response, "Inactive Subordinate CA")
                self.assertContains(response, "Expired")
                self.assertContains(response, "Inactive")
                hierarchy = response.context["ca_hierarchy"]
                self.assertEqual(hierarchy[0]["authority"], root)
                root_children = hierarchy[0]["children"]
                intermediate_node = next(
                    node
                    for node in root_children
                    if node["authority"] == intermediate
                )
                self.assertEqual(
                    intermediate_node["children"][0]["authority"],
                    leaf_authority,
                )

    def test_ca_detail_and_per_authority_download_are_public_certificate_only(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                authority, cert_bytes, _ = self._create_registered_ca(temp_path)

                detail_response = self.client.get(
                    reverse("ca-detail", kwargs={"pk": authority.pk})
                )
                self.assertEqual(detail_response.status_code, 200)
                self.assertContains(detail_response, authority.name)
                self.assertContains(detail_response, "basicConstraints")
                self.assertContains(detail_response, "subjectKeyIdentifier")
                self.assertContains(
                    detail_response,
                    "Protected server-side; never displayed or downloadable.",
                )
                self.assertNotContains(detail_response, "PRIVATE KEY")

                for file_format in ("pem", "crt"):
                    response = self.client.get(
                        reverse(
                            "download-authority-certificate",
                            kwargs={
                                "pk": authority.pk,
                                "file_format": file_format,
                            },
                        )
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.content, cert_bytes)
                    self.assertNotIn(b"PRIVATE KEY", response.content)

    def test_ca_detail_and_download_permissions_and_admin_create_action(self):
        authority = CertificateAuthority.objects.create(
            name="Permission Test Root",
            subject="CN=Permission Test Root",
            serial_number="PERMISSION-ROOT-1",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca_certificates/unavailable.pem",
        )
        detail_url = reverse("ca-detail", kwargs={"pk": authority.pk})
        download_url = reverse(
            "download-authority-certificate",
            kwargs={"pk": authority.pk, "file_format": "pem"},
        )

        evaluator_page = self.client.get(reverse("ca-management"))
        self.assertNotContains(evaluator_page, "Create Subordinate CA")
        self.assertEqual(self.client.get(detail_url).status_code, 200)

        applicant = _create_user_with_role(
            "ca-detail-applicant",
            UserProfile.Role.APPLICANT,
        )
        self.client.force_login(applicant)
        self.assertEqual(self.client.get(detail_url).status_code, 403)
        self.assertEqual(self.client.get(download_url).status_code, 403)

        administrator = _create_user_with_role(
            "ca-detail-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(administrator)
        admin_page = self.client.get(reverse("ca-management"))
        self.assertContains(admin_page, "Create Subordinate CA")
        self.assertEqual(self.client.get(detail_url).status_code, 200)

    def test_ca_certificate_downloads_pem_and_crt_and_rejects_other_formats(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                _, cert_bytes, _ = self._create_registered_ca(temp_path)

                pem_response = self.client.get(
                    reverse("download-ca-certificate", kwargs={"file_format": "pem"})
                )
                self.assertEqual(pem_response.status_code, 200)
                self.assertEqual(pem_response.content, cert_bytes)
                self.assertIn(
                    'filename="root_ca_certificate.pem"',
                    pem_response["Content-Disposition"],
                )
                self.assertNotIn(b"PRIVATE KEY", pem_response.content)

                crt_response = self.client.get(
                    reverse("download-ca-certificate", kwargs={"file_format": "crt"})
                )
                self.assertEqual(crt_response.status_code, 200)
                self.assertEqual(crt_response.content, cert_bytes)
                self.assertIn(
                    'filename="root_ca_certificate.crt"',
                    crt_response["Content-Disposition"],
                )

                bad_response = self.client.get(
                    reverse("download-ca-certificate", kwargs={"file_format": "key"})
                )
                self.assertEqual(bad_response.status_code, 404)

    def test_ca_management_handles_missing_registration_and_missing_file(self):
        response = self.client.get(reverse("ca-management"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "No Root CA is registered in the database.")
        self.assertEqual(
            self.client.get(
                reverse("download-ca-certificate", kwargs={"file_format": "pem"})
            ).status_code,
            404,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            media_dir = Path(temp_dir) / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                now = timezone.now()
                CertificateAuthority.objects.create(
                    name="Missing File CA",
                    subject="CN=Missing File CA",
                    serial_number="MISSING-FILE-1",
                    valid_from=now - timedelta(days=1),
                    valid_until=now + timedelta(days=365),
                    certificate_file="ca_certificates/does_not_exist.pem",
                    is_active=True,
                )

                page_response = self.client.get(reverse("ca-management"))
                self.assertEqual(page_response.status_code, 200)
                self.assertContains(
                    page_response,
                    "The registered Root CA certificate file is unavailable on disk.",
                )
                self.assertContains(page_response, "Download PEM — unavailable")
                self.assertEqual(
                    self.client.get(
                        reverse("download-ca-certificate", kwargs={"file_format": "crt"})
                    ).status_code,
                    404,
                )

    def test_ca_management_refuses_to_preview_or_serve_private_key_material(self):
        from django.core.files.base import ContentFile

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                now = timezone.now()
                authority = CertificateAuthority(
                    name="Misconfigured CA",
                    subject="CN=Misconfigured CA",
                    serial_number="BAD-KEY-1",
                    valid_from=now - timedelta(days=1),
                    valid_until=now + timedelta(days=365),
                    is_active=True,
                )
                authority.certificate_file.save(
                    "bad_file.pem",
                    ContentFile(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nSECRET\n"),
                    save=False,
                )
                authority.save()

                page_response = self.client.get(reverse("ca-management"))
                self.assertEqual(page_response.status_code, 200)
                self.assertContains(page_response, "private key material is forbidden")
                self.assertNotContains(page_response, "ENCRYPTED PRIVATE KEY")

                download_response = self.client.get(
                    reverse("download-ca-certificate", kwargs={"file_format": "pem"})
                )
                self.assertEqual(download_response.status_code, 404)


class CertificateChainAndRevocationTests(TestCase):
    def setUp(self):
        self.admin = _create_user_with_role(
            "chain-admin",
            UserProfile.Role.ADMIN,
            is_staff=True,
        )

    def _create_chain(self, temp_path):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from django.core.files.base import ContentFile
        from .services.certificate_service import create_root_ca
        from .services.storage import get_subordinate_ca_private_key_path

        root_key_path = temp_path / "ca_secrets" / "root_ca_key.pem"
        root_cert_path = temp_path / "ca_secrets" / "root_ca_certificate.pem"
        root_password = "root-chain-password"
        subordinate_password = "sub-chain-password"
        with patch.dict(
            os.environ,
            {
                "X509_CA_PRIVATE_KEY_PATH": str(root_key_path),
                "X509_CA_CERTIFICATE_PATH": str(root_cert_path),
            },
            clear=True,
        ):
            root_certificate = create_root_ca(root_password.encode())
            root_private_key = serialization.load_pem_private_key(
                root_key_path.read_bytes(),
                root_password.encode(),
            )
            now = timezone.now()
            root_authority = CertificateAuthority(
                name="Chain Root",
                subject=root_certificate.subject.rfc4514_string(),
                ca_type=CertificateAuthority.Type.ROOT,
                serial_number=format(root_certificate.serial_number, "X"),
                valid_from=root_certificate.not_valid_before_utc,
                valid_until=root_certificate.not_valid_after_utc,
                is_active=True,
            )
            root_authority.certificate_file.save(
                "chain-root.pem",
                ContentFile(root_certificate.public_bytes(serialization.Encoding.PEM)),
                save=False,
            )
            root_authority.save()

            subordinate_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            subordinate_subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "Chain Subordinate"),
            ])
            subordinate_certificate = (
                x509.CertificateBuilder()
                .subject_name(subordinate_subject)
                .issuer_name(root_certificate.subject)
                .public_key(subordinate_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=300))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=False,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    True,
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(
                        subordinate_key.public_key()
                    ),
                    False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        root_certificate.public_key()
                    ),
                    False,
                )
                .sign(root_private_key, hashes.SHA256())
            )
            subordinate_authority = CertificateAuthority(
                name="Chain Subordinate",
                subject=subordinate_certificate.subject.rfc4514_string(),
                ca_type=CertificateAuthority.Type.SUBORDINATE,
                parent=root_authority,
                serial_number=format(
                    subordinate_certificate.serial_number,
                    "X",
                ),
                valid_from=subordinate_certificate.not_valid_before_utc,
                valid_until=subordinate_certificate.not_valid_after_utc,
                is_active=True,
            )
            subordinate_authority.certificate_file.save(
                "chain-subordinate.pem",
                ContentFile(
                    subordinate_certificate.public_bytes(
                        serialization.Encoding.PEM
                    )
                ),
                save=False,
            )
            subordinate_authority.save()
            subordinate_key_path = get_subordinate_ca_private_key_path(
                subordinate_authority.serial_number
            )
            subordinate_key_path.parent.mkdir(parents=True, exist_ok=True)
            subordinate_key_path.write_bytes(
                subordinate_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(
                        subordinate_password.encode()
                    ),
                )
            )

            end_entity_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
            end_entity_subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "chain.example.test"),
            ])
            end_entity_certificate = (
                x509.CertificateBuilder()
                .subject_name(end_entity_subject)
                .issuer_name(subordinate_certificate.subject)
                .public_key(end_entity_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=90))
                .add_extension(
                    x509.BasicConstraints(ca=False, path_length=None),
                    True,
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    True,
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(
                        end_entity_key.public_key()
                    ),
                    False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        subordinate_certificate.public_key()
                    ),
                    False,
                )
                .sign(subordinate_key, hashes.SHA256())
            )
        return (
            root_authority,
            root_certificate,
            root_password,
            subordinate_authority,
            subordinate_certificate,
            subordinate_password,
            end_entity_certificate,
        )

    def _create_issued_certificate(self, certificate, authority):
        from cryptography.hazmat.primitives import serialization
        from django.core.files.base import ContentFile

        request = CertificateRequest.objects.create(
            applicant=self.admin,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file=SimpleUploadedFile("test.csr", b"test"),
            subject=certificate.subject.rfc4514_string(),
            status=CertificateRequest.Status.APPROVED,
        )
        row = Certificate.objects.create(
            applicant=self.admin,
            request=request,
            authority=authority,
            serial_number=format(certificate.serial_number, "X"),
            subject=certificate.subject.rfc4514_string(),
            issuer=certificate.issuer.rfc4514_string(),
            issued_at=certificate.not_valid_before_utc,
            expiry_date=certificate.not_valid_after_utc,
        )
        row.certificate_file.save(
            f"chain-{row.serial_number}.pem",
            ContentFile(
                certificate.public_bytes(serialization.Encoding.PEM)
            ),
            save=True,
        )
        return row

    def test_complete_root_subordinate_end_entity_chain_and_untrusted_root(self):
        from .services.chain_verification_service import verify_certificate_chain

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                chain = self._create_chain(Path(temp_dir))
                root, _, _, subordinate, _, _, end_entity = chain

                result = verify_certificate_chain(
                    end_entity,
                    [root, subordinate],
                )
                self.assertTrue(result["overall_valid"], result["errors"])
                self.assertEqual(
                    [item["label"] for item in result["chain"]],
                    ["End Entity", "Subordinate CA", "Trusted Root CA"],
                )
                self.assertEqual(
                    result["chain"][0]["revocation_status"],
                    "UNKNOWN",
                )

                untrusted = verify_certificate_chain(
                    end_entity,
                    [subordinate],
                )
                self.assertFalse(untrusted["overall_valid"])
                self.assertFalse(untrusted["chain_complete"])

    def test_expiry_and_ca_path_length_constraints_are_enforced(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from django.core.files.base import ContentFile
        from .services.chain_verification_service import verify_certificate_chain

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                (
                    root,
                    _root_certificate,
                    _root_password,
                    subordinate,
                    subordinate_certificate,
                    subordinate_password,
                    end_entity,
                ) = self._create_chain(Path(temp_dir))
                now = timezone.now()
                subordinate_key_path = (
                    Path(temp_dir)
                    / "ca_secrets"
                    / "subordinate_ca_keys"
                    / f"subordinate_ca_{subordinate.serial_number}.key.pem"
                )
                subordinate_key = serialization.load_pem_private_key(
                    subordinate_key_path.read_bytes(),
                    subordinate_password.encode(),
                )
                expired = (
                    x509.CertificateBuilder()
                    .subject_name(end_entity.subject)
                    .issuer_name(subordinate_certificate.subject)
                    .public_key(end_entity.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=3))
                    .not_valid_after(now - timedelta(days=1))
                    .add_extension(
                        x509.BasicConstraints(ca=False, path_length=None),
                        True,
                    )
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=False,
                            crl_sign=False,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        True,
                    )
                    .sign(subordinate_key, hashes.SHA256())
                )
                expired_result = verify_certificate_chain(
                    expired,
                    [root, subordinate],
                )
                self.assertFalse(expired_result["overall_valid"])
                self.assertFalse(
                    expired_result["chain"][0]["currently_valid"]
                )
                rogue_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                invalid_signature = (
                    x509.CertificateBuilder()
                    .subject_name(end_entity.subject)
                    .issuer_name(subordinate_certificate.subject)
                    .public_key(rogue_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1))
                    .not_valid_after(now + timedelta(days=30))
                    .add_extension(
                        x509.BasicConstraints(ca=False, path_length=None),
                        True,
                    )
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=False,
                            crl_sign=False,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        True,
                    )
                    .sign(rogue_key, hashes.SHA256())
                )
                invalid_result = verify_certificate_chain(
                    invalid_signature,
                    [root, subordinate],
                )
                self.assertFalse(invalid_result["overall_valid"])
                self.assertFalse(invalid_result["chain"][0]["signature_valid"])
                self.assertTrue(invalid_result["chain"])

                nested_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                nested_subject = x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, "Nested CA"),
                ])
                nested_certificate = (
                    x509.CertificateBuilder()
                    .subject_name(nested_subject)
                    .issuer_name(subordinate_certificate.subject)
                    .public_key(nested_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1))
                    .not_valid_after(now + timedelta(days=200))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=False,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=True,
                            crl_sign=True,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        True,
                    )
                    .add_extension(
                        x509.SubjectKeyIdentifier.from_public_key(
                            nested_key.public_key()
                        ),
                        False,
                    )
                    .add_extension(
                        x509.AuthorityKeyIdentifier.from_issuer_public_key(
                            subordinate_certificate.public_key()
                        ),
                        False,
                    )
                    .sign(subordinate_key, hashes.SHA256())
                )
                nested_authority = CertificateAuthority(
                    name="Nested CA",
                    subject=nested_certificate.subject.rfc4514_string(),
                    ca_type=CertificateAuthority.Type.SUBORDINATE,
                    parent=subordinate,
                    serial_number=format(nested_certificate.serial_number, "X"),
                    valid_from=nested_certificate.not_valid_before_utc,
                    valid_until=nested_certificate.not_valid_after_utc,
                    is_active=True,
                )
                nested_authority.certificate_file.save(
                    "nested-ca.pem",
                    ContentFile(
                        nested_certificate.public_bytes(
                            serialization.Encoding.PEM
                        )
                    ),
                    save=False,
                )
                nested_authority.save()
                nested_end_entity = (
                    x509.CertificateBuilder()
                    .subject_name(end_entity.subject)
                    .issuer_name(nested_certificate.subject)
                    .public_key(end_entity.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1))
                    .not_valid_after(now + timedelta(days=30))
                    .add_extension(
                        x509.BasicConstraints(ca=False, path_length=None),
                        True,
                    )
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=False,
                            crl_sign=False,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        True,
                    )
                    .sign(nested_key, hashes.SHA256())
                )
                path_result = verify_certificate_chain(
                    nested_end_entity,
                    [root, subordinate, nested_authority],
                )
                self.assertFalse(path_result["overall_valid"])
                self.assertTrue(
                    any("path-length" in error for error in path_result["errors"])
                )

    def test_revoked_subordinate_is_rejected_and_crls_are_issuer_scoped(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from .services.chain_verification_service import verify_certificate_chain
        from .services.revocation_service import (
            generate_signed_crl,
            verify_crl,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                (
                    root,
                    root_certificate,
                    root_password,
                    subordinate,
                    subordinate_certificate,
                    subordinate_password,
                    end_entity,
                ) = self._create_chain(Path(temp_dir))
                actor = self.admin
                revoked = RevocationRecord.objects.create(
                    revoked_authority=subordinate,
                    reason="ca_compromise",
                    revoked_by=actor,
                )
                with patch.dict(
                    os.environ,
                    {
                        "X509_CA_PRIVATE_KEY_PATH": str(
                            Path(temp_dir)
                            / "ca_secrets"
                            / "root_ca_key.pem"
                        ),
                        "X509_CA_CERTIFICATE_PATH": str(
                            Path(temp_dir)
                            / "ca_secrets"
                            / "root_ca_certificate.pem"
                        ),
                    },
                    clear=True,
                ):
                    crl = generate_signed_crl(
                        root,
                        root_certificate,
                        root_password,
                        [revoked],
                        1,
                    )
                self.assertEqual(crl.issuer, root_certificate.subject)
                self.assertTrue(verify_crl(crl, root_certificate)[0])
                self.assertFalse(verify_crl(crl, subordinate_certificate)[0])
                self.assertIsNotNone(
                    crl.get_revoked_certificate_by_serial_number(
                        subordinate_certificate.serial_number
                    )
                )
                root_key = serialization.load_pem_private_key(
                    (
                        Path(temp_dir)
                        / "ca_secrets"
                        / "root_ca_key.pem"
                    ).read_bytes(),
                    root_password.encode(),
                )
                now = timezone.now()
                expired_crl = (
                    x509.CertificateRevocationListBuilder()
                    .issuer_name(root_certificate.subject)
                    .last_update(now - timedelta(days=3))
                    .next_update(now - timedelta(days=2))
                    .sign(root_key, hashes.SHA256())
                )
                self.assertFalse(verify_crl(expired_crl, root_certificate)[0])

                from django.core.files.base import ContentFile

                crl_record = CRLRecord(
                    authority=root,
                    crl_number=1,
                    generated_at=now,
                    next_update=crl.next_update_utc,
                    generated_by=actor,
                )
                crl_record.crl_file.save(
                    "root-chain-crl.pem",
                    ContentFile(crl.public_bytes(serialization.Encoding.PEM)),
                    save=True,
                )
                revoked.delete()

                result = verify_certificate_chain(
                    end_entity,
                    [root, subordinate],
                )
                self.assertFalse(result["overall_valid"])
                self.assertTrue(result["chain_complete"])
                self.assertEqual(
                    result["chain"][1]["revocation_status"],
                    "REVOKED",
                )

                self.assertTrue(subordinate_password)

    def test_ocsp_returns_good_revoked_and_unknown_for_issuer_serials(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509 import ocsp
        from .services.revocation_service import build_ocsp_response
        from .services.storage import get_subordinate_ca_private_key_path

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                chain = self._create_chain(Path(temp_dir))
                root, _, _, subordinate, subordinate_cert, _, ee = chain
                ee_good_row = self._create_issued_certificate(ee, subordinate)
                ee_good = (
                    ocsp.OCSPRequestBuilder()
                    .add_certificate(ee, subordinate_cert, hashes.SHA1())
                    .build()
                )
                with (
                    patch.dict(
                        os.environ,
                        {
                            "X509_CA_PRIVATE_KEY_PATH": str(
                                Path(temp_dir)
                                / "ca_secrets"
                                / "root_ca_key.pem"
                            ),
                            "X509_CA_CERTIFICATE_PATH": str(
                                Path(temp_dir)
                                / "ca_secrets"
                                / "root_ca_certificate.pem"
                            ),
                        },
                        clear=True,
                    ),
                    override_settings(
                        X509_OCSP_CA_KEY_PASSWORDS={
                            subordinate.serial_number: "sub-chain-password"
                        }
                    ),
                ):
                    response = build_ocsp_response(
                        ee_good.public_bytes(serialization.Encoding.DER),
                        [root, subordinate],
                    )
                    self.assertEqual(
                        response.certificate_status,
                        ocsp.OCSPCertStatus.GOOD,
                    )
                    subordinate_certificate_public_key = (
                        subordinate_cert.public_key()
                    )
                    subordinate_certificate_public_key.verify(
                        response.signature,
                        response.tbs_response_bytes,
                        padding.PKCS1v15(),
                        response.signature_hash_algorithm,
                    )

                    RevocationRecord.objects.create(
                        certificate=ee_good_row,
                        reason="key_compromise",
                        revoked_by=self.admin,
                    )
                    ee_revoked_response = build_ocsp_response(
                        ee_good.public_bytes(serialization.Encoding.DER),
                        [root, subordinate],
                    )
                    self.assertEqual(
                        ee_revoked_response.certificate_status,
                        ocsp.OCSPCertStatus.REVOKED,
                    )

                    unknown_key = rsa.generate_private_key(
                        public_exponent=65537,
                        key_size=2048,
                    )
                    unknown = (
                        x509.CertificateBuilder()
                        .subject_name(ee.subject)
                        .issuer_name(subordinate_cert.subject)
                        .public_key(unknown_key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(ee.not_valid_before_utc)
                        .not_valid_after(ee.not_valid_after_utc)
                        .add_extension(
                            x509.BasicConstraints(ca=False, path_length=None),
                            True,
                        )
                        .sign(
                            serialization.load_pem_private_key(
                                get_subordinate_ca_private_key_path(
                                    subordinate.serial_number
                                ).read_bytes(),
                                b"sub-chain-password",
                            ),
                            hashes.SHA256(),
                        )
                    )
                    unknown_request = (
                        ocsp.OCSPRequestBuilder()
                        .add_certificate(
                            unknown,
                            subordinate_cert,
                            hashes.SHA1(),
                        )
                        .build()
                    )
                    unknown_response = build_ocsp_response(
                        unknown_request.public_bytes(serialization.Encoding.DER),
                        [root, subordinate],
                    )
                    self.assertEqual(
                        unknown_response.certificate_status,
                        ocsp.OCSPCertStatus.UNKNOWN,
                    )

    def test_verification_view_renders_chain_and_ocsp_status(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509 import ocsp
        from .services.storage import get_subordinate_ca_private_key_path

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                chain = self._create_chain(Path(temp_dir))
                root, _, _, subordinate, subordinate_certificate, _, end_entity = chain
                self.client.force_login(self.admin)
                response = self.client.post(
                    reverse("verification"),
                    {
                        "certificate_file": SimpleUploadedFile(
                            "end-entity.pem",
                            end_entity.public_bytes(
                                serialization.Encoding.PEM
                            ),
                        )
                    },
                )
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.context["verification_result"]["overall_valid"])
                self.assertContains(response, "Certificate Chain")
                self.assertContains(response, "Trusted Root CA")
                self.assertContains(response, "UNKNOWN")
                verification_event = AuditLog.objects.get(
                    action="CERTIFICATE_VERIFICATION_SUCCEEDED"
                )
                self.assertEqual(
                    verification_event.resource_type,
                    "Certificate",
                )
                self.assertEqual(
                    verification_event.resource_identifier,
                    format(end_entity.serial_number, "X"),
                )
                self.assertEqual(
                    self.client.get(reverse("ocsp-responder")).status_code,
                    405,
                )
                ocsp_request = (
                    ocsp.OCSPRequestBuilder()
                    .add_certificate(
                        end_entity,
                        subordinate_certificate,
                        hashes.SHA1(),
                    )
                    .build()
                )
                with (
                    patch.dict(
                        os.environ,
                        {
                            "X509_CA_PRIVATE_KEY_PATH": str(
                                Path(temp_dir)
                                / "ca_secrets"
                                / "root_ca_key.pem"
                            ),
                            "X509_CA_CERTIFICATE_PATH": str(
                                Path(temp_dir)
                                / "ca_secrets"
                                / "root_ca_certificate.pem"
                            ),
                        },
                        clear=True,
                    ),
                    override_settings(
                        X509_OCSP_CA_KEY_PASSWORDS={
                            subordinate.serial_number: "sub-chain-password"
                        }
                    ),
                ):
                    ocsp_response = self.client.post(
                        reverse("ocsp-responder"),
                        data=ocsp_request.public_bytes(
                            serialization.Encoding.DER
                        ),
                        content_type="application/ocsp-request",
                    )
                self.assertEqual(ocsp_response.status_code, 200)
                self.assertEqual(
                    ocsp_response["Content-Type"],
                    "application/ocsp-response",
                )
                decoded_response = ocsp.load_der_ocsp_response(
                    ocsp_response.content
                )
                self.assertEqual(
                    decoded_response.certificate_status,
                    ocsp.OCSPCertStatus.UNKNOWN,
                )

    def test_management_generates_issuer_specific_crls_and_revokes_subordinate(self):
        from cryptography import x509
        from .services.revocation_service import verify_crl

        with tempfile.TemporaryDirectory() as temp_dir:
            with override_settings(MEDIA_ROOT=Path(temp_dir) / "media"):
                (
                    root,
                    root_certificate,
                    root_password,
                    subordinate,
                    subordinate_certificate,
                    subordinate_password,
                    end_entity,
                ) = self._create_chain(Path(temp_dir))
                self.client.force_login(self.admin)
                env = {
                    "X509_CA_PRIVATE_KEY_PATH": str(
                        Path(temp_dir) / "ca_secrets" / "root_ca_key.pem"
                    ),
                    "X509_CA_CERTIFICATE_PATH": str(
                        Path(temp_dir)
                        / "ca_secrets"
                        / "root_ca_certificate.pem"
                    ),
                }
                with patch.dict(os.environ, env, clear=True):
                    subordinate_crl_response = self.client.post(
                        reverse("revocation-crl"),
                        {
                            "action": "generate_crl",
                            "authority": subordinate.pk,
                            "ca_password": subordinate_password,
                        },
                    )
                    self.assertEqual(subordinate_crl_response.status_code, 200)
                    subordinate_crl_record = CRLRecord.objects.get(
                        authority=subordinate
                    )
                    with subordinate_crl_record.crl_file.open("rb") as crl_file:
                        subordinate_crl = x509.load_pem_x509_crl(
                            crl_file.read()
                        )
                    self.assertEqual(
                        subordinate_crl.issuer,
                        subordinate_certificate.subject,
                    )
                    self.assertTrue(
                        verify_crl(subordinate_crl, subordinate_certificate)[0]
                    )

                    self.client.post(
                        reverse("revocation-crl"),
                        {
                            "action": "revoke",
                            "revoked_authority": subordinate.pk,
                            "reason": "ca_compromise",
                            "ca_password": root_password,
                        },
                    )
                    subordinate.refresh_from_db()
                    self.assertFalse(subordinate.is_active)
                    self.assertTrue(
                        RevocationRecord.objects.filter(
                            revoked_authority=subordinate
                        ).exists()
                    )

                    root_crl_response = self.client.post(
                        reverse("revocation-crl"),
                        {
                            "action": "generate_crl",
                            "authority": root.pk,
                            "ca_password": root_password,
                        },
                    )
                    self.assertEqual(root_crl_response.status_code, 200)
                    root_crl_record = CRLRecord.objects.get(authority=root)
                    with root_crl_record.crl_file.open("rb") as crl_file:
                        root_crl = x509.load_pem_x509_crl(crl_file.read())
                    self.assertEqual(root_crl.issuer, root_certificate.subject)
                    self.assertTrue(verify_crl(root_crl, root_certificate)[0])
                    self.assertIsNotNone(
                        root_crl.get_revoked_certificate_by_serial_number(
                            subordinate_certificate.serial_number
                        )
                    )

    def test_security_assessment_uses_evidence_and_never_includes_secrets(self):
        from .services.security_assessment import run_security_assessment

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                chain = self._create_chain(temp_path)
                root, _, _, subordinate, _, _, _ = chain
                env = {
                    "X509_CA_PRIVATE_KEY_PATH": str(
                        temp_path / "ca_secrets" / "root_ca_key.pem"
                    ),
                    "X509_CA_CERTIFICATE_PATH": str(
                        temp_path / "ca_secrets" / "root_ca_certificate.pem"
                    ),
                    "X509_AUDIT_HMAC_KEY_PATH": str(
                        temp_path / "protected" / "audit-integrity.key"
                    ),
                }
                with patch.dict(os.environ, env, clear=True):
                    findings = run_security_assessment()

                self.assertTrue(findings)
                for finding in findings:
                    self.assertIn(
                        finding["severity"],
                        {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"},
                    )
                    self.assertTrue(finding["rule_id"])
                    self.assertTrue(finding["evidence"])
                    self.assertTrue(finding["recommendation"])
                rule_ids = {finding["rule_id"] for finding in findings}
                self.assertIn("revocation.crl_missing", rule_ids)
                self.assertIn("revocation.ocsp_signing_unconfigured", rule_ids)
                self.assertNotIn("rbac.route_policy_mismatch", rule_ids)
                self.assertNotIn("rbac.expected_route_missing", rule_ids)
                serialized = repr(findings)
                self.assertNotIn("root-chain-password", serialized)
                self.assertNotIn("sub-chain-password", serialized)
                self.assertNotIn("PRIVATE KEY-----", serialized)
                self.assertNotIn(str(temp_path), serialized)

                subordinate_key = (
                    temp_path
                    / "ca_secrets"
                    / "subordinate_ca_keys"
                    / f"subordinate_ca_{subordinate.serial_number}.key.pem"
                )
                subordinate_key.write_bytes(b"unencrypted private key material")
                with patch.dict(os.environ, env, clear=True):
                    findings = run_security_assessment()
                unencrypted_key_finding = next(
                    item
                    for item in findings
                    if item["rule_id"] == "key.encryption_not_detected"
                    and item["target_id"] == subordinate.pk
                )
                self.assertTrue(unencrypted_key_finding["confirmed"])
                self.assertNotIn(
                    "unencrypted private key material",
                    repr(unencrypted_key_finding),
                )

    def test_security_assessment_handles_corrupt_ca_certificate_safely(self):
        from django.core.files.base import ContentFile
        from .services.security_assessment import run_security_assessment

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                chain = self._create_chain(temp_path)
                root = chain[0]
                root.certificate_file.save(
                    "corrupt-root.pem",
                    ContentFile(b"not an X.509 certificate"),
                    save=True,
                )
                with patch.dict(
                    os.environ,
                    {
                        "X509_CA_PRIVATE_KEY_PATH": str(
                            temp_path / "ca_secrets" / "root_ca_key.pem"
                        ),
                        "X509_CA_CERTIFICATE_PATH": str(
                            temp_path
                            / "ca_secrets"
                            / "root_ca_certificate.pem"
                        ),
                        "X509_AUDIT_HMAC_KEY_PATH": str(
                            temp_path / "protected" / "audit-integrity.key"
                        ),
                    },
                    clear=True,
                ):
                    findings = run_security_assessment()
                self.assertIn(
                    "ca.certificate_unavailable",
                    {finding["rule_id"] for finding in findings},
                )

    def test_security_assessment_reports_untrusted_revoked_and_suspended_certificates(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from .models import CertificateSuspension
        from .services.security_assessment import run_security_assessment

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                chain = self._create_chain(temp_path)
                root, _, _, subordinate, subordinate_certificate, _, end_entity = chain
                env = {
                    "X509_CA_PRIVATE_KEY_PATH": str(
                        temp_path / "ca_secrets" / "root_ca_key.pem"
                    ),
                    "X509_CA_CERTIFICATE_PATH": str(
                        temp_path / "ca_secrets" / "root_ca_certificate.pem"
                    ),
                    "X509_AUDIT_HMAC_KEY_PATH": str(
                        temp_path / "protected" / "audit-integrity.key"
                    ),
                }
                with patch.dict(os.environ, env, clear=True):
                    subordinate_key = serialization.load_pem_private_key(
                        (
                            temp_path
                            / "ca_secrets"
                            / "subordinate_ca_keys"
                            / f"subordinate_ca_{subordinate.serial_number}.key.pem"
                        ).read_bytes(),
                        b"sub-chain-password",
                    )

                    def issue_test_certificate():
                        return (
                            x509.CertificateBuilder()
                            .subject_name(end_entity.subject)
                            .issuer_name(subordinate_certificate.subject)
                            .public_key(end_entity.public_key())
                            .serial_number(x509.random_serial_number())
                            .not_valid_before(
                                timezone.now() - timedelta(minutes=1)
                            )
                            .not_valid_after(
                                timezone.now() + timedelta(days=30)
                            )
                            .add_extension(
                                x509.BasicConstraints(
                                    ca=False,
                                    path_length=None,
                                ),
                                True,
                            )
                            .add_extension(
                                x509.KeyUsage(
                                    digital_signature=True,
                                    content_commitment=False,
                                    key_encipherment=False,
                                    data_encipherment=False,
                                    key_agreement=False,
                                    key_cert_sign=False,
                                    crl_sign=False,
                                    encipher_only=False,
                                    decipher_only=False,
                                ),
                                True,
                            )
                            .sign(subordinate_key, hashes.SHA256())
                        )

                    suspended_row = self._create_issued_certificate(
                        issue_test_certificate(),
                        subordinate,
                    )
                    suspended_row.status = Certificate.Status.SUSPENDED
                    suspended_row.save(update_fields=["status"])
                    CertificateSuspension.objects.create(
                        certificate=suspended_row,
                        suspended_by=self.admin,
                    )

                    revoked_row = self._create_issued_certificate(
                        issue_test_certificate(),
                        subordinate,
                    )
                    revoked_row.status = Certificate.Status.REVOKED
                    revoked_row.save(update_fields=["status"])
                    RevocationRecord.objects.create(
                        certificate=revoked_row,
                        reason="key_compromise",
                        revoked_by=self.admin,
                    )

                rogue_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                rogue_cert = (
                    x509.CertificateBuilder()
                    .subject_name(x509.Name([
                        x509.NameAttribute(NameOID.COMMON_NAME, "untrusted.test"),
                    ]))
                    .issuer_name(x509.Name([
                        x509.NameAttribute(NameOID.COMMON_NAME, "Unknown CA"),
                    ]))
                    .public_key(rogue_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(timezone.now() - timedelta(minutes=1))
                    .not_valid_after(timezone.now() + timedelta(days=30))
                    .add_extension(
                        x509.BasicConstraints(ca=False, path_length=None),
                        True,
                    )
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=False,
                            crl_sign=False,
                            encipher_only=False,
                            decipher_only=False,
                        ),
                        True,
                    )
                    .sign(rogue_key, hashes.SHA256())
                )
                untrusted_row = self._create_issued_certificate(
                    rogue_cert,
                    subordinate,
                )
                with patch.dict(os.environ, env, clear=True):
                    findings = run_security_assessment()
                by_target = {
                    (finding["rule_id"], finding["target_id"])
                    for finding in findings
                }
                self.assertIn(
                    ("certificate.suspended", suspended_row.pk),
                    by_target,
                )
                self.assertIn(
                    ("certificate.revoked", revoked_row.pk),
                    by_target,
                )
                self.assertIn(
                    ("chain.incomplete_or_untrusted", untrusted_row.pk),
                    by_target,
                )

    def test_security_assessment_history_is_admin_only_and_persisted(self):
        from .models import SecurityAssessment

        applicant = _create_user_with_role(
            "security-assessment-applicant",
            UserProfile.Role.APPLICANT,
        )
        evaluator = _create_user_with_role(
            "security-assessment-evaluator",
            UserProfile.Role.EVALUATOR,
        )
        url = reverse("security-assessment")
        for user in (applicant, evaluator):
            self.client.force_login(user)
            self.assertEqual(self.client.get(url).status_code, 403)
            self.assertEqual(self.client.post(url).status_code, 403)
            nav_response = self.client.get(reverse("dashboard"))
            self.assertNotContains(nav_response, url)

        self.client.force_login(self.admin)
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.dict(
                os.environ,
                {
                    "X509_AUDIT_HMAC_KEY_PATH": str(
                        Path(temp_dir) / "protected" / "audit-integrity.key"
                    )
                },
                clear=True,
            ):
                response = self.client.post(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(SecurityAssessment.objects.count(), 1)
        assessment = SecurityAssessment.objects.get()
        self.assertEqual(assessment.initiated_by, self.admin)
        self.assertIsInstance(assessment.findings, list)
        self.assertContains(response, "Assessment Findings")
        self.assertContains(response, "Assessment History")


class SecurityOperationsTests(TestCase):
    def test_anonymous_rbac_attempt_is_logged_before_login_redirect(self):
        response = self.client.get(reverse("ca-management"))

        self.assertEqual(response.status_code, 302)
        event = AuditLog.objects.get(action="RBAC_ACCESS_DENIED")
        self.assertIsNone(event.user)
        self.assertEqual(event.actor_label, "Anonymous")
        self.assertEqual(event.resource_identifier, "ca-management")
        self.assertEqual(event.severity, AuditLog.Severity.MEDIUM)

    def test_authentication_events_record_success_failure_and_redact_passwords(self):
        user = _create_user_with_role(
            "security-events-user",
            UserProfile.Role.APPLICANT,
            password="StrongAuthenticationPassword42!",
        )

        success = self.client.post(
            reverse("login"),
            {
                "username": user.username,
                "password": "StrongAuthenticationPassword42!",
            },
        )
        self.assertEqual(success.status_code, 302)
        self.assertEqual(
            AuditLog.objects.filter(action="AUTHENTICATION_SUCCESS").count(),
            1,
        )

        logout_response = self.client.post(reverse("logout"))
        self.assertEqual(logout_response.status_code, 302)
        self.assertEqual(
            AuditLog.objects.filter(action="AUTHENTICATION_LOGOUT").count(),
            1,
        )
        self.client.post(
            reverse("login"),
            {
                "username": user.username,
                "password": "WrongAuthenticationPassword99!",
            },
        )
        failure = AuditLog.objects.get(action="AUTHENTICATION_FAILURE")
        self.assertEqual(failure.actor_label, user.username)
        self.assertEqual(failure.severity, AuditLog.Severity.MEDIUM)
        self.assertNotIn("WrongAuthenticationPassword99!", failure.description)
        self.assertNotIn("WrongAuthenticationPassword99!", failure.actor_label)

    def test_repeated_login_failures_are_classified_as_suspicious(self):
        for _ in range(5):
            self.client.post(
                reverse("login"),
                {
                    "username": "repeated-login-target",
                    "password": "incorrect-password",
                },
            )

        failures = AuditLog.objects.filter(
            actor_label="repeated-login-target",
        )
        self.assertEqual(failures.count(), 5)
        suspicious = failures.filter(
            action="SUSPICIOUS_AUTHENTICATION_ACTIVITY"
        )
        self.assertEqual(suspicious.count(), 1)
        self.assertEqual(
            suspicious.get().severity,
            AuditLog.Severity.HIGH,
        )

    def test_rbac_denial_is_a_single_high_severity_audit_event(self):
        applicant = _create_user_with_role(
            "security-events-applicant",
            UserProfile.Role.APPLICANT,
        )
        self.client.force_login(applicant)

        response = self.client.get(reverse("ca-management"))

        self.assertEqual(response.status_code, 403)
        denial = AuditLog.objects.get(action="RBAC_ACCESS_DENIED")
        self.assertEqual(denial.user, applicant)
        self.assertEqual(denial.result, AuditLog.Result.FAILURE)
        self.assertEqual(denial.severity, AuditLog.Severity.HIGH)
        self.assertEqual(denial.resource_type, "Endpoint")
        self.assertEqual(denial.resource_identifier, "ca-management")

    def test_ocsp_and_crl_failures_are_recorded_without_request_payloads(self):
        admin = _create_user_with_role(
            "security-events-revocation-admin",
            UserProfile.Role.ADMIN,
        )
        self.client.force_login(admin)
        from .services.revocation_service import RevocationError

        with self.assertLogs("certificates.views", level="ERROR"):
            with patch(
                "certificates.views.build_ocsp_response",
                side_effect=RevocationError("signing unavailable"),
            ):
                ocsp_response = self.client.post(
                    reverse("ocsp-responder"),
                    data=b"private-ocsp-request-body",
                    content_type="application/ocsp-request",
                )
        self.assertEqual(ocsp_response.status_code, 503)
        ocsp_event = AuditLog.objects.get(action="OCSP_RESPONSE_FAILED")
        self.assertEqual(ocsp_event.severity, AuditLog.Severity.HIGH)
        self.assertNotIn("private-ocsp-request-body", ocsp_event.description)

        with patch(
            "certificates.views.verify_certificate_chain",
            return_value={
                "overall_valid": False,
                "chain": [{"revocation_status": "INVALID"}],
            },
        ) as verify_chain, patch(
            "certificates.views.x509.load_pem_x509_certificate",
            return_value=SimpleNamespace(serial_number=123),
        ):
            verify_response = self.client.post(
                reverse("verification"),
                {
                    "certificate_file": SimpleUploadedFile(
                        "untrusted.pem",
                        b"certificate data",
                    )
                },
            )
        self.assertEqual(verify_response.status_code, 200)
        self.assertTrue(
            verify_response.context["verification_form"].is_valid(),
            str(verify_response.context["verification_form"].errors),
        )
        self.assertTrue(verify_chain.called)
        self.assertIsNotNone(verify_response.context["verification_result"])
        self.assertEqual(
            AuditLog.objects.filter(action="CRL_VERIFICATION_FAILED").count(),
            1,
        )
        self.assertEqual(
            AuditLog.objects.filter(
                action="CERTIFICATE_VERIFICATION_FAILED"
            ).count(),
            1,
        )

    def test_audit_dashboard_filters_events_and_surfaces_critical_alerts(self):
        evaluator = _create_user_with_role(
            "security-events-evaluator",
            UserProfile.Role.EVALUATOR,
        )
        AuditLog.objects.create(
            action="Critical CA integrity event",
            description="CA certificate validation failed.",
            severity=AuditLog.Severity.CRITICAL,
            resource_type="CA",
            resource_identifier="A123",
            result=AuditLog.Result.FAILURE,
        )
        AuditLog.objects.create(
            action="Routine certificate event",
            description="A certificate was inspected.",
            severity=AuditLog.Severity.INFO,
            resource_type="Certificate",
            resource_identifier="B456",
        )
        self.client.force_login(evaluator)

        response = self.client.get(
            reverse("audit-logs"),
            {"severity": "CRITICAL", "resource": "A123"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["audit_total"], 1)
        self.assertEqual(response.context["critical_alert_count"], 1)
        self.assertContains(response, "Critical CA integrity event")
        self.assertContains(response, "critical security event")
        self.assertNotContains(response, "Routine certificate event")

        applicant = _create_user_with_role(
            "security-events-audit-applicant",
            UserProfile.Role.APPLICANT,
        )
        self.client.force_login(applicant)
        self.assertEqual(
            self.client.get(reverse("audit-logs")).status_code,
            403,
        )

    def test_audit_records_redact_secrets_and_hash_structured_metadata(self):
        from certificates.services.audit_integrity import verify_audit_chain
        from certificates.services.security_events import record_security_event

        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = Path(temp_dir) / "protected" / "audit.key"
            with patch.dict(
                os.environ,
                {"X509_AUDIT_HMAC_KEY_PATH": str(key_path)},
            ):
                with self.captureOnCommitCallbacks(execute=True):
                    legacy_event = AuditLog.objects.create(
                        action="Legacy audit event",
                        description="Pre-metadata event.",
                        metadata_version=0,
                    )
                    AuditLog.objects.filter(pk=legacy_event.pk).update(
                        metadata_version=1,
                        resource_type="",
                    )
                    event = record_security_event(
                        action="Sensitive operation",
                        description=(
                            "password=SensitivePassword123 "
                            "token:SensitiveToken456 "
                            "-----BEGIN PRIVATE KEY-----"
                            "SensitivePrivateKey"
                            "-----END PRIVATE KEY-----"
                        ),
                        resource_type="CA",
                        resource_identifier="CA-123",
                    )

                self.assertTrue(verify_audit_chain()[0])
                self.assertNotIn("SensitivePassword123", event.description)
                self.assertNotIn("SensitiveToken456", event.description)
                self.assertNotIn("SensitivePrivateKey", event.description)
                self.assertTrue(verify_audit_chain()[0])

                AuditLog.objects.filter(pk=event.pk).update(
                    resource_identifier="CA-CHANGED"
                )
                self.assertFalse(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=event.pk).update(
                    resource_identifier="CA-123"
                )
                self.assertTrue(verify_audit_chain()[0])

    def test_authentication_continues_when_event_storage_fails_and_reports_failure(self):
        user = _create_user_with_role(
            "security-events-storage-failure",
            UserProfile.Role.APPLICANT,
            password="StrongAuthenticationPassword42!",
        )
        with patch(
            "certificates.signals.record_security_event",
            side_effect=OSError("audit storage unavailable"),
        ):
            with self.assertLogs("certificates.signals", level="ERROR"):
                response = self.client.post(
                    reverse("login"),
                    {
                        "username": user.username,
                        "password": "StrongAuthenticationPassword42!",
                    },
                )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.wsgi_request.user.is_authenticated)


class ApplicationErrorAuditTests(TestCase):
    def test_unhandled_application_error_is_audited_without_exception_details(self):
        from django.test import RequestFactory
        from certificates.middleware import ApplicationErrorAuditMiddleware

        user = _create_user_with_role(
            "application-error-actor",
            UserProfile.Role.ADMIN,
        )
        request = RequestFactory().get("/test-sensitive-endpoint/")
        request.user = user
        request.resolver_match = SimpleNamespace(url_name="test-endpoint")
        middleware = ApplicationErrorAuditMiddleware(lambda current_request: None)

        with self.assertLogs("certificates.middleware", level="ERROR"):
            result = middleware.process_exception(
                request,
                RuntimeError("secret=must-not-be-recorded"),
            )

        event = AuditLog.objects.get(action="APPLICATION_ERROR")
        self.assertIsNone(result)
        self.assertEqual(event.user, user)
        self.assertEqual(event.resource_identifier, "test-endpoint")
        self.assertNotIn("must-not-be-recorded", event.description)

    def test_expected_not_found_responses_are_not_application_errors(self):
        from django.http import Http404
        from django.test import RequestFactory
        from certificates.middleware import ApplicationErrorAuditMiddleware

        request = RequestFactory().get("/missing/")
        middleware = ApplicationErrorAuditMiddleware(lambda current_request: None)

        self.assertIsNone(middleware.process_exception(request, Http404()))
        self.assertFalse(AuditLog.objects.filter(action="APPLICATION_ERROR").exists())


class AuditIntegrityTests(TestCase):
    def test_hash_chain_detects_record_modification_and_deletion(self):
        from certificates.services.audit_integrity import verify_audit_chain

        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = Path(temp_dir) / "protected" / "audit.key"
            with patch.dict(os.environ, {"X509_AUDIT_HMAC_KEY_PATH": str(key_path)}):
                with self.captureOnCommitCallbacks(execute=True):
                    first = AuditLog.objects.create(action="first", description="one")
                    second = AuditLog.objects.create(action="second", description="two")
                self.assertTrue(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=first.pk).update(description="modified")
                self.assertFalse(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=first.pk).update(description="one")
                self.assertTrue(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=second.pk).update(id=second.pk + 1000)
                self.assertFalse(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=second.pk + 1000).update(id=second.pk)
                self.assertTrue(verify_audit_chain()[0])
                AuditLog.objects.filter(pk=first.pk).delete()
                self.assertFalse(verify_audit_chain()[0])

    def test_root_key_rotation_retains_old_key_and_issues_new_version(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from certificates.services.certificate_service import issue_certificate
        from certificates.services.chain_verification_service import verify_certificate_chain

        admin = _create_user_with_role("audit-rotation-admin", UserProfile.Role.ADMIN)
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                lifecycle = LifecycleManagementTests()
                lifecycle.applicant = _create_user_with_role("rotation-applicant", UserProfile.Role.APPLICANT)
                lifecycle.staff_user = admin
                old_cert, env, old_ca_cert = lifecycle._create_real_ca_and_cert(temp_path)
                old_authority = old_cert.authority
                old_key_path = Path(env["X509_CA_PRIVATE_KEY_PATH"])
                self.client.force_login(admin)
                with patch.dict(os.environ, env, clear=True):
                    failed = self.client.post(
                        reverse("rotate-ca-key", args=[old_authority.pk]),
                        {"signer_password": "wrong-password", "new_key_password": "new-root-password-456"},
                    )
                    self.assertRedirects(failed, reverse("ca-management"))
                    old_authority.refresh_from_db()
                    self.assertTrue(old_authority.can_issue)
                    self.assertEqual(old_authority.rotated_versions.count(), 0)
                    response = self.client.post(
                        reverse("rotate-ca-key", args=[old_authority.pk]),
                        {"signer_password": "test-ca-password-123", "new_key_password": "new-root-password-456"},
                    )
                    self.assertRedirects(response, reverse("ca-management"))
                    old_authority.refresh_from_db()
                    self.assertTrue(
                        old_authority.rotated_versions.exists(),
                        f"Rotation message: {list(response.wsgi_request._messages)}; "
                        f"audit failures: {list(AuditLog.objects.filter(action='CA key rotation failed').values_list('description', flat=True))}",
                    )
                    new_authority = old_authority.rotated_versions.get()
                    self.assertFalse(old_authority.can_issue)
                    self.assertTrue(old_authority.certificate_file.storage.exists(old_authority.certificate_file.name))
                    self.assertTrue(old_key_path.exists())
                    new_key_path = Path(old_key_path.parent) / "root_ca_keys" / f"root_ca_{new_authority.serial_number}.key.pem"
                    self.assertTrue(new_key_path.exists())
                    app_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
                        x509.NameAttribute(NameOID.COMMON_NAME, "rotated.example"),
                    ])).sign(app_key, hashes.SHA256())
                    issued, staging = issue_certificate(csr, b"new-root-password-456", authority=new_authority)
                    Path(staging).unlink(missing_ok=True)
                    with new_authority.certificate_file.open("rb") as cert_file:
                        rotated_root_certificate = x509.load_pem_x509_certificate(cert_file.read())
                    with old_cert.certificate_file.open("rb") as cert_file:
                        historical_certificate = x509.load_pem_x509_certificate(cert_file.read())
                    self.assertEqual(issued.issuer, rotated_root_certificate.subject)
                    result = verify_certificate_chain(historical_certificate, [old_authority, new_authority])
                    self.assertTrue(result["overall_valid"])

    def test_subordinate_rotation_retains_historical_chain(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from certificates.services.certificate_service import issue_certificate
        from certificates.services.chain_verification_service import verify_certificate_chain
        from certificates.services.subordinate_ca_service import create_subordinate_ca, rotate_ca_key
        from certificates.services.storage import get_subordinate_ca_private_key_path

        admin = _create_user_with_role("sub-rotation-admin", UserProfile.Role.ADMIN)
        applicant = _create_user_with_role("sub-rotation-applicant", UserProfile.Role.APPLICANT)
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                lifecycle = LifecycleManagementTests()
                lifecycle.applicant = applicant
                lifecycle.staff_user = admin
                root_cert_model, env, _ = lifecycle._create_real_ca_and_cert(temp_path)
                root = root_cert_model.authority
                with patch.dict(os.environ, env, clear=True):
                    subordinate = create_subordinate_ca(
                        parent=root, name="Issuer Sub CA", common_name="Issuer Sub CA",
                        organization="Test Org", country="IN",
                        parent_password="test-ca-password-123",
                        subordinate_key_password="subordinate-password-123",
                    )
                    key_path = get_subordinate_ca_private_key_path(subordinate.serial_number)
                    app_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
                        x509.NameAttribute(NameOID.COMMON_NAME, "historical-sub.example"),
                    ])).sign(app_key, hashes.SHA256())
                    issued, staging = issue_certificate(csr, b"subordinate-password-123", authority=subordinate)
                    Path(staging).unlink(missing_ok=True)
                    before = verify_certificate_chain(issued, [root, subordinate])
                    self.assertTrue(before["overall_valid"])
                    rotated = rotate_ca_key(
                        subordinate, "test-ca-password-123", "rotated-sub-password-123", admin
                    )
                    subordinate.refresh_from_db()
                    self.assertFalse(subordinate.can_issue)
                    self.assertEqual(rotated.rotated_from_id, subordinate.pk)
                    self.assertTrue(key_path.exists())
                    after = verify_certificate_chain(issued, [root, subordinate, rotated])
                    self.assertTrue(after["overall_valid"])


class LifecycleManagementTests(TestCase):
    def setUp(self):
        self.applicant = _create_user_with_role(
            "lifecycle-user",
            UserProfile.Role.APPLICANT,
        )
        self.staff_user = _create_user_with_role(
            "lifecycle-admin",
            UserProfile.Role.ADMIN,
            is_staff=True,
        )

    def test_suspend_reactivate_are_admin_only_audited_and_revoked_stays_revoked(self):
        from cryptography import x509

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                certificate, env, _ = self._create_real_ca_and_cert(temp_path)
                self.client.force_login(self.applicant)
                self.assertEqual(self.client.post(reverse("suspend-certificate", args=[certificate.pk]), {"ca_password": "test-ca-password-123"}).status_code, 403)
                self.client.force_login(self.staff_user)
                with patch.dict(os.environ, env, clear=True):
                    failed = self.client.post(
                        reverse("suspend-certificate", args=[certificate.pk]),
                        {"ca_password": "wrong-password"},
                    )
                certificate.refresh_from_db()
                self.assertEqual(certificate.status, Certificate.Status.VALID)
                self.assertEqual(CRLRecord.objects.filter(authority=certificate.authority).count(), 0)
                with patch.dict(os.environ, env, clear=True):
                    self.assertEqual(self.client.post(reverse("suspend-certificate", args=[certificate.pk]), {"ca_password": "test-ca-password-123"}).status_code, 302)
                certificate.refresh_from_db()
                self.assertEqual(certificate.status, Certificate.Status.SUSPENDED)
                self.assertEqual(CRLRecord.objects.filter(authority=certificate.authority).count(), 1)
                with certificate.authority.crl_records.latest("pk").crl_file.open("rb") as crl_file:
                    crl = x509.load_pem_x509_crl(crl_file.read())
                hold = crl.get_revoked_certificate_by_serial_number(int(certificate.serial_number, 16))
                self.assertEqual(hold.extensions.get_extension_for_class(x509.CRLReason).value.reason, x509.ReasonFlags.certificate_hold)
                from certificates.services.revocation_service import check_certificate_revocation
                with certificate.certificate_file.open("rb") as cert_file:
                    parsed_certificate = x509.load_pem_x509_certificate(cert_file.read())
                with certificate.authority.certificate_file.open("rb") as ca_file:
                    parsed_authority = x509.load_pem_x509_certificate(ca_file.read())
                self.assertEqual(check_certificate_revocation(parsed_certificate, certificate.authority, parsed_authority)["status"], "SUSPENDED")
                from certificates.services.chain_verification_service import verify_certificate_chain
                self.assertFalse(verify_certificate_chain(parsed_certificate, [certificate.authority])["overall_valid"])
                with patch.dict(os.environ, env, clear=True):
                    self.assertEqual(self.client.post(reverse("reactivate-certificate", args=[certificate.pk]), {"ca_password": "test-ca-password-123"}).status_code, 302)
                certificate.refresh_from_db()
                self.assertEqual(certificate.status, Certificate.Status.VALID)
                self.assertEqual(CRLRecord.objects.filter(authority=certificate.authority).count(), 2)
                with certificate.authority.crl_records.latest("pk").crl_file.open("rb") as crl_file:
                    crl = x509.load_pem_x509_crl(crl_file.read())
                self.assertIsNone(crl.get_revoked_certificate_by_serial_number(int(certificate.serial_number, 16)))
                self.assertEqual(check_certificate_revocation(parsed_certificate, certificate.authority, parsed_authority)["status"], "GOOD")
                self.assertTrue(verify_certificate_chain(parsed_certificate, [certificate.authority])["overall_valid"])
                certificate.status = Certificate.Status.REVOKED
                certificate.save(update_fields=["status"])
                RevocationRecord.objects.create(certificate=certificate, reason="key_compromise", revoked_by=self.staff_user)
                with patch.dict(os.environ, env, clear=True):
                    self.client.post(reverse("reactivate-certificate", args=[certificate.pk]), {"ca_password": "test-ca-password-123"})
                certificate.refresh_from_db()
                self.assertEqual(certificate.status, Certificate.Status.REVOKED)
                self.assertEqual(AuditLog.objects.filter(action="Certificate suspended").count(), 1)
                self.assertEqual(AuditLog.objects.filter(action="Certificate reactivated").count(), 1)

    def test_lifecycle_notification_retries_failures_and_deduplicates_success(self):
        from django.core import mail
        from certificates.models import LifecycleNotification
        from certificates.services.lifecycle_service import deliver_lifecycle_notification

        applicant = _create_user_with_role("notification-user", UserProfile.Role.APPLICANT)
        applicant.email = "notification@example.test"
        applicant.save(update_fields=["email"])
        authority = CertificateAuthority.objects.create(
            name="Notification CA", subject="CN=Notification CA", serial_number="NOTIFY-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/notify.pem",
        )
        request = CertificateRequest.objects.create(
            applicant=applicant, submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/notify.csr", subject="CN=notify.example",
        )
        cert = Certificate.objects.create(
            applicant=applicant, request=request, authority=authority,
            serial_number="NOTIFY-CERT", subject="CN=notify.example", issuer=authority.subject,
            issued_at=timezone.now(), expiry_date=timezone.now() + timedelta(days=10),
            certificate_file="issued/notify.pem",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = Path(temp_dir) / "audit.key"
            with patch.dict(os.environ, {"X509_AUDIT_HMAC_KEY_PATH": str(key_path)}):
                with override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend"):
                    with patch("django.core.mail.EmailMessage.send", side_effect=[OSError("mail unavailable"), 1]) as send:
                        self.assertFalse(deliver_lifecycle_notification("UPCOMING", certificate=cert))
                        self.assertTrue(deliver_lifecycle_notification("UPCOMING", certificate=cert))
                        self.assertFalse(deliver_lifecycle_notification("UPCOMING", certificate=cert))
                    self.assertEqual(send.call_count, 2)
                    self.assertEqual(LifecycleNotification.objects.get(certificate=cert).status, LifecycleNotification.Status.SENT)
                    self.assertEqual(len(mail.outbox), 0)  # sends were stubbed; retries and dedupe were exercised.

    def _create_real_ca_and_cert(self, temp_path, expired=False, status=Certificate.Status.VALID):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from django.core.files.base import ContentFile
        from .services.certificate_service import create_root_ca, issue_certificate

        ca_dir = temp_path / "ca_secrets"
        key_path = ca_dir / "root_ca_key.pem"
        cert_path = ca_dir / "root_ca_certificate.pem"
        env = {
            "X509_CA_PRIVATE_KEY_PATH": str(key_path),
            "X509_CA_CERTIFICATE_PATH": str(cert_path),
        }
        with patch.dict(os.environ, env, clear=True):
            ca_cert = create_root_ca(b"test-ca-password-123")

        authority = CertificateAuthority(
            name="X509 Demonstration Root CA",
            subject=ca_cert.subject.rfc4514_string(),
            serial_number=format(ca_cert.serial_number, "X"),
            valid_from=ca_cert.not_valid_before_utc,
            valid_until=ca_cert.not_valid_after_utc,
            is_active=True,
        )
        authority.certificate_file.save(
            f"root_ca_{authority.serial_number}.pem",
            ContentFile(cert_path.read_bytes()),
            save=False,
        )
        authority.save()

        app_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com"),
                ])
            )
            .sign(app_key, hashes.SHA256())
        )
        csr_pem = csr.public_bytes(serialization.Encoding.PEM)

        with patch.dict(os.environ, env, clear=True):
            issued_cert, staging_path = issue_certificate(csr, b"test-ca-password-123")
        Path(staging_path).unlink(missing_ok=True)

        req = CertificateRequest(
            applicant=self.applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            subject=csr.subject.rfc4514_string(),
            status=CertificateRequest.Status.APPROVED,
            reviewed_by=self.staff_user,
            reviewed_at=timezone.now(),
        )
        req.csr_file.save("app.csr", ContentFile(csr_pem), save=False)
        req.save()

        now = timezone.now()
        cert_model = Certificate(
            applicant=self.applicant,
            request=req,
            authority=authority,
            serial_number=format(issued_cert.serial_number, "X"),
            subject=issued_cert.subject.rfc4514_string(),
            issuer=issued_cert.issuer.rfc4514_string(),
            issued_at=now - timedelta(days=400 if expired else 1),
            expiry_date=now - timedelta(days=1) if expired else now + timedelta(days=10),
            status=status,
        )
        cert_model.certificate_file.save(
            f"certificate_{cert_model.serial_number}.pem",
            ContentFile(issued_cert.public_bytes(serialization.Encoding.PEM)),
            save=False,
        )
        cert_model.save()
        return cert_model, env, ca_cert

    def test_lifecycle_auto_marks_expired_certificates_and_displays_all_statuses(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                past_due_cert, _, _ = self._create_real_ca_and_cert(
                    temp_path,
                    expired=True,
                    status=Certificate.Status.VALID,
                )
                authority = past_due_cert.authority
                now = timezone.now()
                req_valid = CertificateRequest.objects.create(
                    applicant=self.applicant,
                    submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
                    csr_file="requests/v.csr",
                    subject="CN=valid.example.com",
                )
                valid_cert = Certificate.objects.create(
                    applicant=self.applicant,
                    request=req_valid,
                    authority=authority,
                    serial_number="VALID-SERIAL-1",
                    subject="CN=valid.example.com",
                    issuer=authority.subject,
                    issued_at=now - timedelta(days=2),
                    expiry_date=now + timedelta(days=100),
                    certificate_file="issued/v.pem",
                    status=Certificate.Status.VALID,
                )
                req_rev = CertificateRequest.objects.create(
                    applicant=self.applicant,
                    submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
                    csr_file="requests/r.csr",
                    subject="CN=revoked.example.com",
                )
                revoked_cert = Certificate.objects.create(
                    applicant=self.applicant,
                    request=req_rev,
                    authority=authority,
                    serial_number="REVOKED-SERIAL-1",
                    subject="CN=revoked.example.com",
                    issuer=authority.subject,
                    issued_at=now - timedelta(days=2),
                    expiry_date=now + timedelta(days=100),
                    certificate_file="issued/r.pem",
                    status=Certificate.Status.REVOKED,
                )

                self.client.force_login(self.staff_user)
                response = self.client.get(reverse("lifecycle"))

                self.assertEqual(response.status_code, 200)
                past_due_cert.refresh_from_db()
                self.assertEqual(past_due_cert.status, Certificate.Status.EXPIRED)
                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Certificate expired",
                        result=AuditLog.Result.SUCCESS,
                    ).count(),
                    1,
                )
                self.assertContains(response, past_due_cert.serial_number)
                self.assertContains(response, valid_cert.serial_number)
                self.assertContains(response, revoked_cert.serial_number)
                self.assertContains(response, "EXPIRED")
                self.assertContains(response, "VALID")
                self.assertContains(response, "REVOKED")

    def test_staff_can_renew_certificate_and_preserve_lifecycle_history(self):
        from cryptography import x509
        from .services.certificate_service import verify_certificate

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                old_cert, env, ca_cert = self._create_real_ca_and_cert(
                    temp_path,
                    expired=True,
                    status=Certificate.Status.VALID,
                )

                self.client.force_login(self.staff_user)
                with patch.dict(os.environ, env, clear=True):
                    response = self.client.post(
                        reverse("renew-certificate", args=[old_cert.pk]),
                        {"ca_password": "test-ca-password-123"},
                    )

                self.assertRedirects(response, reverse("lifecycle"))
                self.assertEqual(Certificate.objects.count(), 2)

                old_cert.refresh_from_db()
                self.assertEqual(old_cert.status, Certificate.Status.EXPIRED)

                new_cert = Certificate.objects.get(renewed_from=old_cert)
                self.assertNotEqual(new_cert.serial_number, old_cert.serial_number)
                self.assertEqual(new_cert.status, Certificate.Status.VALID)
                self.assertEqual(new_cert.applicant, old_cert.applicant)

                with new_cert.certificate_file.open("rb") as cert_file:
                    parsed_new = x509.load_pem_x509_certificate(cert_file.read())
                verification = verify_certificate(parsed_new, ca_cert)
                self.assertTrue(verification["overall_valid"])

                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Certificate renewed",
                        result=AuditLog.Result.SUCCESS,
                    ).count(),
                    1,
                )

    def test_renewal_preserves_a_valid_subordinate_issuer(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from django.core.files.base import ContentFile
        from certificates.services.certificate_service import issue_certificate
        from certificates.services.subordinate_ca_service import create_subordinate_ca

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            with override_settings(MEDIA_ROOT=temp_path / "media"):
                root_cert, env, _ = self._create_real_ca_and_cert(temp_path)
                with patch.dict(os.environ, env, clear=True):
                    subordinate = create_subordinate_ca(
                        parent=root_cert.authority, name="Renewal Issuer CA",
                        common_name="Renewal Issuer CA", organization="Test Org", country="IN",
                        parent_password="test-ca-password-123",
                        subordinate_key_password="subordinate-password-123",
                    )
                    with root_cert.request.csr_file.open("rb") as csr_file:
                        csr = x509.load_pem_x509_csr(csr_file.read())
                    issued, staging_path = issue_certificate(
                        csr, b"subordinate-password-123", authority=subordinate
                    )
                    Path(staging_path).unlink(missing_ok=True)
                renewal_request = CertificateRequest(
                    applicant=self.applicant,
                    submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
                    subject=csr.subject.rfc4514_string(),
                    status=CertificateRequest.Status.APPROVED,
                    reviewed_by=self.staff_user,
                    reviewed_at=timezone.now(),
                )
                renewal_request.csr_file.save(
                    "subordinate-renewal.csr",
                    ContentFile(csr.public_bytes(serialization.Encoding.PEM)), save=False,
                )
                renewal_request.save()
                old = Certificate(
                    applicant=self.applicant, request=renewal_request,
                    authority=subordinate,
                    serial_number=format(issued.serial_number, "X"),
                    subject=issued.subject.rfc4514_string(),
                    issuer=issued.issuer.rfc4514_string(),
                    issued_at=issued.not_valid_before_utc,
                    expiry_date=issued.not_valid_after_utc,
                    status=Certificate.Status.VALID,
                )
                old.certificate_file.save(
                    f"certificate_{old.serial_number}.pem",
                    ContentFile(issued.public_bytes(serialization.Encoding.PEM)), save=False,
                )
                old.save()
                self.client.force_login(self.staff_user)
                with patch.dict(os.environ, env, clear=True):
                    response = self.client.post(
                        reverse("renew-certificate", args=[old.pk]),
                        {"ca_password": "subordinate-password-123"},
                    )
                self.assertRedirects(response, reverse("lifecycle"))
                replacement = Certificate.objects.get(renewed_from=old)
                self.assertEqual(replacement.authority_id, subordinate.pk)
                self.assertEqual(replacement.issuer, subordinate.subject)

    def test_revoked_certificate_and_non_staff_and_wrong_password_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            media_dir = temp_path / "media"
            with override_settings(MEDIA_ROOT=media_dir):
                cert, env, _ = self._create_real_ca_and_cert(
                    temp_path,
                    expired=False,
                    status=Certificate.Status.REVOKED,
                )

                self.client.force_login(self.applicant)
                non_staff_resp = self.client.post(
                    reverse("renew-certificate", args=[cert.pk]),
                    {"ca_password": "test-ca-password-123"},
                )
                self.assertEqual(non_staff_resp.status_code, 403)
                self.assertEqual(Certificate.objects.count(), 1)

                self.client.force_login(self.staff_user)
                with patch.dict(os.environ, env, clear=True):
                    revoked_resp = self.client.post(
                        reverse("renew-certificate", args=[cert.pk]),
                        {"ca_password": "test-ca-password-123"},
                    )
                self.assertRedirects(revoked_resp, reverse("lifecycle"))
                self.assertEqual(Certificate.objects.count(), 1)
                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Certificate renewal failed",
                        result=AuditLog.Result.FAILURE,
                    ).count(),
                    1,
                )

                cert.status = Certificate.Status.VALID
                cert.save(update_fields=["status"])
                with patch.dict(os.environ, env, clear=True):
                    wrong_pw_resp = self.client.post(
                        reverse("renew-certificate", args=[cert.pk]),
                        {"ca_password": "wrong-password"},
                    )
                self.assertRedirects(wrong_pw_resp, reverse("lifecycle"))
                self.assertEqual(Certificate.objects.count(), 1)
                self.assertEqual(
                    AuditLog.objects.filter(
                        action="Certificate renewal failed",
                        result=AuditLog.Result.FAILURE,
                    ).count(),
                    2,
                )


class AuthAndRBACTests(TestCase):
    def test_register_login_and_logout_flow(self):
        from django.contrib.auth import get_user_model

        reg_response = self.client.post(
            reverse("register"),
            {
                "username": "newapplicant",
                "email": "newapplicant@example.com",
                "password1": "StrongPass#2026!",
                "password2": "StrongPass#2026!",
            },
        )
        self.assertRedirects(reg_response, reverse("dashboard"))

        user = get_user_model().objects.get(username="newapplicant")
        profile = UserProfile.objects.get(user=user)
        self.assertEqual(profile.role, UserProfile.Role.APPLICANT)
        self.assertEqual(UserProfile.objects.filter(user=user).count(), 1)

        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        logout_resp = self.client.post(reverse("logout"))
        self.assertRedirects(logout_resp, reverse("login"))

        login_resp = self.client.post(
            reverse("login"),
            {"username": "newapplicant", "password": "StrongPass#2026!"},
        )
        self.assertRedirects(login_resp, reverse("dashboard"))

    def test_login_redirects_to_safe_internal_next_url(self):
        from django.contrib.auth import get_user_model

        get_user_model().objects.create_user(
            username="next-user",
            password="StrongPass#2026!",
        )
        next_url = reverse("verification")

        response = self.client.post(
            reverse("login"),
            {
                "username": "next-user",
                "password": "StrongPass#2026!",
                "next": next_url,
            },
        )

        self.assertRedirects(response, next_url)

    def test_login_without_next_redirects_to_configured_dashboard(self):
        from django.contrib.auth import get_user_model

        get_user_model().objects.create_user(
            username="default-redirect-user",
            password="StrongPass#2026!",
        )

        response = self.client.post(
            reverse("login"),
            {
                "username": "default-redirect-user",
                "password": "StrongPass#2026!",
            },
        )

        self.assertRedirects(response, reverse("dashboard"))

    def test_login_rejects_external_next_urls(self):
        from django.contrib.auth import get_user_model

        get_user_model().objects.create_user(
            username="external-redirect-user",
            password="StrongPass#2026!",
        )

        response = self.client.post(
            reverse("login"),
            {
                "username": "external-redirect-user",
                "password": "StrongPass#2026!",
                "next": "https://attacker.example/steal-session",
            },
        )

        self.assertRedirects(response, reverse("dashboard"))

    def test_user_creation_provisions_exactly_one_applicant_profile(self):
        from django.contrib.auth import get_user_model

        user = get_user_model().objects.create_user(
            username="signal-created-user",
            password="StrongPass#2026!",
        )

        profile = UserProfile.objects.get(user=user)
        self.assertEqual(profile.role, UserProfile.Role.APPLICANT)
        self.assertEqual(UserProfile.objects.filter(user=user).count(), 1)

    def test_profile_provisioning_preserves_existing_role_on_user_save(self):
        from django.contrib.auth import get_user_model

        user = get_user_model().objects.create_user(
            username="existing-profile-user",
            password="StrongPass#2026!",
        )
        profile = UserProfile.objects.get(user=user)
        profile.role = UserProfile.Role.EVALUATOR
        profile.save(update_fields=["role"])

        user.first_name = "Updated"
        user.save(update_fields=["first_name"])

        profile.refresh_from_db()
        self.assertEqual(profile.role, UserProfile.Role.EVALUATOR)
        self.assertEqual(UserProfile.objects.filter(user=user).count(), 1)

    def test_login_backfills_existing_user_without_profile_as_applicant(self):
        from django.contrib.auth import get_user_model

        user = get_user_model().objects.create_user(
            username="legacy-user",
            password="StrongPass#2026!",
        )
        UserProfile.objects.filter(user=user).delete()

        response = self.client.post(
            reverse("login"),
            {
                "username": "legacy-user",
                "password": "StrongPass#2026!",
            },
        )

        self.assertRedirects(response, reverse("dashboard"))
        profile = UserProfile.objects.get(user=user)
        self.assertEqual(profile.role, UserProfile.Role.APPLICANT)
        self.assertEqual(UserProfile.objects.filter(user=user).count(), 1)

    def test_role_matrix_enforcement(self):
        admin = _create_user_with_role("rbac-admin", UserProfile.Role.ADMIN)
        applicant = _create_user_with_role("rbac-applicant", UserProfile.Role.APPLICANT)
        evaluator = _create_user_with_role("rbac-evaluator", UserProfile.Role.EVALUATOR)

        # Applicant: allowed on request-issuance, verification, lifecycle; forbidden on ca-management, revocation-crl, audit-logs
        self.client.force_login(applicant)
        self.assertEqual(self.client.get(reverse("request-issuance")).status_code, 200)
        self.assertEqual(self.client.get(reverse("verification")).status_code, 200)
        self.assertEqual(self.client.get(reverse("lifecycle")).status_code, 200)
        self.assertEqual(self.client.get(reverse("ca-management")).status_code, 403)
        self.assertEqual(self.client.get(reverse("revocation-crl")).status_code, 403)
        self.assertEqual(self.client.get(reverse("audit-logs")).status_code, 403)

        # Evaluator: allowed on CA management, verification, audit logs; forbidden on applicant/admin workflows.
        self.client.force_login(evaluator)
        self.assertEqual(self.client.get(reverse("ca-management")).status_code, 200)
        self.assertEqual(self.client.get(reverse("verification")).status_code, 200)
        self.assertEqual(self.client.get(reverse("audit-logs")).status_code, 200)
        self.assertEqual(self.client.get(reverse("request-issuance")).status_code, 403)
        self.assertEqual(self.client.get(reverse("revocation-crl")).status_code, 403)
        self.assertEqual(self.client.get(reverse("lifecycle")).status_code, 403)

        # Admin: allowed everywhere
        self.client.force_login(admin)
        for route in (
            "dashboard",
            "ca-management",
            "request-issuance",
            "verification",
            "revocation-crl",
            "lifecycle",
            "audit-logs",
        ):
            self.assertEqual(self.client.get(reverse(route)).status_code, 200)

    def test_applicant_and_evaluator_cannot_directly_call_admin_get_or_post_actions(self):
        certificate_request = CertificateRequest.objects.create(
            applicant=_create_user_with_role(
                "endpoint-owner",
                UserProfile.Role.APPLICANT,
            ),
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/endpoint-owner.csr",
            subject="CN=Endpoint Owner",
        )
        admin_only_gets = (
            reverse("revocation-crl"),
            reverse("download-crl", args=[1]),
            reverse("review-certificate-request", args=[certificate_request.pk]),
            reverse("renew-certificate", args=[1]),
        )
        admin_only_posts = (
            (
                reverse("revocation-crl"),
                {"action": "revoke"},
            ),
            (
                reverse("revocation-crl"),
                {"action": "generate_crl"},
            ),
            (
                reverse(
                    "review-certificate-request",
                    args=[certificate_request.pk],
                ),
                {"action": "reject", "rejection_reason": "Denied"},
            ),
            (
                reverse("renew-certificate", args=[1]),
                {"ca_password": "not-used"},
            ),
            (
                reverse("rotate-ca-key", args=[1]),
                {"signer_password": "not-used", "new_key_password": "not-used"},
            ),
            (reverse("suspend-certificate", args=[1]), {"ca_password": "not-used"}),
            (reverse("reactivate-certificate", args=[1]), {"ca_password": "not-used"}),
        )

        for role, username in (
            (UserProfile.Role.APPLICANT, "endpoint-applicant"),
            (UserProfile.Role.EVALUATOR, "endpoint-evaluator"),
        ):
            user = _create_user_with_role(username, role)
            self.client.force_login(user)
            for url in admin_only_gets:
                with self.subTest(role=role, method="GET", url=url):
                    self.assertEqual(self.client.get(url).status_code, 403)
            for url, data in admin_only_posts:
                with self.subTest(role=role, method="POST", url=url):
                    self.assertEqual(self.client.post(url, data).status_code, 403)

            if role == UserProfile.Role.EVALUATOR:
                self.assertEqual(
                    self.client.post(reverse("request-issuance"), {}).status_code,
                    403,
                )
            self.assertEqual(
                self.client.get(reverse("ca-management")).status_code,
                403 if role == UserProfile.Role.APPLICANT else 200,
            )
            self.assertEqual(
                self.client.get(reverse("request-issuance")).status_code,
                200 if role == UserProfile.Role.APPLICANT else 403,
            )
            self.assertEqual(
                self.client.get(reverse("audit-logs")).status_code,
                403 if role == UserProfile.Role.APPLICANT else 200,
            )

    def test_admin_role_without_staff_can_reject_a_certificate_request(self):
        admin = _create_user_with_role(
            "profile-only-admin-review",
            UserProfile.Role.ADMIN,
        )
        applicant = _create_user_with_role(
            "profile-only-admin-applicant",
            UserProfile.Role.APPLICANT,
        )
        certificate_request = CertificateRequest.objects.create(
            applicant=applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/profile-only-admin.csr",
            subject="CN=Profile Only Admin",
        )

        self.assertFalse(admin.is_staff)
        self.client.force_login(admin)
        response = self.client.post(
            reverse("review-certificate-request", args=[certificate_request.pk]),
            {"action": "reject", "rejection_reason": "Policy review"},
        )

        certificate_request.refresh_from_db()
        self.assertRedirects(response, reverse("request-issuance"))
        self.assertEqual(
            certificate_request.status,
            CertificateRequest.Status.REJECTED,
        )

    def test_superuser_without_profile_is_treated_as_admin(self):
        from django.contrib.auth import get_user_model

        superuser = get_user_model().objects.create_superuser(
            username="rbac-superuser",
            email="rbac-superuser@example.com",
            password="StrongPass#2026!",
        )
        self.client.force_login(superuser)

        response = self.client.get(reverse("revocation-crl"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "CA Administrator")

    def test_staff_applicant_cannot_access_other_applicants_requests_or_certificate(self):
        staff_applicant = _create_user_with_role(
            "staff-applicant",
            UserProfile.Role.APPLICANT,
            is_staff=True,
        )
        other_applicant = _create_user_with_role(
            "staff-applicant-other",
            UserProfile.Role.APPLICANT,
        )
        authority = CertificateAuthority.objects.create(
            name="Ownership Test CA",
            subject="CN=Ownership Test CA",
            serial_number="OWNERSHIP-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/ownership-test.pem",
            is_active=True,
        )
        own_request = CertificateRequest.objects.create(
            applicant=staff_applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/staff-applicant.csr",
            subject="CN=Staff Applicant",
        )
        other_request = CertificateRequest.objects.create(
            applicant=other_applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/other-applicant.csr",
            subject="CN=Other Applicant",
        )
        other_certificate = Certificate.objects.create(
            applicant=other_applicant,
            request=other_request,
            authority=authority,
            serial_number="OTHER-APPLICANT-CERT",
            subject="CN=Other Applicant",
            issuer=authority.subject,
            issued_at=timezone.now(),
            expiry_date=timezone.now() + timedelta(days=365),
            certificate_file="issued/other-applicant.pem",
        )

        self.client.force_login(staff_applicant)
        requests_response = self.client.get(reverse("request-issuance"))
        self.assertEqual(requests_response.status_code, 200)
        self.assertEqual(
            list(requests_response.context["pending_requests"]),
            [own_request],
        )
        self.assertNotIn(
            other_request,
            requests_response.context["pending_requests"],
        )

        download_response = self.client.get(
            reverse("download-certificate", args=[other_certificate.pk])
        )
        self.assertEqual(download_response.status_code, 403)

    def test_admin_can_download_another_applicants_certificate(self):
        admin = _create_user_with_role(
            "download-admin",
            UserProfile.Role.ADMIN,
        )
        applicant = _create_user_with_role(
            "download-applicant",
            UserProfile.Role.APPLICANT,
        )
        authority = CertificateAuthority.objects.create(
            name="Admin Download CA",
            subject="CN=Admin Download CA",
            serial_number="ADMIN-DOWNLOAD-CA",
            valid_from=timezone.now() - timedelta(days=1),
            valid_until=timezone.now() + timedelta(days=365),
            certificate_file="ca/admin-download.pem",
            is_active=True,
        )
        certificate_request = CertificateRequest.objects.create(
            applicant=applicant,
            submission_method=CertificateRequest.SubmissionMethod.UPLOAD,
            csr_file="requests/download-applicant.csr",
            subject="CN=Download Applicant",
        )

        with tempfile.TemporaryDirectory() as media_root:
            with override_settings(MEDIA_ROOT=media_root):
                certificate = Certificate.objects.create(
                    applicant=applicant,
                    request=certificate_request,
                    authority=authority,
                    serial_number="ADMIN-DOWNLOAD-CERT",
                    subject="CN=Download Applicant",
                    issuer=authority.subject,
                    issued_at=timezone.now(),
                    expiry_date=timezone.now() + timedelta(days=365),
                    certificate_file=SimpleUploadedFile(
                        "admin-download.pem",
                        b"test certificate content",
                    ),
                )
                self.client.force_login(admin)
                response = self.client.get(
                    reverse("download-certificate", args=[certificate.pk])
                )

                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    b"".join(response.streaming_content),
                    b"test certificate content",
                )
                response.close()
