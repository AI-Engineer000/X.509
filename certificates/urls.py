
from django.urls import path
from . import views

urlpatterns = [
    path("register/", views.register, name="register"),
    path("login/", views.user_login, name="login"),
    path("logout/", views.user_logout, name="logout"),
    path('', views.dashboard, name='home'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('ca-management/', views.ca_management, name='ca-management'),
    path(
        'ca-management/<int:pk>/',
        views.ca_detail,
        name='ca-detail',
    ),
    path(
        'ca-management/subordinate/create/',
        views.create_subordinate_ca_view,
        name='create-subordinate-ca',
    ),
    path('ca-management/<int:pk>/rotate-key/', views.rotate_ca_key_view, name='rotate-ca-key'),
    path(
        'ca-management/download/<str:file_format>/',
        views.download_ca_certificate,
        name='download-ca-certificate',
    ),
    path(
        'ca-management/<int:pk>/download/<str:file_format>/',
        views.download_authority_certificate,
        name='download-authority-certificate',
    ),
    path(
        'certificates/request-issuance/',
        views.request_issuance,
        name='request-issuance',
    ),
    path('certificates/verify/', views.verification, name='verification'),
    path('ocsp/', views.ocsp_responder, name='ocsp-responder'),
    path(
        'certificates/revocation-crl/',
        views.revocation_crl,
        name='revocation-crl',
    ),
    path(
    'certificates/crl/<int:pk>/download/',
    views.download_crl,
    name='download-crl',
    ),
    path(
        'certificates/requests/<int:pk>/review/',
        views.review_certificate_request,
        name='review-certificate-request',
    ),
    path(
        'certificates/<int:pk>/download/',
        views.download_certificate,
        name='download-certificate',
    ),
    path('lifecycle/', views.lifecycle, name='lifecycle'),
    path(
        'lifecycle/<int:pk>/renew/',
        views.renew_certificate,
        name='renew-certificate',
    ),
    path('lifecycle/<int:pk>/suspend/', views.certificate_lifecycle_action, {'action': 'suspend'}, name='suspend-certificate'),
    path('lifecycle/<int:pk>/reactivate/', views.certificate_lifecycle_action, {'action': 'reactivate'}, name='reactivate-certificate'),
    path('audit-logs/', views.audit_logs, name='audit-logs'),
    path(
        'security-assessment/',
        views.security_assessment,
        name='security-assessment',
    ),
]
