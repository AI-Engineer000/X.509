from django.contrib import admin

from .models import (
    UserProfile,
    CertificateAuthority,
    CertificateRequest,
    Certificate,
    RevocationRecord,
    CRLRecord,
    AuditLog
)


admin.site.register(UserProfile)
admin.site.register(CertificateAuthority)
admin.site.register(CertificateRequest)
admin.site.register(Certificate)
admin.site.register(RevocationRecord)
admin.site.register(CRLRecord)
admin.site.register(AuditLog)
