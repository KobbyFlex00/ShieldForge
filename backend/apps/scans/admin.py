from django.contrib import admin

from .models import RemediationTemplate, ScanJob, Vulnerability

admin.site.register(ScanJob)
admin.site.register(Vulnerability)
admin.site.register(RemediationTemplate)
