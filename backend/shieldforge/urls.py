from django.conf import settings
from django.contrib import admin
from django.http import JsonResponse
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

from apps.scans.dashboard import summary as dashboard_summary


def health(request):
    return JsonResponse({"status": "ok"})


urlpatterns = [
    path("api/v1/health/", health),
    path("api/v1/auth/", include("apps.accounts.auth_urls")),
    path("api/v1/admin/", include("apps.accounts.admin_urls")),
    path("api/v1/projects/", include("apps.projects.urls")),
    path("api/v1/scans/", include("apps.scans.urls")),
    path("api/v1/findings/", include("apps.scans.finding_urls")),
    path("api/v1/dashboard/summary/", dashboard_summary),
]

if settings.DEBUG:
    urlpatterns += [
        path("admin/", admin.site.urls),
        path("api/v1/schema/", SpectacularAPIView.as_view(), name="schema"),
        path("api/v1/docs/", SpectacularSwaggerView.as_view(url_name="schema")),
    ]
