from django.urls import include, path
from rest_framework.routers import SimpleRouter

from apps.projects.views import AllowlistViewSet

from .views import AdminUserViewSet, AuditLogViewSet, audit_actions

router = SimpleRouter()
router.register("users", AdminUserViewSet, basename="admin-users")
router.register("allowlist", AllowlistViewSet, basename="admin-allowlist")
router.register("audit-log", AuditLogViewSet, basename="admin-audit-log")

urlpatterns = [path("audit-log/actions/", audit_actions), path("", include(router.urls))]
