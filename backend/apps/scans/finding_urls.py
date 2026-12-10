from django.urls import include, path
from rest_framework.routers import SimpleRouter

from .finding_views import FindingViewSet

router = SimpleRouter()
router.register("", FindingViewSet, basename="findings")

urlpatterns = [path("", include(router.urls))]
