from django.conf import settings
from django.contrib.auth import authenticate
from drf_spectacular.utils import (OpenApiParameter, OpenApiResponse, extend_schema, extend_schema_view,
                                   inline_serializer)
from rest_framework import mixins, serializers, viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from . import audit
from .models import AuditLog, Role, User
from .permissions import IsAdmin, IsAdminOrAuditor
from .serializers import (AuditLogSerializer, LoginSerializer, SessionSerializer, UserCreateSerializer,
                          UserSerializer, UserUpdateSerializer)

CSRF_HEADER = "HTTP_X_REQUESTED_WITH"
CSRF_VALUE = "ShieldForge"


def _set_refresh_cookie(response, refresh):
    response.set_cookie(
        settings.REFRESH_COOKIE_NAME,
        str(refresh),
        max_age=int(refresh.lifetime.total_seconds()),
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite="Strict",
        path=settings.REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response):
    response.delete_cookie(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH, samesite="Strict")


def _session_payload(user, refresh):
    return {"access": str(refresh.access_token), "user": UserSerializer(user).data}


class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    @extend_schema(
        request=LoginSerializer,
        responses={200: SessionSerializer, 401: OpenApiResponse(description="Invalid credentials.")},
        description="Returns a 15-minute access token and sets the HttpOnly, SameSite=Strict refresh cookie.",
    )
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"].lower()
        user = authenticate(request, username=email, password=serializer.validated_data["password"])
        if user is None:
            audit.record(request, "LOGIN_FAILED", "user", email=email)
            return Response({"detail": "Invalid credentials."}, status=401)
        refresh = RefreshToken.for_user(user)
        response = Response(_session_payload(user, refresh))
        _set_refresh_cookie(response, refresh)
        audit.record(request, "LOGIN", "user", entity_id=user.id, user=user)
        return response


class RefreshView(APIView):
    """Rotates the refresh token (old one is blacklisted) and returns a new access token."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "refresh"

    @extend_schema(
        request=None,
        parameters=[OpenApiParameter("X-Requested-With", str, OpenApiParameter.HEADER, required=True,
                                     enum=[CSRF_VALUE], description="CSRF guard; must be 'ShieldForge'.")],
        responses={200: SessionSerializer, 401: OpenApiResponse(description="No session or session expired."),
                   403: OpenApiResponse(description="Missing X-Requested-With header.")},
        description="Reads the refresh cookie, blacklists it, and sets a rotated one.",
    )
    def post(self, request):
        if request.META.get(CSRF_HEADER) != CSRF_VALUE:
            return Response({"detail": "Missing request header."}, status=403)
        raw = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        if not raw:
            return Response({"detail": "Not authenticated."}, status=401)
        try:
            token = RefreshToken(raw)
            user = User.objects.get(id=token["user_id"], is_active=True)
            token.blacklist()
        except (TokenError, User.DoesNotExist, KeyError):
            response = Response({"detail": "Session expired."}, status=401)
            _clear_refresh_cookie(response)
            return response
        refresh = RefreshToken.for_user(user)
        response = Response(_session_payload(user, refresh))
        _set_refresh_cookie(response, refresh)
        return response


class LogoutView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(request=None, responses={204: None},
                   description="Revokes the refresh token and clears the cookie.")
    def post(self, request):
        raw = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        if raw:
            try:
                RefreshToken(raw).blacklist()
            except TokenError:
                pass
        response = Response(status=204)
        _clear_refresh_cookie(response)
        return response


class AdminUserViewSet(mixins.ListModelMixin, mixins.CreateModelMixin, mixins.RetrieveModelMixin,
                       mixins.UpdateModelMixin, viewsets.GenericViewSet):
    """Create, list, update and disable users and roles (Admin only). Users are disabled, never deleted."""

    permission_classes = [IsAdmin]
    queryset = User.objects.order_by("created_at")
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_serializer_class(self):
        if self.action == "create":
            return UserCreateSerializer
        if self.action in ("update", "partial_update"):
            return UserUpdateSerializer
        return UserSerializer

    def perform_create(self, serializer):
        user = serializer.save()
        audit.record(self.request, "USER_CREATED", "user", entity_id=user.id, role=user.role)

    def perform_update(self, serializer):
        before = {"role": serializer.instance.role, "is_active": serializer.instance.is_active}
        if serializer.instance.id == self.request.user.id and (
            serializer.validated_data.get("role", Role.ADMIN) != Role.ADMIN
            or serializer.validated_data.get("is_active", True) is False
        ):
            from rest_framework.exceptions import ValidationError
            raise ValidationError("Admins cannot demote or disable their own account.")
        user = serializer.save()
        audit.record(self.request, "USER_UPDATED", "user", entity_id=user.id, before=before,
                     after={"role": user.role, "is_active": user.is_active})


@extend_schema_view(list=extend_schema(parameters=[
    OpenApiParameter("action", str, description="Exact action, e.g. LOGIN_FAILED or FINDING_STATUS_CHANGED."),
    OpenApiParameter("user", str, description="Part of the acting user's email address."),
    OpenApiParameter("entity_type", str, description="e.g. user, project, scan, finding, allowlist."),
]))
class AuditLogViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """Read-only audit trail for Admins and Auditors, newest first, with optional filters."""

    permission_classes = [IsAdminOrAuditor]
    serializer_class = AuditLogSerializer

    def get_queryset(self):
        qs = AuditLog.objects.select_related("user")
        q = self.request.query_params
        if q.get("action"):
            qs = qs.filter(action=q["action"].strip().upper())
        if q.get("user"):
            qs = qs.filter(user__email__icontains=q["user"].strip())
        if q.get("entity_type"):
            qs = qs.filter(entity_type=q["entity_type"].strip().lower())
        return qs


@extend_schema(responses=inline_serializer("AuditActions",
                                           {"actions": serializers.ListField(child=serializers.CharField())}),
               operation_id="admin_audit_log_actions", description="Distinct action names, for the filter menu.")
@api_view(["GET"])
@permission_classes([IsAdminOrAuditor])
def audit_actions(request):
    return Response({"actions": list(AuditLog.objects.order_by("action").values_list("action", flat=True).distinct())})
