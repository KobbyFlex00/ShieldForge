from rest_framework.permissions import SAFE_METHODS, BasePermission

from .models import Role


class HasRole(BasePermission):
    roles: tuple = ()

    def has_permission(self, request, view):
        user = request.user
        return bool(user and user.is_authenticated and user.role in self.roles)


class IsAdmin(HasRole):
    roles = (Role.ADMIN,)


class IsAdminOrDeveloper(HasRole):
    roles = (Role.ADMIN, Role.DEVELOPER)


class IsAdminOrAuditor(HasRole):
    roles = (Role.ADMIN, Role.AUDITOR)


class AuditorReadOnly(BasePermission):
    """Authenticated users may read; only Admin/Developer may change anything."""

    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated):
            return False
        if request.method in SAFE_METHODS:
            return True
        return user.role in (Role.ADMIN, Role.DEVELOPER)
