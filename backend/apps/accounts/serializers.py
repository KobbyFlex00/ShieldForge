from django.contrib.auth import password_validation
from rest_framework import serializers

from .models import AuditLog, Role, User


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(trim_whitespace=False)


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "full_name", "email", "role", "is_active", "created_at"]
        read_only_fields = ["id", "created_at"]


class SessionSerializer(serializers.Serializer):
    """Response of login/refresh. The refresh token is never in the body: it is set as an HttpOnly cookie."""

    access = serializers.CharField()
    user = UserSerializer()


class UserCreateSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, trim_whitespace=False)

    class Meta:
        model = User
        fields = ["id", "full_name", "email", "role", "password"]
        read_only_fields = ["id"]

    def validate_email(self, value):
        value = value.lower()
        if User.objects.filter(email=value).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return value

    def validate(self, attrs):
        password_validation.validate_password(attrs["password"], User(email=attrs.get("email"), full_name=attrs.get("full_name", "")))
        return attrs

    def create(self, validated):
        return User.objects.create_user(
            email=validated["email"], password=validated["password"],
            full_name=validated["full_name"], role=validated.get("role", Role.DEVELOPER),
        )


class UserUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["full_name", "role", "is_active"]


class AuditLogSerializer(serializers.ModelSerializer):
    user_email = serializers.EmailField(source="user.email", read_only=True, default=None)

    class Meta:
        model = AuditLog
        fields = ["id", "user", "user_email", "action", "entity_type", "entity_id", "details", "ip_address", "created_at"]
