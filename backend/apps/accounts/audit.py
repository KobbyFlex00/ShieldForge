from .models import AuditLog


def client_ip(request):
    # REMOTE_ADDR only: X-Forwarded-For is client-controlled unless the proxy chain is trusted.
    return request.META.get("REMOTE_ADDR") or None


def record(request, action, entity_type="", entity_id=None, user=None, **details):
    actor = user if user is not None else getattr(request, "user", None)
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    return AuditLog.objects.create(
        user=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details or None,
        ip_address=client_ip(request),
    )
