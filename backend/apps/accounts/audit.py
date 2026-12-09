import ipaddress

from django.conf import settings

from .models import AuditLog


def client_ip(request):
    """Client address, trusting X-Forwarded-For only for TRUSTED_PROXY_COUNT hops (same rule as DRF throttling).

    Each trusted proxy appends the address it received the request from, so the real client is the entry
    TRUSTED_PROXY_COUNT positions from the right. Anything further left is client-supplied and ignored.
    """
    ip = request.META.get("REMOTE_ADDR") or None
    hops = getattr(settings, "TRUSTED_PROXY_COUNT", 0)
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if hops > 0 and xff:
        chain = [a.strip() for a in xff.split(",") if a.strip()]
        if chain:
            ip = chain[-min(hops, len(chain))]
    try:
        return str(ipaddress.ip_address(ip)) if ip else None
    except ValueError:
        return None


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
