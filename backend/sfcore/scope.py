"""Target scope validation (anti-SSRF). Doc 02, Section 7.

Pure Python. DNS is injectable so the rules can be tested without a network.
Run this at project registration AND again at scan start; pin `ValidatedTarget.ips`
for the scan and call `validate_redirect` for every redirect target.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence
from urllib.parse import urljoin, urlsplit


class ScopeError(ValueError):
    """The target is not allowed to be scanned."""


METADATA_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("169.254.0.0/16", "fd00:ec2::/32", "100.100.100.200/32")
)
# Lab mode may only relax these classes. Metadata, link-local, multicast, unspecified are never allowed.
LAB_ALLOWED_CLASSES = frozenset({"loopback", "private"})


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def parse_ip_literal(host: str):
    """Return an ip_address for IP literals, including legacy forms (2130706433, 0x7f.1, 127.1)."""
    h = host.strip("[]").split("%", 1)[0]
    if not h:
        return None
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if all(c in "0123456789abcdefxABCDEFX." for c in h):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except OSError:
            return None
    return None


def classify_ip(ip) -> str:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    for net in METADATA_NETWORKS:
        if net.version == ip.version and ip in net:
            return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if not ip.is_global:
        return "reserved"
    return "public"


def _lab_match(host: str, ip, entries: Iterable[str]) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    for raw in entries:
        entry = raw.strip().lower()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if net.version == ip.version and ip in net:
                return True
        elif host.lower() == entry:
            return True
    return False


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    ips: tuple
    lab: bool


def validate_target(
    url: str,
    *,
    resolver: Callable[[str], Sequence[str]] = default_resolver,
    lab_allowlist: Iterable[str] = (),
    schemes: Sequence[str] = ("http", "https"),
) -> ValidatedTarget:
    if not isinstance(url, str) or not url.strip():
        raise ScopeError("Target URL is required.")
    url = url.strip()
    if len(url) > 2048:
        raise ScopeError("Target URL is too long.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ScopeError("Target URL is malformed.")
    scheme = parts.scheme.lower()
    if scheme not in schemes:
        raise ScopeError(f"Only {', '.join(schemes)} targets are allowed.")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("Credentials in the target URL are not allowed.")
    host = parts.hostname
    if not host:
        raise ScopeError("Target URL has no host.")
    port = port or (443 if scheme == "https" else 80)

    literal = parse_ip_literal(host)
    if literal is not None:
        ips = [literal]
    else:
        try:
            names = list(resolver(host))
        except OSError:
            raise ScopeError("Target host could not be resolved.")
        if not names:
            raise ScopeError("Target host could not be resolved.")
        ips = []
        for name in names:
            try:
                ips.append(ipaddress.ip_address(str(name).split("%", 1)[0]))
            except ValueError:
                raise ScopeError("Target host resolved to an invalid address.")

    lab_entries = list(lab_allowlist)
    lab = False
    for ip in ips:
        cls = classify_ip(ip)
        if cls == "public":
            continue
        if cls in LAB_ALLOWED_CLASSES and _lab_match(host, ip, lab_entries):
            lab = True
            continue
        raise ScopeError(f"Target resolves to a {cls.replace('_', '-')} address, which is not allowed.")
    return ValidatedTarget(url=url, scheme=scheme, host=host, port=port, ips=tuple(str(i) for i in ips), lab=lab)


def validate_redirect(base_url: str, location: str, **kwargs) -> ValidatedTarget:
    """Every redirect hop must pass the same checks as the original target."""
    return validate_target(urljoin(base_url, location), **kwargs)
