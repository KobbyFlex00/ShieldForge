"""NMAP tool: service discovery through the restricted Nmap runner (Doc 02, Sections 2, 4 and 9).

The runner is sent only the IP address that passed the scope check (the same pinned address the other
tools use), never a hostname, so DNS cannot be changed between the check and the scan.
"""
from __future__ import annotations

from urllib.parse import urlsplit

import httpx
from django.conf import settings

from sfcore.nmap_parse import NmapParseError, finding_for, parse

from .. import services
from ..models import NetworkService
from ..services import ToolError


def default_client():
    return httpx.Client(base_url=settings.NMAP_URL, timeout=httpx.Timeout(360.0, connect=5.0), trust_env=False)


def run(*, run, scan, target, prev_index, client_factory=None, **_):
    ip = target.ips[0]
    expected = target.port or (443 if urlsplit(target.url).scheme == "https" else 80)
    ports = sorted(set(settings.NMAP_PORTS) | {expected})
    try:
        with (client_factory or default_client)() as client:
            resp = client.post("/scan", json={"ip": ip, "ports": ports, "max_rate": settings.NMAP_MAX_RATE})
    except httpx.HTTPError:
        raise ToolError("The Nmap runner is not reachable.") from None
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if resp.status_code != 200:
        raise ToolError(f"Nmap failed: {body.get('error') or resp.status_code}")
    try:
        found = parse(body.get("xml", ""), target.host)
    except NmapParseError as exc:
        raise ToolError(str(exc)) from None
    for svc in found:
        NetworkService.objects.create(scan_job=scan, host=svc.host, port=svc.port, protocol=svc.protocol,
                                      state=svc.state, service_name=svc.service_name,
                                      service_version=svc.service_version)
        services.record_finding(scan, prev_index, **finding_for(svc, expected_port=expected))
    return {
        "ip": ip, "host": target.host, "command": body.get("command", ""),
        "ports_scanned": len(ports), "max_rate": settings.NMAP_MAX_RATE,
        "open_ports": [{"port": s.port, "protocol": s.protocol, "service": s.service_name, "version": s.service_version}
                       for s in found],
    }
