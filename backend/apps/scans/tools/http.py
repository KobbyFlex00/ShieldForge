"""Scope-pinned HTTP fetch (Doc 02, Section 7).

The connection goes to an IP address that already passed scope validation, never to a fresh DNS answer,
so a target cannot flip its DNS to an internal address between the check and the request (DNS rebinding).
Redirects are not followed automatically: every hop is re-validated with the same scope rules and pinned again.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from sfcore import scope

from ..services import ToolError

USER_AGENT = "ShieldForge-Auditor/1.1 (+authorized security scan)"
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
MAX_REDIRECTS = 5


class FetchError(ToolError):
    """The target could not be fetched safely; the message is shown to users."""


@dataclass
class FetchResult:
    url: str  # final URL (hostname form, not the pinned IP)
    status: int
    headers: List[Tuple[str, str]]
    hops: List[str]


def _pinned_request(target: scope.ValidatedTarget, url: str, client: httpx.Client):
    parts = urlsplit(url)
    ip = target.ips[0]
    ip_host = f"[{ip}]" if ":" in ip else ip
    netloc = ip_host + (f":{parts.port}" if parts.port else "")
    pinned = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
    host_header = parts.hostname + (f":{parts.port}" if parts.port else "")
    extensions = {"sni_hostname": parts.hostname} if parts.scheme == "https" else {}
    # stream=True so the body is never downloaded: the audit only needs status and headers
    req = client.build_request("GET", pinned, headers={"Host": host_header, "User-Agent": USER_AGENT},
                               extensions=extensions)
    resp = client.send(req, stream=True)
    try:
        return resp.status_code, list(resp.headers.multi_items())
    finally:
        resp.close()


def fetch(target: scope.ValidatedTarget, lab_allowlist: Iterable[str],
          validate: Callable[..., scope.ValidatedTarget] = scope.validate_target,
          client_factory: Callable[[], httpx.Client] = None) -> FetchResult:
    lab = list(lab_allowlist)
    url, current, hops = target.url, target, []
    factory = client_factory or (lambda: httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False,
                                                      verify=True))
    with factory() as client:
        for _ in range(MAX_REDIRECTS + 1):
            hops.append(url)
            try:
                status, headers = _pinned_request(current, url, client)
            except httpx.HTTPError as exc:
                raise FetchError(f"Request to {url} failed: {exc.__class__.__name__}") from None
            location = next((v for k, v in headers if k.lower() == "location"), None)
            if 300 <= status < 400 and location:
                url = urljoin(url, location)
                try:
                    current = validate(url, lab_allowlist=lab)  # every hop must pass the same scope rules
                except scope.ScopeError as exc:
                    raise FetchError(f"Redirect to {url} blocked: {exc}") from None
                continue
            return FetchResult(url=url, status=status, headers=headers, hops=hops)
    raise FetchError(f"More than {MAX_REDIRECTS} redirects.")
