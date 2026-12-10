"""ZAP tool (DAST): spider + active scan through the ZAP REST API (Doc 02, Sections 2 and 7).

Safety controls:
  * a context whose only include rule is the registered target, so the spider and active scanner never
    leave it (the scope re-check has already run at trigger time and at scan start);
  * a ZAP network rate-limit rule (requests/second) for the target host, plus threads-per-host and explicit
    spider / active-scan duration caps (ZAP's defaults are unlimited);
  * one ZAP scan at a time (a fresh ZAP session per scan, guarded by a lock), so alerts never mix;
  * ZAP lives on the scanner network only and cannot reach Postgres or Redis (docker-compose.yml).
"""
from __future__ import annotations

import re
import time
import uuid
from contextlib import contextmanager
from urllib.parse import urlsplit

import httpx
from django.conf import settings
from django.core.cache import cache

from sfcore.zap_normalize import HEADER_COOKIE_PLUGINS, normalize_alerts

from .. import services
from ..services import ToolError

sleep = time.sleep  # patched in tests
LOCK_KEY = "sf:zap-lock"
LOCK_TTL = 60 * 30
LOCK_WAIT = 60 * 5
MAX_ALERTS = 2000
MAX_MESSAGES = 200


class ZapError(ToolError):
    pass


class ZapClient:
    def __init__(self, client: httpx.Client):
        self.c = client

    def call(self, path, **params):
        try:
            r = self.c.get(f"/JSON/{path}/", params=params)
        except httpx.HTTPError:
            # ZAP drops the connection (no HTTP response) when the API key is wrong.
            raise ZapError("ZAP is not reachable or rejected the API key.") from None
        if r.status_code != 200:
            try:
                msg = r.json().get("message", "")
            except ValueError:
                msg = ""
            raise ZapError(f"ZAP API call {path} failed ({r.status_code}{': ' + msg if msg else ''}).")
        return r.json()

    def wait(self, status_path, scan_id, minutes, stop_path):
        """Poll a spider/ascan until 100% or its time budget runs out (then stop it). Returns final %."""
        deadline = time.monotonic() + minutes * 60 + 30
        while True:
            pct = int(self.call(status_path, scanId=scan_id).get("status", 0))
            if pct >= 100:
                return 100
            if time.monotonic() > deadline:
                self.call(stop_path, scanId=scan_id)
                return pct
            sleep(2)

    def wait_passive(self, seconds=90):
        deadline = time.monotonic() + seconds
        while int(self.call("pscan/view/recordsToScan").get("recordsToScan", 0)) > 0 and time.monotonic() < deadline:
            sleep(1)


def default_client():
    if not settings.ZAP_API_KEY:
        raise ToolError("ZAP is not configured (ZAP_API_KEY is not set for the worker).")
    return httpx.Client(base_url=settings.ZAP_URL, headers={"X-ZAP-API-Key": settings.ZAP_API_KEY},
                        timeout=httpx.Timeout(60.0, connect=5.0), trust_env=False)


@contextmanager
def zap_lock(owner):
    token, deadline = f"{owner}:{uuid.uuid4()}", time.monotonic() + LOCK_WAIT
    while not cache.add(LOCK_KEY, token, timeout=LOCK_TTL):
        if time.monotonic() > deadline:
            raise ToolError("ZAP is busy with another scan. Try again in a few minutes.")
        sleep(3)
    try:
        yield
    finally:
        if cache.get(LOCK_KEY) == token:
            cache.delete(LOCK_KEY)


def context_regex(url: str) -> str:
    """Only the registered target (and paths below it). ZAP matches include rules against full URLs."""
    base = url.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    return "^" + re.escape(base) + r"(?:[/?#].*)?$"


def configure(zap: ZapClient):
    for path, value in (
        ("spider/action/setOptionMaxDuration", settings.ZAP_SPIDER_MINUTES),
        ("spider/action/setOptionMaxDepth", 5),
        ("spider/action/setOptionThreadCount", settings.ZAP_THREADS_PER_HOST),
        ("ascan/action/setOptionMaxScanDurationInMins", settings.ZAP_ASCAN_MINUTES),
        ("ascan/action/setOptionMaxRuleDurationInMins", max(1, settings.ZAP_ASCAN_MINUTES // 3)),
        ("ascan/action/setOptionThreadPerHost", settings.ZAP_THREADS_PER_HOST),
    ):
        zap.call(path, Integer=value)
    zap.call("spider/action/setOptionProcessForm", Boolean="true")
    zap.call("spider/action/setOptionPostForm", Boolean="true")


def collect_alerts(zap: ZapClient, base_url: str):
    alerts, start = [], 0
    while len(alerts) < MAX_ALERTS:
        page = zap.call("core/view/alerts", baseurl=base_url, start=start, count=500).get("alerts", [])
        alerts.extend(page)
        if len(page) < 500:
            break
        start += 500
    return alerts[:MAX_ALERTS]


def collect_messages(zap: ZapClient, alerts):
    """HTTP request/response evidence for the most severe alerts (Screen 3, left pane)."""
    order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
    ids = []
    for a in sorted(alerts, key=lambda a: order.get(a.get("risk"), 9)):
        mid = str(a.get("messageId", ""))
        if mid and mid not in ids:
            ids.append(mid)
        if len(ids) >= MAX_MESSAGES:
            break
    out = {}
    for mid in ids:
        try:
            out[mid] = zap.call("core/view/message", id=mid).get("message", {})
        except ZapError:
            continue  # evidence is best-effort
    return out


def run(*, run, scan, target, lab, prev_index, client_factory=None, **_):
    tag = f"sf-{scan.id}"
    host = urlsplit(target.url).hostname
    started = time.monotonic()
    with (client_factory or default_client)() as http_client, zap_lock(scan.id):
        zap = ZapClient(http_client)
        zap.call("core/action/newSession", name=tag, overwrite="true")
        for rule in zap.call("network/view/getRateLimitRules").get("getRateLimitRules", []):
            desc = rule.get("description", "") if isinstance(rule, dict) else ""
            if desc.startswith("sf-"):  # leftovers from a crashed scan
                zap.call("network/action/removeRateLimitRule", description=desc)
        configure(zap)
        zap.call("network/action/addRateLimitRule", description=tag, enabled="true", matchRegex="false",
                 matchString=host, requestsPerSecond=settings.ZAP_MAX_RPS, groupBy="host")
        try:
            ctx_id = zap.call("context/action/newContext", contextName=tag)["contextId"]
            zap.call("context/action/includeInContext", contextName=tag, regex=context_regex(target.url))

            spider_id = zap.call("spider/action/scan", url=target.url, recurse="true", contextName=tag,
                                 subtreeOnly="true")["scan"]
            spider_pct = zap.wait("spider/view/status", spider_id, settings.ZAP_SPIDER_MINUTES, "spider/action/stop")
            urls = zap.call("spider/view/results", scanId=spider_id).get("results", [])
            zap.wait_passive()

            ascan = zap.call("ascan/action/scan", url=target.url, recurse="true", inScopeOnly="false",
                             contextId=ctx_id, **({"scanPolicyName": settings.ZAP_SCAN_POLICY}
                                                  if settings.ZAP_SCAN_POLICY else {}))
            ascan_pct = zap.wait("ascan/view/status", ascan["scan"], settings.ZAP_ASCAN_MINUTES, "ascan/action/stop")
            zap.wait_passive()

            alerts = collect_alerts(zap, target.url.split("?", 1)[0])
            messages = collect_messages(zap, alerts)
        finally:
            try:
                zap.call("network/action/removeRateLimitRule", description=tag)
            except ZapError:
                pass

    skip = HEADER_COOKIE_PLUGINS if "HEADERS" in (scan.scan_types or []) else ()
    findings = normalize_alerts(alerts, messages, skip_plugins=skip)
    for f in findings:
        services.record_finding(scan, prev_index, language=scan.project.language or "", **f)
    risks = {}
    for a in alerts:
        risks[a.get("risk", "?")] = risks.get(a.get("risk", "?"), 0) + 1
    return {
        "zap_session": tag,
        "spider": {"percent": spider_pct, "urls_found": len(urls), "urls": urls[:200]},
        "active_scan": {"percent": ascan_pct, "completed": ascan_pct >= 100},
        "alerts_total": len(alerts), "alerts_by_risk": risks, "findings_recorded": len(findings),
        "header_cookie_alerts_left_to_headers_tool": bool(skip),
        "limits": {"requests_per_second": settings.ZAP_MAX_RPS, "threads_per_host": settings.ZAP_THREADS_PER_HOST,
                   "spider_minutes": settings.ZAP_SPIDER_MINUTES, "ascan_minutes": settings.ZAP_ASCAN_MINUTES},
        "duration_seconds": round(time.monotonic() - started, 1),
        "alerts": [{k: a.get(k) for k in ("pluginId", "alert", "risk", "confidence", "cweid", "url", "param")}
                   for a in alerts[:500]],
    }
