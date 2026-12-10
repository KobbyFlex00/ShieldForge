"""Nmap XML (-oX) -> network services and findings (Doc 02, Sections 2 and 4). Pure Python, no I/O."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import List, Optional

from .severity import RISKY_PORTS, nmap_severity

MAX_XML = 2 * 1024 * 1024

# What an exposed risky port usually is, for the finding title and guidance.
RISKY_NAMES = {23: "Telnet", 1433: "Microsoft SQL Server", 2375: "Docker API (unencrypted)", 3306: "MySQL",
               3389: "Remote Desktop (RDP)", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}


class NmapParseError(ValueError):
    pass


@dataclass
class Service:
    host: str
    port: int
    protocol: str
    state: str
    service_name: str
    service_version: str


def parse(xml_text: str, host_label: str) -> List[Service]:
    """Open ports from Nmap XML. `host_label` is the registered hostname (Nmap only saw the pinned IP)."""
    if len(xml_text or "") > MAX_XML:
        raise NmapParseError("Nmap output is too large.")
    # Nmap emits a plain <!DOCTYPE nmaprun>; entity declarations never appear in real output, and refusing
    # them means no entity expansion (billion laughs) is ever attempted on tool output.
    if "<!ENTITY" in (xml_text or "") or re.search(r"<!DOCTYPE[^>]*\[", xml_text or ""):
        raise NmapParseError("Unexpected DTD in Nmap output.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        raise NmapParseError("Nmap output is not valid XML.") from None
    out: List[Service] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        try:
            number = int(port.get("portid", ""))
        except ValueError:
            continue
        if not 1 <= number <= 65535:
            continue
        svc = port.find("service")
        name = (svc.get("name", "") if svc is not None else "")[:60]
        version = " ".join(v for v in ((svc.get("product", ""), svc.get("version", ""), svc.get("extrainfo", ""))
                                       if svc is not None else ()) if v)[:120]
        out.append(Service(host_label[:255], number, (port.get("protocol") or "tcp")[:5], "open", name, version))
    return out


def finding_for(svc: Service, expected_port: Optional[int] = None) -> dict:
    """Finding fields for an open port. Risky admin/database ports are MEDIUM, everything else INFO;
    the target's own web port is expected and always INFO."""
    risky = svc.port in RISKY_PORTS and svc.port != expected_port
    severity = "MEDIUM" if risky else nmap_severity(0)
    what = RISKY_NAMES.get(svc.port) or svc.service_name or "unknown service"
    label = f"{svc.port}/{svc.protocol}"
    if risky:
        title = f"Exposed {what} port {label}"
        guidance = (f"{what} is reachable from the network on {label}. Database, cache and remote-administration "
                    "services should not be exposed: bind them to localhost or a private network, put them behind "
                    "a firewall or security group, and require authentication.")
    else:
        title = f"Open port {label} ({what})"
        guidance = ("Informational: an open service was discovered. Confirm it is intended to be public and "
                    "keep it patched; close it if it is not needed.")
    return {
        "title": title[:200],
        "cwe_id": "CWE-284" if risky else "",
        "owasp_category": "A05:2021 Security Misconfiguration" if risky else "",
        "severity": severity,
        "confidence": "HIGH",
        "source_tools": ["NMAP"],
        "endpoint_url": f"tcp://{svc.host}:{svc.port}",
        "parameter": label,
        "http_evidence": {"source": "NMAP", "host": svc.host, "port": svc.port, "protocol": svc.protocol,
                          "state": svc.state, "service": svc.service_name, "version": svc.service_version},
        "remediation_guidance": guidance,
    }
