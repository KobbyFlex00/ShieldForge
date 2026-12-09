"""Stable finding identity (Doc 02, Section 5). The line number is deliberately excluded."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def normalize_cwe(cwe) -> str:
    m = re.search(r"(\d+)", str(cwe or ""))
    return f"CWE-{int(m.group(1))}" if m else ""


def normalize_endpoint(value) -> str:
    """URL or route pattern -> lowercase path with numeric/UUID/<var> segments collapsed to {id}."""
    if not value:
        return ""
    text = str(value).strip()
    if "://" in text:
        path = urlsplit(text).path
    else:
        path = text.split("?", 1)[0].split("#", 1)[0]
    segments = []
    for seg in path.split("/"):
        if not seg:
            continue
        if seg.isdigit() or _UUID.fullmatch(seg) or (seg.startswith("<") and seg.endswith(">")) or (
            seg.startswith("{") and seg.endswith("}")
        ):
            seg = "{id}"
        segments.append(seg.lower())
    return "/" + "/".join(segments)


def normalize_file(path) -> str:
    if not path:
        return ""
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def fingerprint(cwe_id, endpoint, parameter, file_path) -> str:
    parts = [
        normalize_cwe(cwe_id),
        normalize_endpoint(endpoint),
        str(parameter or "").strip().lower(),
        normalize_file(file_path),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
