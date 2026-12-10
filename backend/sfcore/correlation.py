"""DAST + SAST correlation (Doc 02, Section 5). Pure Python, no Django.

Route resolution:
  * PHP: URL path -> file path under the repo root.
  * Python: Flask @app.route/@bp.get decorators and Django urls.py `path()` entries -> handler function.
Known limits (Phase 3 work): Django include() prefixes and re_path() regex routes are not resolved.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, Iterable, List, Optional

from .fingerprint import fingerprint, normalize_endpoint, normalize_file
from .severity import max_severity, promote_if_correlated, rank

CWE_FAMILIES = [{89, 564}, {79, 80, 83, 87}, {78, 77}, {22, 23, 36}, {614}, {1004}]
_FLASK_METHODS = {"route", "get", "post", "put", "delete", "patch"}


def cwe_number(cwe) -> Optional[int]:
    m = re.search(r"(\d+)", str(cwe or ""))
    return int(m.group(1)) if m else None


def same_cwe_family(a, b) -> bool:
    na, nb = cwe_number(a), cwe_number(b)
    if na is None or nb is None:
        return False
    return na == nb or any(na in fam and nb in fam for fam in CWE_FAMILIES)


@dataclass
class Finding:
    title: str
    severity: str
    source_tools: List[str]
    cwe_id: Optional[str] = None
    confidence: str = "MEDIUM"
    endpoint_url: Optional[str] = None
    parameter: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    language: Optional[str] = None
    owasp_category: Optional[str] = None
    http_evidence: Optional[dict] = None
    vulnerable_snippet: Optional[str] = None
    fingerprint: str = ""


@dataclass(frozen=True)
class Handler:
    file: str
    name: str
    start: int
    end: Optional[int]  # None = whole file


# ---------------------------------------------------------------- Python route extraction
def index_python_functions(sources: Dict[str, str]) -> Dict[str, List[Handler]]:
    index: Dict[str, List[Handler]] = {}
    for path, code in sources.items():
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                index.setdefault(node.name, []).append(
                    Handler(normalize_file(path), node.name, node.lineno, getattr(node, "end_lineno", None))
                )
    return index


def _first_str_arg(call: ast.Call) -> Optional[str]:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return None


def extract_flask_routes(sources: Dict[str, str]) -> Dict[str, Handler]:
    routes: Dict[str, Handler] = {}
    for path, code in sources.items():
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in _FLASK_METHODS
                ):
                    route = _first_str_arg(dec)
                    if route:
                        routes[normalize_endpoint(route)] = Handler(
                            normalize_file(path), node.name, node.lineno, getattr(node, "end_lineno", None)
                        )
    return routes


def extract_django_routes(sources: Dict[str, str], fn_index: Dict[str, List[Handler]]) -> Dict[str, Handler]:
    routes: Dict[str, Handler] = {}
    for path, code in sources.items():
        if not path.replace("\\", "/").endswith("urls.py"):
            continue
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "path"):
                continue
            route = _first_str_arg(node)
            if route is None or len(node.args) < 2:
                continue
            view = node.args[1]
            name = view.attr if isinstance(view, ast.Attribute) else view.id if isinstance(view, ast.Name) else None
            if name and fn_index.get(name):
                routes[normalize_endpoint("/" + route)] = fn_index[name][0]
    return routes


def build_python_route_map(sources: Dict[str, str]) -> Dict[str, Handler]:
    routes = extract_flask_routes(sources)
    routes.update(extract_django_routes(sources, index_python_functions(sources)))
    return routes


# ---------------------------------------------------------------- resolution
def resolve_php(endpoint_url: str, repo_files: Iterable[str]) -> Optional[Handler]:
    files = [normalize_file(f) for f in repo_files]
    rel = normalize_endpoint(endpoint_url).strip("/")
    candidates = ["index.php"] if not rel else [rel, rel + ".php", rel + "/index.php"]
    for cand in candidates:
        if cand in files:
            return Handler(cand, "", 1, None)
    for cand in candidates:
        for f in files:
            if f.endswith("/" + cand):
                return Handler(f, "", 1, None)
    return None


def make_resolver(language: str, repo_files: Iterable[str] = (), python_sources: Optional[Dict[str, str]] = None):
    lang = (language or "").upper()
    if lang == "PHP":
        files = list(repo_files)
        return lambda url: resolve_php(url, files)
    if lang == "PYTHON":
        routes = build_python_route_map(python_sources or {})
        return lambda url: routes.get(normalize_endpoint(url))
    return lambda url: None


# ---------------------------------------------------------------- correlation
def match(
    dast: List[Finding],
    sast: List[Finding],
    resolve: Callable[[str], Optional[Handler]],
) -> List[Optional[int]]:
    """For each DAST finding, the index of the SAST finding it correlates with (or None).
    Several DAST findings may match the same SAST finding (e.g. two injectable parameters, one query)."""
    out: List[Optional[int]] = []
    for d in dast:
        handler = resolve(d.endpoint_url) if d.endpoint_url else None
        match_idx = None
        if handler is not None:
            candidates = []
            for i, s in enumerate(sast):
                if normalize_file(s.file_path) != handler.file or not same_cwe_family(d.cwe_id, s.cwe_id):
                    continue
                if handler.end is not None and s.line_number is not None and not (
                    handler.start <= s.line_number <= handler.end
                ):
                    continue
                candidates.append((s.line_number or 0, i))
            if candidates:
                match_idx = min(candidates)[1]
        out.append(match_idx)
    return out


def correlate(
    dast: List[Finding],
    sast: List[Finding],
    resolve: Callable[[str], Optional[Handler]],
) -> List[Finding]:
    consumed = set()
    out: List[Finding] = []
    for d, match_idx in zip(dast, match(dast, sast, resolve)):
        if match_idx is None:
            out.append(replace(d, confidence=d.confidence if d.confidence != "VERIFIED_CORRELATED" else "MEDIUM"))
            continue
        s = sast[match_idx]
        consumed.add(match_idx)
        confidence = "VERIFIED_CORRELATED"
        base = max_severity(d.severity, s.severity)
        out.append(
            Finding(
                title=d.title,
                severity=promote_if_correlated(base, confidence),
                source_tools=sorted(set(d.source_tools) | set(s.source_tools)),
                cwe_id=d.cwe_id or s.cwe_id,
                confidence=confidence,
                endpoint_url=d.endpoint_url,
                parameter=d.parameter,
                file_path=s.file_path,
                line_number=s.line_number,
                language=s.language or d.language,
                owasp_category=d.owasp_category or s.owasp_category,
                http_evidence=d.http_evidence,
                vulnerable_snippet=s.vulnerable_snippet,
            )
        )
    for i, s in enumerate(sast):
        if i not in consumed:
            out.append(replace(s, confidence=s.confidence if s.confidence != "VERIFIED_CORRELATED" else "MEDIUM"))
    return out


def assign_fingerprints(findings: List[Finding]) -> List[Finding]:
    for f in findings:
        f.fingerprint = fingerprint(f.cwe_id, f.endpoint_url, f.parameter, f.file_path)
    return findings


def dedupe(findings: List[Finding]) -> List[Finding]:
    """Collapse findings that share a fingerprint, keeping the most severe / most confident."""
    best: Dict[str, Finding] = {}
    for f in assign_fingerprints(findings):
        cur = best.get(f.fingerprint)
        if cur is None or (rank(f.severity), f.confidence == "VERIFIED_CORRELATED") > (
            rank(cur.severity), cur.confidence == "VERIFIED_CORRELATED"
        ):
            best[f.fingerprint] = f
    return list(best.values())
