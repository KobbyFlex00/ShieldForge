"""SEMGREP tool (SAST, Doc 02 Sections 2 and 8).

Prepares the project's source workspace (the uploaded ZIP, or a fresh shallow Git clone), then asks the
restricted Semgrep runner service to scan it. Findings are not recorded here: they are kept in raw_output
and recorded by services.correlate_and_record() once every tool has run, so DAST and SAST results can be
merged first (correlation needs the raw per-line results, before same-file findings are de-duplicated).
"""
from __future__ import annotations

import os

import httpx
from django.conf import settings

from apps.projects import source
from apps.projects.models import Project
from sfcore.semgrep_normalize import normalize_results

from ..services import ToolError


def scan_workspace(scan) -> str:
    """Deterministic clone location, so the pipeline can always clean it up (even after a crash)."""
    return f"{scan.project_id}/scan-{scan.id}"


def prepare_workspace(scan) -> str:
    project = scan.project
    try:
        if project.repo_type == Project.RepoType.ZIP:
            rel = source.zip_workspace(project.id)
            if not os.path.isdir(source.abs_path(rel)):
                raise ToolError("The uploaded source archive is missing. Upload the ZIP again.")
            return rel
        if project.repo_type == Project.RepoType.GIT and project.repo_location:
            return source.clone_git(project.id, scan.id, project.repo_location)
    except source.SourceError as exc:
        raise ToolError(str(exc)) from None
    raise ToolError("No source code is linked to this project. Add a Git URL or upload a ZIP to enable SAST.")


def default_client():
    return httpx.Client(base_url=settings.SEMGREP_URL, timeout=httpx.Timeout(900.0, connect=5.0), trust_env=False)


def run(*, run, scan, client_factory=None, **_):
    rel = prepare_workspace(scan)
    try:
        with (client_factory or default_client)() as client:
            resp = client.post("/scan", json={"workspace": rel})
    except httpx.HTTPError:
        raise ToolError("The Semgrep runner is not reachable.") from None
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if resp.status_code != 200:
        raise ToolError(f"Semgrep failed: {body.get('error') or resp.status_code}")
    findings = normalize_results(body.get("results"), scan.project.language or "")
    for f in findings:
        f["vulnerable_snippet"] = source.read_lines(rel, f["file_path"], f["line_number"], f["end_line"], context=2)[:4000]
    return {
        "workspace": rel,
        "semgrep_version": body.get("version"),
        "files_scanned": body.get("scanned"),
        "errors": body.get("errors", []),
        "results_total": len(body.get("results") or []),
        "findings": findings,  # recorded by services.correlate_and_record()
    }
