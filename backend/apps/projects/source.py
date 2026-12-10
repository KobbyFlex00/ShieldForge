"""Per-project source workspaces (Doc 02, Section 8).

Layout under SOURCE_ROOT (a Docker volume, mounted read-only into the Semgrep runner):
    <project_id>/current/          the extracted ZIP upload (replaced atomically on re-upload)
    <project_id>/scan-<scan_id>/   a shallow Git clone for one scan, deleted when the scan ends
Source code is only ever read: never imported, built or executed.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
from urllib.parse import urlsplit

from django.conf import settings

from sfcore.archive import ArchiveError, extract_zip


class SourceError(Exception):
    """User-facing source intake problem."""


def _root():
    return os.path.realpath(settings.SOURCE_ROOT)


def project_dir(project_id):
    return os.path.join(_root(), str(project_id))


def abs_path(rel):
    """Absolute path of a workspace given relative to SOURCE_ROOT; refuses anything outside it."""
    path = os.path.realpath(os.path.join(_root(), rel))
    if not path.startswith(_root() + os.sep):
        raise SourceError("Invalid workspace path.")
    return path


def has_source(project):
    """Can a SAST scan run? A Git URL, or an uploaded ZIP that is still on disk."""
    if project.repo_type == "GIT":
        return bool(project.repo_location)
    if project.repo_type == "ZIP":
        return os.path.isdir(abs_path(zip_workspace(project.id)))
    return False


def remove_project_sources(project_id):
    shutil.rmtree(project_dir(project_id), ignore_errors=True)


def zip_workspace(project_id):
    return f"{project_id}/current"


def install_zip(project_id, fileobj):
    """Extract an upload into a fresh directory, then swap it in, so a bad upload never damages the
    current source and a scan never sees a half-extracted tree."""
    pdir = project_dir(project_id)
    os.makedirs(pdir, exist_ok=True)
    tmp = os.path.join(pdir, f".upload-{uuid.uuid4().hex}")
    os.mkdir(tmp)
    try:
        stats = extract_zip(fileobj, tmp, max_files=settings.SOURCE_MAX_FILES, max_bytes=settings.SOURCE_MAX_BYTES)
    except ArchiveError as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        raise SourceError(str(exc)) from None
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    current = os.path.join(pdir, "current")
    old = os.path.join(pdir, f".old-{uuid.uuid4().hex}")
    if os.path.exists(current):
        os.rename(current, old)
    os.rename(tmp, current)
    shutil.rmtree(old, ignore_errors=True)
    return stats


def check_git_url(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() not in settings.GIT_HOST_ALLOWLIST:
        raise SourceError("Git sources must be https:// URLs on: " + ", ".join(settings.GIT_HOST_ALLOWLIST))
    if parts.username or parts.password or parts.port not in (None, 443):
        raise SourceError("Credentials or custom ports in the Git URL are not allowed.")


def clone_git(project_id, scan_id, url):
    """Shallow, read-only clone of a public repository on an allowlisted host. Returns the workspace."""
    check_git_url(url)  # the allowlist may have changed since the project was registered
    rel = f"{project_id}/scan-{scan_id}"
    dest = abs_path(rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    with tempfile.TemporaryDirectory() as home:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home,
            "GIT_TERMINAL_PROMPT": "0",  # never wait for credentials: private repos simply fail
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_LFS_SKIP_SMUDGE": "1",
        }
        cmd = ["git",
               "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",  # no file://, ssh://, ext::
               "-c", "http.followRedirects=false",   # an allowlisted host cannot bounce us somewhere else
               "-c", "core.symlinks=false",          # symlinks become plain files: nothing points outside
               "-c", f"core.hooksPath={os.devnull}", "-c", "submodule.recurse=false",
               "clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules", "--quiet",
               "--", url, dest]
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=settings.GIT_CLONE_TIMEOUT)
        except subprocess.TimeoutExpired:
            shutil.rmtree(dest, ignore_errors=True)
            raise SourceError(f"Git clone took longer than {settings.GIT_CLONE_TIMEOUT} seconds.") from None
    if proc.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        detail = (proc.stderr or "").strip().splitlines()
        reason = detail[-1][:300] if detail else "unknown error"
        raise SourceError(f"Git clone failed (is the repository public?): {reason}")
    shutil.rmtree(os.path.join(dest, ".git"), ignore_errors=True)
    files = total = 0
    for dirpath, dirnames, filenames in os.walk(dest):
        files += len(filenames)
        total += sum(os.path.getsize(os.path.join(dirpath, f)) for f in filenames)
        if files > settings.SOURCE_MAX_FILES or total > settings.SOURCE_MAX_BYTES:
            shutil.rmtree(dest, ignore_errors=True)
            raise SourceError("Repository is too large to scan "
                              f"(limits: {settings.SOURCE_MAX_FILES} files, {settings.SOURCE_MAX_BYTES // 2**20} MB).")
    return rel


def remove_scan_workspace(rel):
    if rel and "/scan-" in rel:
        path = abs_path(rel)
        shutil.rmtree(path, ignore_errors=True)
        try:
            os.rmdir(os.path.dirname(path))  # the project folder, only if nothing else (e.g. a ZIP) is left
        except OSError:
            pass


def read_sources(rel, suffix, max_files=2000, max_bytes=512 * 1024):
    """{relative path: text} for files with `suffix`, for route resolution. Paths use forward slashes."""
    base = abs_path(rel)
    out = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "venv", ".venv", "vendor")]
        for name in filenames:
            if not name.endswith(suffix):
                continue
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or os.path.getsize(full) > max_bytes:
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                out[os.path.relpath(full, base).replace(os.sep, "/")] = fh.read()
            if len(out) >= max_files:
                return out
    return out


def list_files(rel, max_files=20000):
    base = abs_path(rel)
    out = []
    for dirpath, _, filenames in os.walk(base):
        out.extend(os.path.relpath(os.path.join(dirpath, f), base).replace(os.sep, "/") for f in filenames)
        if len(out) >= max_files:
            break
    return out


def read_file(rel, file_path, max_bytes=512 * 1024):
    """Text of one file inside a workspace; '' if missing, too large, or outside the workspace."""
    try:
        path = abs_path(f"{rel}/{file_path}")
        if os.path.islink(path) or os.path.getsize(path) > max_bytes:
            return ""
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (OSError, SourceError):
        return ""


def read_lines(rel, file_path, start, end, context=0):
    """Source lines [start-context, end+context] (1-based) of a file inside a workspace; '' if unavailable."""
    try:
        path = abs_path(f"{rel}/{file_path}")
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except (OSError, SourceError):
        return ""
    lo, hi = max(1, start - context), min(len(lines), (end or start) + context)
    return "\n".join(lines[lo - 1:hi])
