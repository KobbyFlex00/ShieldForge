"""Restricted Semgrep runner (Doc 02, Sections 8-9).

A tiny HTTP service on an internal network that only the Celery worker can reach. It accepts one thing:
"scan this workspace under /sources with the bundled rules". The worker never gets a shell, the Docker
socket is never mounted, source is mounted read-only, and the container has no internet access.
Requests are handled one at a time (single-threaded server). Standard library only.
"""
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

SOURCES = os.path.realpath(os.environ.get("SOURCES", "/sources"))
RULES = os.environ.get("RULES", "/runner/rules")
TIMEOUT = int(os.environ.get("SEMGREP_TIMEOUT", "600"))
MAX_BODY = 4096
EXCLUDES = ["node_modules", "vendor", ".git", "venv", ".venv", "*.min.js", "tests", "test"]


def scan(rel):
    target = os.path.realpath(os.path.join(SOURCES, rel))
    if not target.startswith(SOURCES + os.sep) or not os.path.isdir(target):
        return 400, {"error": "Workspace not found."}
    cmd = ["semgrep", "scan", "--config", RULES, "--json", "--metrics=off", "--disable-version-check",
           "--no-git-ignore", "--timeout", "30", "--max-target-bytes", "1000000", "--jobs", "2", "--quiet"]
    for ex in EXCLUDES:
        cmd += ["--exclude", ex]
    try:
        proc = subprocess.run(cmd + ["."], cwd=target, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 504, {"error": f"Semgrep took longer than {TIMEOUT} seconds."}
    try:
        out = json.loads(proc.stdout or "{}")
    except ValueError:
        return 502, {"error": "Semgrep produced no readable output.", "stderr": proc.stderr[-1000:]}
    if proc.returncode not in (0, 1) and not out.get("results"):  # 1 = findings present
        return 502, {"error": f"Semgrep exited with code {proc.returncode}.", "stderr": proc.stderr[-1000:]}
    return 200, {
        "version": out.get("version"),
        "results": out.get("results", []),
        "errors": [{k: e.get(k) for k in ("type", "level", "message", "path")} for e in out.get("errors", [])][:50],
        "scanned": len((out.get("paths") or {}).get("scanned", [])),
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True})
        self._send(404, {"error": "Not found."})

    def do_POST(self):
        if self.path != "/scan":
            return self._send(404, {"error": "Not found."})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            return self._send(400, {"error": "Bad request."})
        try:
            rel = json.loads(self.rfile.read(length))["workspace"]
            assert isinstance(rel, str) and rel and "\x00" not in rel
        except Exception:
            return self._send(400, {"error": "Bad request."})
        self._send(*scan(rel))

    def log_message(self, fmt, *args):  # one line per request, no bodies
        print(f"{self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
