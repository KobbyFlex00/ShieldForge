"""Restricted Nmap runner (Doc 02, Sections 2 and 9).

Accepts exactly one request shape from the worker: {"ip": <one IP literal>, "ports": [n, ...], "max_rate": n}.
The worker resolves and scope-checks the target first and sends the pinned IP, so the runner never does
DNS itself (-n) and cannot be pointed at a hostname. Only TCP connect scans (-sT) run, as a non-root
user with no capabilities.

The listener binds only to this container's address on the internal control network (BIND_HOST, a
network alias that exists only there). Scan targets share the scan network with this container but
cannot even open a connection to the listener, so a scanned app cannot turn the runner against anything.
Standard library only; requests are handled one at a time.
"""
import ipaddress
import json
import os
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

TIMEOUT = int(os.environ.get("NMAP_TIMEOUT", "300"))
MAX_BODY = 1024


def scan(ip, ports, max_rate):
    cmd = ["nmap", "-sT", "-Pn", "-n", "-sV", "--version-intensity", "2", "-p", ",".join(map(str, ports)),
           "--max-rate", str(max_rate), "--max-retries", "1", "--host-timeout", f"{TIMEOUT - 30}s",
           "--unprivileged", "-oX", "-"]
    if ip.version == 6:
        cmd.append("-6")
    try:
        proc = subprocess.run(cmd + ["--", str(ip)], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 504, {"error": f"Nmap took longer than {TIMEOUT} seconds."}
    if proc.returncode != 0 or not proc.stdout.strip():
        return 502, {"error": f"Nmap exited with code {proc.returncode}.", "stderr": proc.stderr[-500:]}
    return 200, {"xml": proc.stdout, "command": " ".join(cmd[:-1] + ["--", str(ip)])}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"error": "Not found."})

    def do_POST(self):
        if self.path != "/scan":
            return self._send(404, {"error": "Not found."})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            return self._send(400, {"error": "Bad request."})
        try:
            body = json.loads(self.rfile.read(length))
            ip = ipaddress.ip_address(body["ip"])  # one literal address: no names, ranges or CIDR blocks
            ports = sorted({int(p) for p in body["ports"]})
            max_rate = int(body.get("max_rate", 100))
            assert 1 <= len(ports) <= 1000 and all(1 <= p <= 65535 for p in ports) and 1 <= max_rate <= 500
        except Exception:
            return self._send(400, {"error": "Bad request."})
        self._send(*scan(ip, ports, max_rate))

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    bind = socket.gethostbyname(os.environ["BIND_HOST"])  # fails closed: no alias, no listener
    print(f"nmap runner listening on {bind}:8091", flush=True)
    HTTPServer((bind, 8091), Handler).serve_forever()
