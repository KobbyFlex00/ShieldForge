"""Network checks used for ownership verification. Callers must run scope validation first."""
import urllib.error
import urllib.request

TIMEOUT = 5
MAX_BODY = 2048


def dns_txt_lookup(name):
    import dns.resolver  # dnspython

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=TIMEOUT)
    except Exception:
        return []
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect could point at an internal address; treat it as a failed check


def http_fetch(url):
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "ShieldForge-Verifier/1.1"})
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(MAX_BODY).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, ""
