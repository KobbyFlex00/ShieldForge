"""Ownership verification logic (Doc 01 FR-01, Doc 02 Section 7). Network I/O is injected."""
from __future__ import annotations

import hmac
import re
import secrets
from typing import Callable, Iterable, Tuple
from urllib.parse import urlsplit

TXT_PREFIX = "_shieldforge-verify"
_TOKEN = re.compile(r"[0-9a-f]{32}")


def new_token() -> str:
    return secrets.token_hex(16)


def _check_token_format(token: str) -> None:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ValueError("Invalid verification token.")


def txt_record_name(host: str) -> str:
    return f"{TXT_PREFIX}.{host}"


def txt_record_value(token: str) -> str:
    _check_token_format(token)
    return f"shieldforge-verify={token}"


def file_path(token: str) -> str:
    _check_token_format(token)
    return f"/.well-known/shieldforge-{token}.txt"


def check_dns_txt(host: str, token: str, txt_lookup: Callable[[str], Iterable[str]]) -> bool:
    expected = txt_record_value(token)
    for value in txt_lookup(txt_record_name(host)):
        if hmac.compare_digest(str(value).strip().strip('"'), expected):
            return True
    return False


def check_file_token(base_url: str, token: str, fetch: Callable[[str], Tuple[int, str]]) -> bool:
    parts = urlsplit(base_url)
    url = f"{parts.scheme}://{parts.netloc}{file_path(token)}"
    status, body = fetch(url)
    return status == 200 and hmac.compare_digest(body.strip(), token)
