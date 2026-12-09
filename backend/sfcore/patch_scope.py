"""Which findings the Patch Generator may auto-fix (Doc 02, Section 6)."""
from __future__ import annotations

import re

# Canonical CWE per family; related CWEs fold into it.
_CANONICAL = {89: 89, 564: 89, 79: 79, 80: 79, 83: 79, 87: 79, 78: 78, 77: 78, 614: 614, 1004: 614}
PATCHABLE_CWES = frozenset(f"CWE-{n}" for n in set(_CANONICAL.values()))
PATCHABLE_LANGUAGES = frozenset({"PHP", "PYTHON"})


def canonical_cwe(cwe_id) -> str | None:
    m = re.search(r"(\d+)", str(cwe_id or ""))
    if not m:
        return None
    n = _CANONICAL.get(int(m.group(1)))
    return f"CWE-{n}" if n else None


def is_patchable(cwe_id, language) -> bool:
    return canonical_cwe(cwe_id) is not None and str(language or "").upper() in PATCHABLE_LANGUAGES
