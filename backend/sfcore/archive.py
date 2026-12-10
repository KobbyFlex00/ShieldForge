"""Safe ZIP extraction for source uploads (Doc 02, Section 8). Pure Python, no Django.

Rejects the whole archive (never silently skips) on: path traversal, absolute or drive paths, symlinks,
encrypted members, duplicate names, too many files, or too many expanded bytes. Sizes are counted while
streaming, so a forged header cannot hide a zip bomb.
"""
from __future__ import annotations

import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Optional

SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "__MACOSX"})
CHUNK = 64 * 1024


class ArchiveError(ValueError):
    pass


@dataclass
class ExtractStats:
    files: int = 0
    bytes: int = 0
    skipped: int = 0


def member_path(name: str) -> Optional[str]:
    """Safe relative path for a ZIP member, None for a directory entry. Raises ArchiveError if unsafe."""
    if "\x00" in name:
        raise ArchiveError("Archive contains an invalid file name.")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        raise ArchiveError(f"Archive contains an absolute path: {name[:100]}")
    parts = [p for p in PurePosixPath(norm).parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ArchiveError(f"Archive contains a path traversal entry: {name[:100]}")
    if norm.endswith("/") or not parts:
        return None
    return "/".join(parts)


def extract_zip(fileobj, dest: str, *, max_files: int, max_bytes: int) -> ExtractStats:
    """Extract into `dest` (an existing, empty directory)."""
    try:
        zf = zipfile.ZipFile(fileobj)
    except (zipfile.BadZipFile, OSError):
        raise ArchiveError("The upload is not a valid ZIP archive.") from None
    stats = ExtractStats()
    root = os.path.realpath(dest)
    with zf:
        for info in zf.infolist():
            rel = member_path(info.filename)
            if rel is None:
                continue
            if info.flag_bits & 0x1:
                raise ArchiveError("Encrypted archives are not supported.")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ArchiveError(f"Archive contains a symbolic link: {rel[:100]}")
            if any(p in SKIP_DIRS for p in rel.split("/")[:-1]):
                stats.skipped += 1
                continue
            stats.files += 1
            if stats.files > max_files:
                raise ArchiveError(f"Archive has more than {max_files} files.")
            target = os.path.realpath(os.path.join(root, rel))
            if not target.startswith(root + os.sep):  # belt and braces after member_path()
                raise ArchiveError(f"Archive entry escapes the workspace: {rel[:100]}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            try:
                out = open(target, "xb")  # never overwrite: duplicate names are rejected
            except FileExistsError:
                raise ArchiveError(f"Archive contains a duplicate entry: {rel[:100]}") from None
            with out, zf.open(info) as src:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    stats.bytes += len(chunk)
                    if stats.bytes > max_bytes:
                        raise ArchiveError(f"Archive expands to more than {max_bytes // (1024 * 1024)} MB.")
                    out.write(chunk)
    if stats.files == 0:
        raise ArchiveError("The archive contains no files.")
    return stats
