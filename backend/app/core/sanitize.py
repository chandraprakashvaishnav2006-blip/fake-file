"""Filename, path, and extension sanitization helpers."""

from __future__ import annotations

import os
import re

_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def sanitize_filename(filename: str) -> str:
    """Return a safe basename stripped of directory traversal and control characters."""
    if not filename:
        return "unnamed_file"
    # Normalize Windows and POSIX separators before taking basename
    normalized = filename.replace("\\", "/").split("/")[-1]
    normalized = normalized.replace("\x00", "").strip()
    cleaned = _UNSAFE_CHARS_RE.sub("_", normalized)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("._")
    if not cleaned:
        return "unnamed_file"
    # Preserve extension if truncated
    if len(cleaned) > 200:
        stem, ext = os.path.splitext(cleaned)
        cleaned = f"{stem[:200 - len(ext)]}{ext}"
    return cleaned


def sanitize_relative_path(relative_path: str | None) -> str | None:
    """Sanitize a client-supplied folder relative path for safe display-only storage."""
    if not relative_path:
        return None
    normalized = relative_path.replace("\\", "/").replace("\x00", "").strip("/")
    parts: list[str] = []
    for segment in normalized.split("/"):
        seg = segment.strip()
        if not seg or seg in (".", ".."):
            continue
        safe_seg = _UNSAFE_CHARS_RE.sub("_", seg).strip("_")
        if safe_seg:
            parts.append(safe_seg)
    if not parts:
        return None
    joined = "/".join(parts)
    return joined[:1024]


def extract_claimed_extension(filename: str) -> str:
    """Extract lowercase extension (without leading dot) from a filename."""
    basename = filename.replace("\\", "/").split("/")[-1].strip()
    _, ext = os.path.splitext(basename)
    return ext.lstrip(".").lower()
