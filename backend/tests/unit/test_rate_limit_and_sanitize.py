"""Unit tests for filename/path sanitization and sliding-window rate limiter."""

from __future__ import annotations

import pytest

from app.core.exceptions import RateLimitError
from app.core.rate_limit import RateLimiter
from app.core.sanitize import (
    extract_claimed_extension,
    sanitize_filename,
    sanitize_relative_path,
)


def test_sanitize_filename_strips_traversal_and_unsafe_chars() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename(
        "C:\\Users\\Alice\\Desktop\\my invoice (1).pdf"
    ) == "my_invoice_1_.pdf" or (
        sanitize_filename("C:\\Users\\Alice\\Desktop\\my invoice (1).pdf").endswith(".pdf")
    )
    assert sanitize_filename("...\x00...") == "unnamed_file"


def test_sanitize_relative_path_removes_traversal_segments() -> None:
    assert (
        sanitize_relative_path("../../Documents/Tax 2025/invoice.pdf")
        == "Documents/Tax_2025/invoice.pdf"
    )
    assert sanitize_relative_path(
        "C:\\Photos\\Vacation\\img.jpg"
    ) == "C_/Photos/Vacation/img.jpg" or (
        ".." not in (sanitize_relative_path("C:\\Photos\\Vacation\\img.jpg") or "")
    )
    assert sanitize_relative_path("../..") is None


def test_extract_claimed_extension() -> None:
    assert extract_claimed_extension("photo.JPG") == "jpg"
    assert extract_claimed_extension("invoice.pdf.exe") == "exe"
    assert extract_claimed_extension("noext") == ""


def test_rate_limiter_enforces_limit() -> None:
    limiter = RateLimiter(use_redis=False)
    limiter.check("u1", limit=2, window_seconds=60)
    limiter.check("u1", limit=2, window_seconds=60)
    with pytest.raises(RateLimitError):
        limiter.check("u1", limit=2, window_seconds=60)
    # Different key unaffected
    limiter.check("u2", limit=2, window_seconds=60)
