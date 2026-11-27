"""Schemas for POST /api/compare."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class ComparedFileInfo(BaseModel):
    """Summary of an input file analyzed during comparison."""

    filename: str
    size: int
    sha256: str
    mime_real: str
    is_spoofed: bool


class CompareResponse(BaseModel):
    """Result of comparing two files."""

    exact_match: bool
    similarity_pct: float
    match_type: str
    verdict: str
    details: dict[str, Any]
    file_a: ComparedFileInfo
    file_b: ComparedFileInfo
