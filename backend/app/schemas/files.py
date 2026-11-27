"""Schemas for file uploads, hash pre-checks, scans, findings, and duplicates."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class UploadedFileScanItem(BaseModel):
    """Returned per uploaded file immediately after queuing."""

    file_id: uuid.UUID
    scan_id: uuid.UUID
    filename: str
    relative_path: str | None = None
    size: int
    sha256: str
    status: str


class UploadResponse(BaseModel):
    """Batch upload response containing queued scan IDs."""

    items: list[UploadedFileScanItem]
    count: int


class HashCheckRequest(BaseModel):
    """Batch SHA-256 lookup payload for fast folder pre-scanning."""

    hashes: list[str] = Field(min_length=1, max_length=500)


class HashMatchItem(BaseModel):
    """Metadata of an existing user file matching a SHA-256 hash."""

    file_id: str
    filename: str
    relative_path: str | None = None
    size: int
    created_at: str


class HashCheckResponse(BaseModel):
    """Maps matched SHA-256 hashes to existing user file records."""

    matches: dict[str, list[HashMatchItem]]


class FindingResponse(BaseModel):
    """Explainable forensic finding item."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    category: str
    severity: str
    title: str
    detail: dict[str, Any]
    score_impact: int
    created_at: datetime


class DuplicateMatchResponse(BaseModel):
    """Duplicate match linked to an existing file owned by the user."""

    id: uuid.UUID
    matched_file_id: uuid.UUID
    matched_filename: str
    matched_relative_path: str | None = None
    matched_size: int
    matched_sha256: str
    matched_created_at: datetime
    match_type: str
    similarity_pct: float
    details: dict[str, Any]


class FileSummaryResponse(BaseModel):
    """Public metadata for an uploaded file."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    original_filename: str
    sanitized_filename: str
    relative_path: str | None = None
    extension_claimed: str
    mime_claimed: str
    mime_real: str
    size: int
    sha256: str
    created_at: datetime


class ScanSummaryResponse(BaseModel):
    """Compact scan item for history and dashboard listings."""

    id: uuid.UUID
    file_id: uuid.UUID
    filename: str
    relative_path: str | None = None
    mime_real: str
    size: int
    sha256: str
    status: str
    progress: int
    current_stage: str
    risk_score: int | None = None
    risk_level: str | None = None
    duplicate_count: int = 0
    finding_count: int = 0
    created_at: datetime
    completed_at: datetime | None = None


class ScanDetailResponse(BaseModel):
    """Full forensic scan report payload."""

    id: uuid.UUID
    status: str
    progress: int
    current_stage: str
    risk_score: int | None = None
    risk_level: str | None = None
    metadata_json: dict[str, Any] | None = None
    ela_score: float | None = None
    has_ela_heatmap: bool = False
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    file: FileSummaryResponse
    findings: list[FindingResponse]
    duplicate_matches: list[DuplicateMatchResponse]
