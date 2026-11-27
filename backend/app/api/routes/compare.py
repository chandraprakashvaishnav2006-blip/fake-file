"""Two-file comparison endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, UploadFile, status

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.sanitize import sanitize_filename
from app.models.user import User
from app.schemas.compare import ComparedFileInfo, CompareResponse
from app.services.duplicate_engine import compare_two_files, compute_sha256
from app.services.type_validator import validate_file_type

router = APIRouter(prefix="/api", tags=["compare"])


@router.post(
    "/compare",
    response_model=CompareResponse,
    summary="Compare two uploaded files for exact/near-duplicate similarity and spoofing",
)
async def compare_files(
    file_a: UploadFile = File(...),
    file_b: UploadFile = File(...),
    _current_user: User = Depends(get_current_user),
) -> CompareResponse:
    """Compare two uploaded files in memory without persisting them."""
    settings = get_settings()
    bytes_a = await file_a.read()
    bytes_b = await file_b.read()

    for label, data, upload in (("file_a", bytes_a, file_a), ("file_b", bytes_b, file_b)):
        if len(data) == 0:
            raise AppError(
                f"Uploaded {label} is empty.",
                status_code=status.HTTP_400_BAD_REQUEST,
                code="empty_file",
            )
        if len(data) > settings.max_upload_size_bytes:
            raise AppError(
                f"Uploaded {label} exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit.",
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                code="file_too_large",
            )
        _ = upload

    name_a = sanitize_filename(file_a.filename or "file_a")
    name_b = sanitize_filename(file_b.filename or "file_b")
    val_a = validate_file_type(bytes_a, file_a.filename or name_a, file_a.content_type or "")
    val_b = validate_file_type(bytes_b, file_b.filename or name_b, file_b.content_type or "")

    result = compare_two_files(
        bytes_a,
        name_a,
        val_a.mime_real,
        bytes_b,
        name_b,
        val_b.mime_real,
    )

    return CompareResponse(
        exact_match=result["exact_match"],
        similarity_pct=result["similarity_pct"],
        match_type=result["match_type"],
        verdict=result["verdict"],
        details=result["details"],
        file_a=ComparedFileInfo(
            filename=name_a,
            size=len(bytes_a),
            sha256=compute_sha256(bytes_a),
            mime_real=val_a.mime_real,
            is_spoofed=val_a.is_spoofed,
        ),
        file_b=ComparedFileInfo(
            filename=name_b,
            size=len(bytes_b),
            sha256=compute_sha256(bytes_b),
            mime_real=val_b.mime_real,
            is_spoofed=val_b.is_spoofed,
        ),
    )
