"""File upload, batch hash check, preview, and deletion routes."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.exceptions import AppError, NotFoundError
from app.core.rate_limit import RateLimiter, get_rate_limiter
from app.core.sanitize import (
    extract_claimed_extension,
    sanitize_filename,
    sanitize_relative_path,
)
from app.models.file import FileRecord
from app.models.scan import Scan
from app.models.user import User
from app.schemas.files import (
    HashCheckRequest,
    HashCheckResponse,
    UploadedFileScanItem,
    UploadResponse,
)
from app.services.duplicate_engine import check_known_hashes, compute_sha256
from app.services.storage import StorageService, get_storage_service
from app.workers.tasks import execute_scan_pipeline, run_scan_pipeline

router = APIRouter(prefix="/api/files", tags=["files"])

ScanDispatcher = Callable[[uuid.UUID], None]


def get_scan_dispatcher() -> ScanDispatcher:
    """Return Celery dispatcher or local background-thread dispatcher."""
    if get_settings().USE_SYNC_PIPELINE:

        def _local_dispatch(scan_id: uuid.UUID) -> None:
            def _runner() -> None:
                with SessionLocal() as db:
                    execute_scan_pipeline(db, get_storage_service(), scan_id)

            threading.Thread(target=_runner, daemon=True).start()

        return _local_dispatch

    def _dispatch(scan_id: uuid.UUID) -> None:
        run_scan_pipeline.delay(str(scan_id))

    return _dispatch


@router.post(
    "/upload",
    response_model=UploadResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload one or more files and queue async forensic + duplicate scans",
)
async def upload_files(
    request: Request,
    files: list[UploadFile] = File(...),
    relative_paths: list[str] | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    dispatch_scan: ScanDispatcher = Depends(get_scan_dispatcher),
) -> UploadResponse:
    """Validate uploaded files, store bytes under UUID keys in MinIO, and queue scans."""
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.check(
        f"upload:{current_user.id}:{client_ip}",
        limit=settings.UPLOAD_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )

    if not files:
        raise AppError(
            "No files provided.", status_code=status.HTTP_400_BAD_REQUEST, code="no_files"
        )
    if len(files) > settings.MAX_FILES_PER_UPLOAD:
        raise AppError(
            f"Too many files in a single upload (max {settings.MAX_FILES_PER_UPLOAD}).",
            status_code=status.HTTP_400_BAD_REQUEST,
            code="too_many_files",
        )

    allowed_exts = {ext.lower() for ext in settings.ALLOWED_EXTENSIONS}
    queued_items: list[UploadedFileScanItem] = []
    scans_to_dispatch: list[uuid.UUID] = []

    for idx, upload in enumerate(files):
        raw_name = upload.filename or "unnamed_file"
        ext = extract_claimed_extension(raw_name)
        if ext not in allowed_exts:
            raise AppError(
                f"File extension '.{ext or 'none'}' is not in the allowlist.",
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                code="disallowed_file_type",
                details={"filename": sanitize_filename(raw_name), "allowed": sorted(allowed_exts)},
            )

        data = await upload.read()
        size = len(data)
        if size == 0:
            raise AppError(
                f"File '{sanitize_filename(raw_name)}' is empty.",
                status_code=status.HTTP_400_BAD_REQUEST,
                code="empty_file",
            )
        if size > settings.max_upload_size_bytes:
            safe_name = sanitize_filename(raw_name)
            raise AppError(
                f"File '{safe_name}' exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit.",
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                code="file_too_large",
                details={"max_bytes": settings.max_upload_size_bytes, "actual_bytes": size},
            )

        safe_name = sanitize_filename(raw_name)
        rel_path = (
            sanitize_relative_path(relative_paths[idx])
            if relative_paths and idx < len(relative_paths)
            else None
        )
        sha256 = compute_sha256(data)
        mime_claimed = (upload.content_type or "application/octet-stream")[:128]
        storage_key = f"{current_user.id}/{uuid.uuid4()}"

        storage.put_bytes(storage_key, data, content_type=mime_claimed)

        file_rec = FileRecord(
            user_id=current_user.id,
            original_filename=raw_name[:255],
            sanitized_filename=safe_name,
            relative_path=rel_path,
            extension_claimed=ext,
            mime_claimed=mime_claimed,
            mime_real="application/octet-stream",
            size=size,
            sha256=sha256,
            storage_key=storage_key,
        )
        db.add(file_rec)
        db.flush()

        scan = Scan(
            user_id=current_user.id,
            file_id=file_rec.id,
            status="queued",
            progress=0,
            current_stage="queued",
        )
        db.add(scan)
        db.flush()

        queued_items.append(
            UploadedFileScanItem(
                file_id=file_rec.id,
                scan_id=scan.id,
                filename=safe_name,
                relative_path=rel_path,
                size=size,
                sha256=sha256,
                status="queued",
            )
        )
        scans_to_dispatch.append(scan.id)

    db.commit()

    for scan_id in scans_to_dispatch:
        dispatch_scan(scan_id)

    return UploadResponse(items=queued_items, count=len(queued_items))


@router.post(
    "/check-hashes",
    response_model=HashCheckResponse,
    summary="Check a batch of client-computed SHA-256 hashes against existing user files",
)
def check_hashes(
    payload: HashCheckRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> HashCheckResponse:
    """Fast pre-scan duplicate lookup for PC folder scanning."""
    matches = check_known_hashes(db, current_user.id, payload.hashes)
    return HashCheckResponse(matches=matches)


@router.get(
    "/{file_id}/preview",
    summary="Stream stored file bytes safely for in-app preview",
)
def preview_file(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """Return file bytes with strict isolation and non-executable security headers."""
    file_rec = db.get(FileRecord, file_id)
    if file_rec is None or file_rec.user_id != current_user.id:
        raise NotFoundError("File not found.", code="file_not_found")

    content = storage.get_bytes(file_rec.storage_key)
    media_type = (
        file_rec.mime_real
        if file_rec.mime_real.startswith("image/")
        else "application/octet-stream"
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "private, max-age=300",
        },
    )


@router.delete(
    "/{file_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a file, its scans/findings, and MinIO objects",
)
def delete_file(
    file_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """Delete a user-owned file and clean up MinIO objects + cascading DB records."""
    file_rec = db.get(FileRecord, file_id)
    if file_rec is None or file_rec.user_id != current_user.id:
        raise NotFoundError("File not found.", code="file_not_found")

    ela_keys = [scan.ela_heatmap_key for scan in file_rec.scans if scan.ela_heatmap_key]
    storage_key = file_rec.storage_key

    db.delete(file_rec)
    db.commit()

    storage.delete_object(storage_key)
    for ela_key in ela_keys:
        storage.delete_object(ela_key)

    return Response(status_code=status.HTTP_204_NO_CONTENT)
