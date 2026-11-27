"""Scan listing, detail, duplicate query, and PDF report routes."""

from __future__ import annotations

import logging
import math
import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_current_user
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.models.duplicate_match import DuplicateMatch
from app.models.file import FileRecord
from app.models.scan import Scan
from app.models.user import User
from app.schemas.common import PaginatedResponse
from app.schemas.files import (
    DuplicateMatchResponse,
    FileSummaryResponse,
    FindingResponse,
    ScanDetailResponse,
    ScanSummaryResponse,
)
from app.services.storage import StorageService, get_storage_service

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scans", tags=["scans"])


def _serialize_duplicates(matches: list[DuplicateMatch]) -> list[DuplicateMatchResponse]:
    items: list[DuplicateMatchResponse] = []
    for match in matches:
        mf = match.matched_file
        if mf is None:
            continue
        items.append(
            DuplicateMatchResponse(
                id=match.id,
                matched_file_id=mf.id,
                matched_filename=mf.sanitized_filename,
                matched_relative_path=mf.relative_path,
                matched_size=mf.size,
                matched_sha256=mf.sha256,
                matched_created_at=mf.created_at,
                match_type=match.match_type,
                similarity_pct=match.similarity_pct,
                details=match.details or {},
            )
        )
    return items


def _get_owned_scan(db: Session, scan_id: uuid.UUID, user_id: uuid.UUID) -> Scan:
    stmt = (
        select(Scan)
        .options(
            selectinload(Scan.file),
            selectinload(Scan.findings),
            selectinload(Scan.duplicate_matches).selectinload(DuplicateMatch.matched_file),
        )
        .where(Scan.id == scan_id, Scan.user_id == user_id)
    )
    scan = db.scalar(stmt)
    if scan is None:
        raise NotFoundError("Scan not found.", code="scan_not_found")
    return scan


@router.get(
    "",
    response_model=PaginatedResponse[ScanSummaryResponse],
    summary="List scans for the authenticated user with filters and pagination",
)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status"),
    risk_level: str | None = Query(default=None),
    mime_real: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ScanSummaryResponse]:
    """Return paginated scan history filtered strictly by `current_user.id`."""
    base_stmt = select(Scan).join(Scan.file).where(Scan.user_id == current_user.id)

    if status_filter:
        base_stmt = base_stmt.where(Scan.status == status_filter)
    if risk_level:
        base_stmt = base_stmt.where(Scan.risk_level == risk_level)
    if mime_real:
        base_stmt = base_stmt.where(FileRecord.mime_real.ilike(f"%{mime_real}%"))
    if q:
        term = f"%{q.strip()}%"
        base_stmt = base_stmt.where(
            or_(
                FileRecord.sanitized_filename.ilike(term),
                FileRecord.relative_path.ilike(term),
                FileRecord.sha256.ilike(term),
            )
        )

    count_stmt = select(func.count()).select_from(base_stmt.subquery())
    total = int(db.scalar(count_stmt) or 0)

    items_stmt = (
        base_stmt.options(
            selectinload(Scan.file),
            selectinload(Scan.findings),
            selectinload(Scan.duplicate_matches),
        )
        .order_by(Scan.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    scans = list(db.scalars(items_stmt).all())

    summaries = [
        ScanSummaryResponse(
            id=scan.id,
            file_id=scan.file_id,
            filename=scan.file.sanitized_filename,
            relative_path=scan.file.relative_path,
            mime_real=scan.file.mime_real,
            size=scan.file.size,
            sha256=scan.file.sha256,
            status=scan.status,
            progress=scan.progress,
            current_stage=scan.current_stage,
            risk_score=scan.risk_score,
            risk_level=scan.risk_level,
            duplicate_count=len(scan.duplicate_matches),
            finding_count=len(scan.findings),
            created_at=scan.created_at,
            completed_at=scan.completed_at,
        )
        for scan in scans
    ]

    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    return PaginatedResponse[ScanSummaryResponse](
        items=summaries,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Get full scan result, findings, metadata, and duplicates",
)
def get_scan_detail(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanDetailResponse:
    """Return full forensic details for a scan owned by the authenticated user."""
    scan = _get_owned_scan(db, scan_id, current_user.id)
    return ScanDetailResponse(
        id=scan.id,
        status=scan.status,
        progress=scan.progress,
        current_stage=scan.current_stage,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        metadata_json=scan.metadata_json,
        ela_score=scan.ela_score,
        has_ela_heatmap=bool(scan.ela_heatmap_key),
        error_message=scan.error_message,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        file=FileSummaryResponse.model_validate(scan.file),
        findings=[FindingResponse.model_validate(f) for f in scan.findings],
        duplicate_matches=_serialize_duplicates(scan.duplicate_matches),
    )


@router.get(
    "/{scan_id}/duplicates",
    response_model=list[DuplicateMatchResponse],
    summary="Get exact and near-duplicate matches for a scan",
)
def get_scan_duplicates(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DuplicateMatchResponse]:
    """Return all exact/near-duplicate matches detected for a user-owned scan."""
    scan = _get_owned_scan(db, scan_id, current_user.id)
    return _serialize_duplicates(scan.duplicate_matches)


@router.get(
    "/{scan_id}/ela-heatmap",
    summary="Download the Error Level Analysis (ELA) PNG heatmap for an image scan",
)
def get_scan_ela_heatmap(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """Stream the ELA PNG heatmap stored in MinIO with strict user ownership check."""
    scan = _get_owned_scan(db, scan_id, current_user.id)
    if not scan.ela_heatmap_key:
        raise NotFoundError("ELA heatmap not available for this scan.", code="ela_not_found")
    png_bytes = storage.get_bytes(scan.ela_heatmap_key)
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, max-age=300",
        },
    )


@router.get(
    "/{scan_id}/report",
    summary="Download a PDF forensics report for a scan",
)
def download_scan_report(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """
    Generate and stream a PDF forensics report for *scan_id*.

    The PDF includes: metadata table, risk badge, findings, duplicate matches,
    and the ELA heatmap image (if present). Report is generated on-the-fly;
    no storage needed.
    """
    scan = _get_owned_scan(db, scan_id, current_user.id)

    file_model = db.get(FileRecord, scan.file_id)
    if file_model is None:
        raise NotFoundError("File record not found.", code="file_not_found")

    # Reload with findings + duplicates
    stmt = (
        select(Scan)
        .where(Scan.id == scan_id)
        .options(
            selectinload(Scan.findings),
            selectinload(Scan.duplicate_matches).selectinload(DuplicateMatch.matched_file),
        )
    )
    full_scan = db.scalar(stmt)
    if full_scan is None:
        raise NotFoundError("Scan not found.", code="scan_not_found")

    # Optionally embed ELA heatmap
    ela_bytes: bytes | None = None
    if full_scan.ela_heatmap_key:
        try:
            ela_bytes = storage.get_bytes(full_scan.ela_heatmap_key)
        except Exception:
            log.warning("Could not retrieve ELA bytes for report scan_id=%s", scan_id)

    try:
        from app.services.report_generator import generate_scan_report

        pdf_bytes = generate_scan_report(
            scan=full_scan,
            file_model=file_model,
            findings=list(full_scan.findings or []),
            duplicate_matches=list(full_scan.duplicate_matches or []),
            ela_image_bytes=ela_bytes,
        )
    except ImportError:
        return Response(
            content=b"reportlab not installed; cannot generate PDF report.",
            media_type="text/plain",
            status_code=501,
        )

    safe_name = (file_model.original_filename or "scan").replace(" ", "_")
    filename = f"fileguard_report_{safe_name}_{scan_id!s:.8}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
