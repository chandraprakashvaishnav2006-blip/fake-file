"""Celery scan pipeline tasks and synchronous pipeline runner."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import redis
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.duplicate_match import DuplicateMatch
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.av_scanner import scan_bytes_with_clamav
from app.services.duplicate_engine import (
    IMAGE_MIMES,
    find_exact_duplicates,
    store_and_find_near_duplicates,
)
from app.services.image_forensics import analyze_image_forensics
from app.services.metadata_analyzer import analyze_metadata
from app.services.pdf_forensics import analyze_pdf_forensics
from app.services.risk_scorer import score_findings
from app.services.storage import StorageService
from app.services.type_validator import validate_file_type
from app.services.types import RawFinding
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)

ProgressPublisher = Callable[[uuid.UUID, dict[str, Any]], None]


def publish_scan_progress(scan_id: uuid.UUID, payload: dict[str, Any]) -> None:
    """Publish scan progress update to Redis Pub/Sub (best-effort)."""
    settings = get_settings()
    if settings.APP_ENV == "test":
        return
    try:
        client = redis.Redis.from_url(
            settings.REDIS_URL,
            socket_connect_timeout=1.0,
            socket_timeout=1.0,
        )
        client.publish(f"scan_progress:{scan_id}", json.dumps(payload))
        client.close()
    except Exception as exc:
        logger.debug("Redis progress publish skipped for scan %s: %s", scan_id, exc)


def _update_stage(
    db: Session,
    scan: Scan,
    *,
    stage: str,
    progress: int,
    status: str = "processing",
    publisher: ProgressPublisher = publish_scan_progress,
) -> None:
    scan.status = status
    scan.current_stage = stage
    scan.progress = progress
    db.add(scan)
    db.commit()
    publisher(
        scan.id,
        {
            "scan_id": str(scan.id),
            "status": scan.status,
            "stage": scan.current_stage,
            "progress": scan.progress,
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
        },
    )


def execute_scan_pipeline(
    db: Session,
    storage: StorageService,
    scan_id: uuid.UUID,
    *,
    publisher: ProgressPublisher = publish_scan_progress,
) -> Scan:
    """Execute the full forensic and duplicate scan pipeline for `scan_id`."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found")

    file_rec = scan.file
    scan.started_at = datetime.now(timezone.utc)
    _update_stage(db, scan, stage="loading_file", progress=10, publisher=publisher)

    try:
        raw_bytes = storage.get_bytes(file_rec.storage_key)
        raw_findings: list[RawFinding] = []

        # 1. Optional ClamAV check
        raw_findings.extend(scan_bytes_with_clamav(raw_bytes))

        # 2. Type & structural validation
        _update_stage(db, scan, stage="type_validation", progress=25, publisher=publisher)
        type_res = validate_file_type(
            raw_bytes,
            file_rec.original_filename,
            mime_claimed=file_rec.mime_claimed,
        )
        file_rec.mime_real = type_res.mime_real
        db.add(file_rec)
        raw_findings.extend(type_res.findings)

        # 3. Metadata analysis
        _update_stage(db, scan, stage="metadata_analysis", progress=40, publisher=publisher)
        meta_res = analyze_metadata(raw_bytes, type_res.mime_real)
        raw_findings.extend(meta_res.findings)
        metadata_payload: dict[str, Any] = {
            **meta_res.metadata,
            "entropy": type_res.entropy,
            "is_spoofed": type_res.is_spoofed,
        }

        # 4. Exact + near-duplicate detection
        _update_stage(db, scan, stage="duplicate_detection", progress=60, publisher=publisher)
        exact_matches = find_exact_duplicates(
            db,
            user_id=scan.user_id,
            exclude_file_id=file_rec.id,
            sha256=file_rec.sha256,
        )
        for matched_file in exact_matches:
            db.add(
                DuplicateMatch(
                    scan_id=scan.id,
                    matched_file_id=matched_file.id,
                    match_type="exact_sha256",
                    similarity_pct=100.0,
                    details={
                        "sha256": file_rec.sha256,
                        "matched_filename": matched_file.sanitized_filename,
                        "matched_relative_path": matched_file.relative_path,
                    },
                )
            )
        if exact_matches:
            raw_findings.append(
                RawFinding(
                    rule_code="duplicate.exact_match",
                    category="duplicate",
                    severity="info",
                    title=f"Exact SHA-256 duplicate of {len(exact_matches)} existing file(s)",
                    detail={
                        "match_count": len(exact_matches),
                        "matched_file_ids": [str(m.id) for m in exact_matches],
                    },
                )
            )

        user_settings = scan.user.settings_json or {}
        hamming_thresh = int(
            user_settings.get(
                "image_hamming_threshold", get_settings().DEFAULT_IMAGE_HAMMING_THRESHOLD
            )
        )
        text_thresh = float(
            user_settings.get(
                "text_similarity_threshold", get_settings().DEFAULT_TEXT_SIMILARITY_THRESHOLD
            )
        )
        ela_sensitivity = str(user_settings.get("ela_sensitivity", "standard"))

        near_matches = store_and_find_near_duplicates(
            db,
            user_id=scan.user_id,
            file_rec=file_rec,
            data=raw_bytes,
            mime_real=type_res.mime_real,
            exact_file_ids={m.id for m in exact_matches},
            hamming_threshold=hamming_thresh,
            text_similarity_threshold=text_thresh,
        )
        for nm in near_matches:
            db.add(
                DuplicateMatch(
                    scan_id=scan.id,
                    matched_file_id=nm.matched_file.id,
                    match_type=nm.match_type,
                    similarity_pct=nm.similarity_pct,
                    details={
                        **nm.details,
                        "matched_filename": nm.matched_file.sanitized_filename,
                        "matched_relative_path": nm.matched_file.relative_path,
                    },
                )
            )
        if near_matches:
            raw_findings.append(
                RawFinding(
                    rule_code="duplicate.near_match",
                    category="duplicate",
                    severity="info",
                    title=f"Near-duplicate match with {len(near_matches)} existing file(s)",
                    detail={
                        "match_count": len(near_matches),
                        "top_similarity_pct": near_matches[0].similarity_pct,
                    },
                )
            )

        # 5. Deep Image / PDF Forensics
        _update_stage(db, scan, stage="forensic_analysis", progress=80, publisher=publisher)
        if type_res.mime_real in IMAGE_MIMES:
            img_forensics = analyze_image_forensics(raw_bytes, sensitivity=ela_sensitivity)
            scan.ela_score = img_forensics.ela_score
            metadata_payload["image_forensics"] = img_forensics.details
            raw_findings.extend(img_forensics.findings)
            if img_forensics.heatmap_png:
                ela_key = f"{scan.user_id}/ela/{scan.id}.png"
                storage.put_bytes(ela_key, img_forensics.heatmap_png, content_type="image/png")
                scan.ela_heatmap_key = ela_key
        elif type_res.mime_real == "application/pdf":
            pdf_forensics = analyze_pdf_forensics(raw_bytes)
            metadata_payload["pdf_forensics"] = pdf_forensics.details
            raw_findings.extend(pdf_forensics.findings)

        # 6. Calibrated Risk Scoring
        _update_stage(db, scan, stage="risk_scoring", progress=92, publisher=publisher)
        score_res = score_findings(raw_findings)
        metadata_payload["correlation_bonuses"] = score_res.correlation_bonuses
        scan.metadata_json = metadata_payload
        scan.risk_score = score_res.risk_score
        scan.risk_level = score_res.risk_level

        for sf in score_res.scored_findings:
            db.add(
                Finding(
                    scan_id=scan.id,
                    category=sf.raw.category,
                    severity=sf.raw.severity,
                    title=sf.raw.title,
                    detail={**sf.raw.detail, "rule_code": sf.raw.rule_code},
                    score_impact=sf.score_impact,
                )
            )

        scan.completed_at = datetime.now(timezone.utc)
        _update_stage(
            db,
            scan,
            stage="completed",
            progress=100,
            status="completed",
            publisher=publisher,
        )
        return scan
    except Exception as exc:
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.current_stage = "failed"
            scan.error_message = str(exc)[:1000]
            scan.completed_at = datetime.now(timezone.utc)
            db.add(scan)
            db.commit()
            publisher(
                scan.id,
                {
                    "scan_id": str(scan.id),
                    "status": "failed",
                    "stage": "failed",
                    "progress": scan.progress,
                    "error": scan.error_message,
                },
            )
        raise


@celery_app.task(name="app.workers.tasks.run_scan_pipeline")
def run_scan_pipeline(scan_id: str) -> dict[str, Any]:
    """Celery task entrypoint for asynchronous file scanning."""
    parsed_id = uuid.UUID(scan_id)
    storage = StorageService()
    with SessionLocal() as db:
        scan = execute_scan_pipeline(db, storage, parsed_id)
        return {
            "scan_id": str(scan.id),
            "status": scan.status,
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
        }
