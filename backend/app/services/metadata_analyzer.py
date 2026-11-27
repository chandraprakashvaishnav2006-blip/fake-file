"""Metadata extraction and anomaly detection for Images (EXIF), PDF, and DOCX files."""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import exifread
from docx import Document
from PIL import Image
from pypdf import PdfReader

from app.services.types import RawFinding

EDITING_SOFTWARE_KEYWORDS: tuple[str, ...] = (
    "photoshop",
    "gimp",
    "lightroom",
    "illustrator",
    "canva",
    "snapseed",
    "picsart",
    "pixelmator",
    "affinity",
    "corel",
    "paint.net",
    "ilovepdf",
    "sejda",
    "smallpdf",
    "fotor",
    "photoscape",
)

_PDF_DATE_RE = re.compile(r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?")


@dataclass(slots=True)
class MetadataAnalysisResult:
    """Extracted metadata summary and forensic metadata findings."""

    metadata: dict[str, Any] = field(default_factory=dict)
    findings: list[RawFinding] = field(default_factory=list)


def _parse_exif_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = str(raw).strip().split("\x00")[0]
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(cleaned[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_pdf_datetime(raw: object) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    text = str(raw).strip()
    match = _PDF_DATE_RE.match(text)
    if not match:
        return None
    year = int(match.group(1))
    month = int(match.group(2) or 1)
    day = int(match.group(3) or 1)
    hour = int(match.group(4) or 0)
    minute = int(match.group(5) or 0)
    second = int(match.group(6) or 0)
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


def _match_editing_software(value: str | None) -> str | None:
    if not value:
        return None
    lower = value.lower()
    for kw in EDITING_SOFTWARE_KEYWORDS:
        if kw in lower:
            return kw
    return None


def _analyze_image_metadata(data: bytes, mime_real: str) -> MetadataAnalysisResult:
    findings: list[RawFinding] = []
    meta: dict[str, Any] = {"format": mime_real}

    try:
        with Image.open(io.BytesIO(data)) as img:
            width, height = img.size
            meta["width"] = width
            meta["height"] = height
            meta["mode"] = img.mode
            if img.info:
                info_summary = {
                    str(k): str(v)[:200]
                    for k, v in img.info.items()
                    if k not in ("icc_profile", "exif")
                }
                if info_summary:
                    meta["image_info"] = info_summary
    except Exception as exc:
        meta["image_parse_error"] = str(exc)
        return MetadataAnalysisResult(metadata=meta, findings=findings)

    exif_summary: dict[str, str] = {}
    try:
        with Image.open(io.BytesIO(data)) as img:
            pil_exif = img.getexif()
            if pil_exif:
                if 0x010F in pil_exif:
                    exif_summary["Image Make"] = str(pil_exif[0x010F])[:200]
                if 0x0110 in pil_exif:
                    exif_summary["Image Model"] = str(pil_exif[0x0110])[:200]
                if 0x0131 in pil_exif:
                    exif_summary["Image Software"] = str(pil_exif[0x0131])[:200]
                if 0x0132 in pil_exif:
                    exif_summary["Image DateTime"] = str(pil_exif[0x0132])[:200]
                if 0x9003 in pil_exif:
                    exif_summary["EXIF DateTimeOriginal"] = str(pil_exif[0x9003])[:200]
                exif_ifd = pil_exif.get_ifd(0x8769)
                if exif_ifd:
                    if 0x9003 in exif_ifd:
                        exif_summary["EXIF DateTimeOriginal"] = str(exif_ifd[0x9003])[:200]
                    if 0x9004 in exif_ifd:
                        exif_summary["EXIF DateTimeDigitized"] = str(exif_ifd[0x9004])[:200]
    except Exception:
        pass

    try:
        tags = exifread.process_file(io.BytesIO(data), details=False)
    except Exception:
        tags = {}

    for key in (
        "Image Make",
        "Image Model",
        "Image Software",
        "Image DateTime",
        "EXIF DateTimeOriginal",
        "EXIF DateTimeDigitized",
        "GPS GPSLatitude",
        "GPS GPSLongitude",
    ):
        if key in tags and key not in exif_summary:
            exif_summary[key] = str(tags[key])[:200]

    meta["exif_tag_count"] = max(len(tags), len(exif_summary))
    meta["exif"] = exif_summary

    software = exif_summary.get("Image Software") or str(
        meta.get("image_info", {}).get("Software", "")
    )
    matched_editor = _match_editing_software(software)
    if matched_editor:
        findings.append(
            RawFinding(
                rule_code="metadata.editing_software",
                category="metadata",
                severity="low",
                title=f"Image editing software trace detected ({matched_editor})",
                detail={"software": software, "matched_keyword": matched_editor},
            )
        )

    dt_original = _parse_exif_datetime(exif_summary.get("EXIF DateTimeOriginal"))
    dt_modified = _parse_exif_datetime(exif_summary.get("Image DateTime"))
    if dt_original and dt_modified and dt_modified < dt_original:
        findings.append(
            RawFinding(
                rule_code="metadata.date_inversion",
                category="metadata",
                severity="medium",
                title="Image modified timestamp is earlier than original capture timestamp",
                detail={
                    "date_original": dt_original.isoformat(),
                    "date_modified": dt_modified.isoformat(),
                },
            )
        )

    # Only flag stripped EXIF on JPEG photos >= 300x300 (low standalone weight in scoring_config)
    if mime_real == "image/jpeg" and meta.get("width", 0) >= 300 and meta.get("height", 0) >= 300:
        if meta["exif_tag_count"] == 0:
            findings.append(
                RawFinding(
                    rule_code="metadata.stripped_exif",
                    category="metadata",
                    severity="info",
                    title="EXIF metadata is completely absent or stripped from JPEG image",
                    detail={"width": meta.get("width"), "height": meta.get("height")},
                )
            )

    return MetadataAnalysisResult(metadata=meta, findings=findings)


def _analyze_pdf_metadata(data: bytes) -> MetadataAnalysisResult:
    findings: list[RawFinding] = []
    meta: dict[str, Any] = {"format": "application/pdf"}

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
    except Exception as exc:
        meta["pdf_parse_error"] = str(exc)
        return MetadataAnalysisResult(metadata=meta, findings=findings)

    meta["page_count"] = len(reader.pages)
    meta["is_encrypted"] = bool(reader.is_encrypted)

    info_dict: dict[str, str] = {}
    if reader.metadata:
        for k, v in reader.metadata.items():
            info_dict[str(k).lstrip("/")] = str(v)[:300]
    meta["pdf_info"] = info_dict

    creator = info_dict.get("Creator", "")
    producer = info_dict.get("Producer", "")
    matched_editor = _match_editing_software(creator) or _match_editing_software(producer)
    if matched_editor:
        findings.append(
            RawFinding(
                rule_code="metadata.editing_software",
                category="metadata",
                severity="low",
                title=f"PDF editor trace detected in metadata ({matched_editor})",
                detail={"creator": creator, "producer": producer, "matched": matched_editor},
            )
        )

    dt_created = _parse_pdf_datetime(info_dict.get("CreationDate"))
    dt_modified = _parse_pdf_datetime(info_dict.get("ModDate"))
    if dt_created and dt_modified and dt_modified < dt_created:
        findings.append(
            RawFinding(
                rule_code="metadata.date_inversion",
                category="metadata",
                severity="medium",
                title="PDF modification date is earlier than creation date",
                detail={
                    "creation_date": dt_created.isoformat(),
                    "mod_date": dt_modified.isoformat(),
                },
            )
        )

    if not info_dict:
        findings.append(
            RawFinding(
                rule_code="metadata.missing_document_metadata",
                category="metadata",
                severity="info",
                title="PDF document has stripped or missing Info metadata",
                detail={"page_count": meta.get("page_count")},
            )
        )

    return MetadataAnalysisResult(metadata=meta, findings=findings)


def _analyze_docx_metadata(data: bytes) -> MetadataAnalysisResult:
    findings: list[RawFinding] = []
    meta: dict[str, Any] = {
        "format": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    }

    try:
        doc = Document(io.BytesIO(data))
        cp = doc.core_properties
    except Exception as exc:
        meta["docx_parse_error"] = str(exc)
        return MetadataAnalysisResult(metadata=meta, findings=findings)

    core = {
        "author": cp.author or "",
        "title": cp.title or "",
        "subject": cp.subject or "",
        "last_modified_by": cp.last_modified_by or "",
        "revision": cp.revision,
        "created": cp.created.isoformat() if cp.created else None,
        "modified": cp.modified.isoformat() if cp.modified else None,
    }
    meta["docx_core"] = core
    meta["paragraph_count"] = len(doc.paragraphs)

    if cp.created and cp.modified:
        created_dt = cp.created if cp.created.tzinfo else cp.created.replace(tzinfo=timezone.utc)
        modified_dt = (
            cp.modified if cp.modified.tzinfo else cp.modified.replace(tzinfo=timezone.utc)
        )
        if modified_dt < created_dt:
            findings.append(
                RawFinding(
                    rule_code="metadata.date_inversion",
                    category="metadata",
                    severity="medium",
                    title="DOCX modified timestamp is earlier than created timestamp",
                    detail={
                        "created": created_dt.isoformat(),
                        "modified": modified_dt.isoformat(),
                    },
                )
            )

    if not core["author"] and core["created"] is None:
        findings.append(
            RawFinding(
                rule_code="metadata.missing_document_metadata",
                category="metadata",
                severity="info",
                title="DOCX core properties are stripped or missing author/creation date",
                detail={},
            )
        )

    return MetadataAnalysisResult(metadata=meta, findings=findings)


def analyze_metadata(data: bytes, mime_real: str) -> MetadataAnalysisResult:
    """Analyze embedded metadata for images, PDFs, and DOCX documents."""
    if mime_real in ("image/jpeg", "image/png", "image/webp"):
        return _analyze_image_metadata(data, mime_real)
    if mime_real == "application/pdf":
        return _analyze_pdf_metadata(data)
    if mime_real == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
        return _analyze_docx_metadata(data)
    return MetadataAnalysisResult(metadata={"format": mime_real}, findings=[])
