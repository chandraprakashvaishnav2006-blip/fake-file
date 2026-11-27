"""Tests for the PDF report generator (Phase 7)."""

from __future__ import annotations

import uuid
from datetime import datetime
from unittest.mock import MagicMock

# ---------------------------------------------------------------------------
# Minimal stub objects — avoids need for a live database session
# ---------------------------------------------------------------------------


def _make_scan(
    *,
    risk_score: int = 42,
    risk_level: str = "suspicious",
    status: str = "completed",
    has_ela: bool = False,
) -> MagicMock:
    scan = MagicMock()
    scan.id = uuid.uuid4()
    scan.risk_score = risk_score
    scan.risk_level = risk_level
    scan.status = status
    scan.completed_at = datetime(2024, 1, 1, 12, 0, 0)
    scan.ela_heatmap_key = "user/ela/abc.png" if has_ela else None
    scan.findings = []
    scan.duplicate_matches = []
    return scan


def _make_file(
    *,
    name: str = "test.pdf",
    size: int = 102_400,
    mime_claimed: str = "application/pdf",
    mime_real: str = "application/pdf",
    sha256: str = "a" * 64,
) -> MagicMock:
    fm = MagicMock()
    fm.original_filename = name
    fm.size = size
    fm.mime_claimed = mime_claimed
    fm.mime_real = mime_real
    fm.sha256 = sha256
    return fm


def _make_finding(severity: str = "high", category: str = "type", title: str = "Test finding"):
    f = MagicMock()
    f.id = uuid.uuid4()
    f.severity = severity
    f.category = category
    f.title = title
    f.detail = {"key": "value"}
    return f


def _make_dup_match(sim: float = 95.0, match_type: str = "exact"):
    d = MagicMock()
    d.matched_file_id = uuid.uuid4()
    d.match_type = match_type
    d.similarity_pct = sim
    return d


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_report_returns_pdf_bytes():
    """generate_scan_report should return a non-empty bytes object starting with %%PDF."""
    from app.services.report_generator import generate_scan_report

    scan = _make_scan()
    fm = _make_file()
    pdf = generate_scan_report(scan=scan, file_model=fm, findings=[], duplicate_matches=[])
    assert isinstance(pdf, bytes)
    assert len(pdf) > 1024, "PDF must be at least 1 KB"
    assert pdf[:4] == b"%PDF", "Output must start with PDF magic bytes"


def test_report_with_findings():
    """Report with high-severity findings should still produce a valid PDF."""
    from app.services.report_generator import generate_scan_report

    scan = _make_scan(risk_score=85, risk_level="high_risk")
    fm = _make_file()
    findings = [
        _make_finding("critical", "type", "Extension spoofing"),
        _make_finding("high", "metadata", "Date inversion"),
        _make_finding("medium", "entropy", "Elevated entropy"),
    ]
    pdf = generate_scan_report(scan=scan, file_model=fm, findings=findings, duplicate_matches=[])
    assert pdf[:4] == b"%PDF"
    assert len(pdf) > 2048


def test_report_with_duplicate_matches():
    """Report with duplicate matches should produce a valid PDF."""
    from app.services.report_generator import generate_scan_report

    scan = _make_scan(risk_score=60, risk_level="suspicious")
    fm = _make_file()
    dups = [_make_dup_match(100.0, "exact"), _make_dup_match(87.5, "near")]
    pdf = generate_scan_report(scan=scan, file_model=fm, findings=[], duplicate_matches=dups)
    assert pdf[:4] == b"%PDF"


def test_report_safe_scan():
    """A safe scan with no findings should produce a minimal but valid PDF."""
    from app.services.report_generator import generate_scan_report

    scan = _make_scan(risk_score=10, risk_level="safe")
    fm = _make_file(name="clean_document.txt", mime_real="text/plain", mime_claimed="text/plain")
    pdf = generate_scan_report(scan=scan, file_model=fm, findings=[], duplicate_matches=[])
    assert pdf[:4] == b"%PDF"


def test_report_with_ela_image(tmp_path):
    """Report with ELA bytes should embed the image without errors."""
    import io as _io

    from PIL import Image as PILImage

    from app.services.report_generator import generate_scan_report

    # Create a small PNG to simulate the ELA heatmap
    img = PILImage.new("RGB", (200, 150), color=(200, 50, 50))
    buf = _io.BytesIO()
    img.save(buf, format="PNG")
    ela_bytes = buf.getvalue()

    scan = _make_scan(risk_score=72, risk_level="high_risk", has_ela=True)
    fm = _make_file(name="photo.jpg", mime_real="image/jpeg", mime_claimed="image/jpeg")
    pdf = generate_scan_report(
        scan=scan, file_model=fm, findings=[], duplicate_matches=[], ela_image_bytes=ela_bytes
    )
    assert pdf[:4] == b"%PDF"
    assert len(pdf) > 3000, "PDF with embedded image should be at least 3 KB"


def test_report_bad_ela_bytes_does_not_crash():
    """Corrupted ELA bytes should log a warning but not crash report generation."""
    from app.services.report_generator import generate_scan_report

    scan = _make_scan(has_ela=True)
    fm = _make_file()
    pdf = generate_scan_report(
        scan=scan,
        file_model=fm,
        findings=[],
        duplicate_matches=[],
        ela_image_bytes=b"not_a_valid_image",
    )
    # Should still produce a valid PDF without the image
    assert pdf[:4] == b"%PDF"
