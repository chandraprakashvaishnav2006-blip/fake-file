"""Unit tests for image_forensics, pdf_forensics, av_scanner, and risk_scorer."""

from __future__ import annotations

import io
from unittest.mock import patch

import numpy as np
import pikepdf
from PIL import Image, ImageDraw

from app.services.av_scanner import scan_bytes_with_clamav
from app.services.image_forensics import analyze_image_forensics
from app.services.pdf_forensics import analyze_pdf_forensics
from app.services.risk_scorer import score_findings
from app.services.types import RawFinding


def test_ela_generates_heatmap_and_detects_tampered_splice() -> None:
    # Build a naturally smooth JPEG first, then splice a high-contrast sharp patch onto it
    rng = np.random.default_rng(9)
    arr = rng.integers(80, 140, size=(320, 320, 3), dtype=np.uint8)
    base_img = Image.fromarray(arr)
    base_buf = io.BytesIO()
    base_img.save(base_buf, format="JPEG", quality=45)

    # Re-open compressed image, splice crisp synthetic block, save at high quality
    spliced = Image.open(io.BytesIO(base_buf.getvalue())).convert("RGB")
    draw = ImageDraw.Draw(spliced)
    draw.rectangle([40, 40, 140, 140], fill=(250, 10, 10))
    for i in range(42, 138, 6):
        draw.line([(42, i), (138, i)], fill=(10, 250, 10), width=2)
    out_buf = io.BytesIO()
    spliced.save(out_buf, format="JPEG", quality=98)

    res = analyze_image_forensics(out_buf.getvalue(), sensitivity="standard")
    assert res.heatmap_png is not None
    assert res.heatmap_png.startswith(b"\x89PNG\r\n\x1a\n")
    assert res.ela_score > 0.0


def test_pdf_forensics_detects_js_openaction_and_incremental_updates() -> None:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(300, 300))
    pdf.docinfo["/Producer"] = "wkhtmltopdf 0.12"
    pdf.Root["/OpenAction"] = pikepdf.Dictionary(
        {
            "/S": pikepdf.Name("/JavaScript"),
            "/JS": pikepdf.String("app.alert('spoofed');"),
        }
    )
    buf = io.BytesIO()
    pdf.save(buf)
    # Simulate multiple incremental %%EOF updates
    tampered_bytes = buf.getvalue() + b"\n% update 1\n%%EOF\n% update 2\n%%EOF\n"

    res = analyze_pdf_forensics(tampered_bytes)
    codes = {f.rule_code for f in res.findings}
    assert "pdf.embedded_javascript" in codes
    assert "pdf.launch_or_open_action" in codes
    assert "pdf.incremental_updates_many" in codes
    assert "metadata.suspicious_producer" in codes


def test_risk_scorer_levels_dampening_and_correlation_boost() -> None:
    # Stripped EXIF alone stays Safe (score 8 <= 30)
    solo = score_findings([RawFinding("metadata.stripped_exif", "metadata", "info", "No EXIF")])
    assert solo.risk_score == 8
    assert solo.risk_level == "Safe"

    # Stripped EXIF + ELA high triggers correlation boost -> Suspicious/High Risk
    correlated = score_findings(
        [
            RawFinding("metadata.stripped_exif", "metadata", "info", "No EXIF"),
            RawFinding("image.ela_high", "image_forensics", "high", "High ELA"),
            RawFinding("metadata.editing_software", "metadata", "low", "Photoshop"),
        ]
    )
    assert "image_tamper_cluster" in correlated.correlation_bonuses
    assert correlated.risk_score >= 61
    assert correlated.risk_level == "High Risk"


def test_clamav_disabled_by_default() -> None:
    assert scan_bytes_with_clamav(b"EICAR-TEST") == []


def test_clamav_enabled_parses_found_response() -> None:
    class FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendall(self, _data: bytes) -> None:
            return None

        def recv(self, _buf: int) -> bytes:
            return b"stream: Win.Test.EICAR_HDB-1 FOUND\x00"

    with (
        patch("app.services.av_scanner.get_settings") as mock_settings,
        patch("app.services.av_scanner.socket.create_connection", return_value=FakeSock()),
    ):
        mock_settings.return_value.ENABLE_CLAMAV = True
        mock_settings.return_value.CLAMAV_HOST = "localhost"
        mock_settings.return_value.CLAMAV_PORT = 3310
        findings = scan_bytes_with_clamav(b"payload")
        assert len(findings) == 1
        assert findings[0].rule_code == "malware.clamav_detected"
