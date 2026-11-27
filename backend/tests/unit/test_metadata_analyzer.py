"""Unit tests for metadata_analyzer (EXIF, PDF Info, DOCX core properties)."""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone

from docx import Document
from PIL import Image
from pypdf import PdfWriter

from app.services.metadata_analyzer import analyze_metadata


def test_jpeg_editing_software_and_date_inversion() -> None:
    img = Image.new("RGB", (400, 400), color=(30, 60, 90))
    exif = Image.Exif()
    exif[0x0131] = "Adobe Photoshop CC 2024"  # Software
    exif[0x0132] = "2025:05:01 08:00:00"  # DateTime (earlier!)
    exif.get_ifd(0x8769)[0x9003] = "2025:05:10 12:00:00"  # DateTimeOriginal in ExifIFD
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())

    res = analyze_metadata(buf.getvalue(), "image/jpeg")
    codes = {f.rule_code for f in res.findings}
    assert "metadata.editing_software" in codes
    assert "metadata.date_inversion" in codes


def test_jpeg_stripped_exif_on_large_image() -> None:
    img = Image.new("RGB", (400, 400), color=(200, 100, 50))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")

    res = analyze_metadata(buf.getvalue(), "image/jpeg")
    codes = {f.rule_code for f in res.findings}
    assert "metadata.stripped_exif" in codes


def test_pdf_metadata_date_inversion_and_editor() -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata(
        {
            "/Creator": "Canva",
            "/Producer": "iLovePDF",
            "/CreationDate": "D:20250510100000Z",
            "/ModDate": "D:20250501100000Z",
        }
    )
    buf = io.BytesIO()
    writer.write(buf)

    res = analyze_metadata(buf.getvalue(), "application/pdf")
    codes = {f.rule_code for f in res.findings}
    assert "metadata.editing_software" in codes
    assert "metadata.date_inversion" in codes


def test_docx_core_properties_date_inversion() -> None:
    doc = Document()
    doc.add_paragraph("Contract Agreement")
    now = datetime.now(timezone.utc)
    doc.core_properties.author = "Alice"
    doc.core_properties.created = now
    doc.core_properties.modified = now - timedelta(days=5)
    buf = io.BytesIO()
    doc.save(buf)

    res = analyze_metadata(
        buf.getvalue(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    codes = {f.rule_code for f in res.findings}
    assert "metadata.date_inversion" in codes
