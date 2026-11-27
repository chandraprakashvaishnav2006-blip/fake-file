"""Unit tests for type_validator (magic bytes, spoofing, double ext, polyglot, entropy)."""

from __future__ import annotations

import io
import os
import zipfile

from PIL import Image

from app.services.type_validator import compute_shannon_entropy, validate_file_type


def _make_jpeg_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(120, 180, 90)).save(buf, format="JPEG")
    return buf.getvalue()


def test_real_jpeg_passes_validation() -> None:
    jpg = _make_jpeg_bytes()
    res = validate_file_type(jpg, "photo.jpg", "image/jpeg")
    assert res.mime_real == "image/jpeg"
    assert res.is_spoofed is False
    assert res.findings == []


def test_renamed_exe_as_jpg_is_flagged() -> None:
    fake_exe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + b"\x00" * 128
    res = validate_file_type(fake_exe, "holiday.jpg", "image/jpeg")
    assert res.mime_real == "application/x-dosexec"
    assert res.is_spoofed is True
    codes = {f.rule_code for f in res.findings}
    assert "type.executable_signature" in codes
    assert "type.extension_mime_mismatch" in codes


def test_double_extension_flagged() -> None:
    res = validate_file_type(b"MZ" + b"\x00" * 64, "invoice.pdf.exe", "application/octet-stream")
    codes = {f.rule_code for f in res.findings}
    assert "type.double_extension" in codes
    assert res.is_spoofed is True


def test_jpeg_trailing_payload_flagged() -> None:
    jpg = _make_jpeg_bytes() + b"MZ" + b"\x41" * 1024
    res = validate_file_type(jpg, "polyglot.jpg", "image/jpeg")
    codes = {f.rule_code for f in res.findings}
    assert "type.trailing_payload" in codes


def test_zip_suspicious_member_and_path_traversal() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.bat", b"@echo off")
    res = validate_file_type(buf.getvalue(), "bundle.zip", "application/zip")
    codes = {f.rule_code for f in res.findings}
    assert "type.archive_path_traversal" in codes
    assert "type.archive_suspicious_member" in codes


def test_high_entropy_txt_flagged() -> None:
    random_bytes = os.urandom(2048)
    assert compute_shannon_entropy(random_bytes) > 7.5
    res = validate_file_type(random_bytes, "notes.txt", "text/plain")
    codes = {f.rule_code for f in res.findings}
    assert "entropy.high_non_compressed" in codes
