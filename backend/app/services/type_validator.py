"""Magic-byte validation, spoofing, polyglot trailing-payload, archive, and entropy checks."""

from __future__ import annotations

import io
import math
import os
import zipfile
from dataclasses import dataclass, field
from typing import Any

import magic

from app.core.sanitize import extract_claimed_extension
from app.services.types import RawFinding

EXTENSION_MIME_MAP: dict[str, set[str]] = {
    "jpg": {"image/jpeg"},
    "jpeg": {"image/jpeg"},
    "png": {"image/png"},
    "webp": {"image/webp"},
    "pdf": {"application/pdf"},
    "docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    },
    "txt": {"text/plain", "text/csv", "text/markdown", "application/json"},
    "zip": {"application/zip", "application/x-zip-compressed"},
}

DANGEROUS_EXTENSIONS: set[str] = {
    "exe",
    "dll",
    "scr",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "js",
    "jse",
    "msi",
    "com",
    "pif",
    "sh",
    "bash",
    "elf",
    "app",
    "dmg",
    "jar",
}

KNOWN_EXTENSIONS: set[str] = (
    set(EXTENSION_MIME_MAP.keys())
    | DANGEROUS_EXTENSIONS
    | {
        "doc",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "gif",
        "bmp",
        "svg",
        "html",
        "htm",
        "rar",
        "7z",
        "tar",
        "gz",
    }
)

EXECUTABLE_MIMES: set[str] = {
    "application/x-dosexec",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-elf",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/x-sh",
    "text/x-shellscript",
}


@dataclass(slots=True)
class TypeValidationResult:
    """Output of magic-byte, spoofing, structural, and entropy validation."""

    mime_real: str
    extension_claimed: str
    entropy: float
    is_spoofed: bool
    findings: list[RawFinding] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


def compute_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits/byte (0.0 to 8.0) over raw bytes."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _detect_magic_header_fallback(data: bytes) -> str | None:
    """Deterministic header checks for critical binary and container formats."""
    if data.startswith(b"MZ"):
        return "application/x-dosexec"
    if data.startswith(b"\x7fELF"):
        return "application/x-elf"
    if data[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "application/x-mach-binary"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "application/zip"
    if data.startswith(b"#!"):
        return "text/x-shellscript"
    return None


def _is_docx_zip(data: bytes) -> bool:
    """Verify whether a ZIP byte stream is structurally an OOXML Word (.docx) package."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
            return "[Content_Types].xml" in names and any(n.startswith("word/") for n in names)
    except Exception:
        return False


def detect_real_mime(data: bytes) -> str:
    """Detect real MIME type from magic bytes without executing anything."""
    if not data:
        return "application/x-empty"

    header_mime = _detect_magic_header_fallback(data)
    if header_mime in EXECUTABLE_MIMES:
        return header_mime

    try:
        libmagic_mime = (magic.from_buffer(data[:8192], mime=True) or "").strip().lower()
    except Exception:
        libmagic_mime = ""

    # Normalize common libmagic variants
    if libmagic_mime in ("application/x-dosexec", "application/vnd.microsoft.portable-executable"):
        return "application/x-dosexec"

    real_mime = header_mime or libmagic_mime or "application/octet-stream"
    if real_mime in ("application/zip", "application/x-zip-compressed", "application/octet-stream"):
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            if _is_docx_zip(data):
                return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            return "application/zip"

    # Prefer deterministic image/PDF signatures over ambiguous libmagic text guesses
    if header_mime in ("image/jpeg", "image/png", "image/webp", "application/pdf"):
        return header_mime

    return real_mime


def detect_double_extension(filename: str) -> tuple[bool, list[str]]:
    """Detect deceptive double extensions such as `invoice.pdf.exe` or `report.exe.jpg`."""
    basename = filename.replace("\\", "/").split("/")[-1].strip().lower()
    parts = [p for p in basename.split(".") if p]
    if len(parts) < 3:
        return False, []

    exts = parts[1:]
    # Flag if any non-final extension is a known document/media/exec extension
    # AND final or inner extension is dangerous or mismatched
    recognized = [ext for ext in exts if ext in KNOWN_EXTENSIONS]
    if len(recognized) >= 2:
        return True, recognized
    if any(ext in DANGEROUS_EXTENSIONS for ext in exts):
        return True, exts
    return False, []


def _inspect_trailing_payload(data: bytes, mime_real: str) -> list[RawFinding]:
    """Check for appended polyglot/hidden bytes after JPEG EOI or PNG IEND markers."""
    findings: list[RawFinding] = []
    if mime_real == "image/jpeg":
        last_eoi = data.rfind(b"\xff\xd9")
        if last_eoi != -1:
            trailing = len(data) - (last_eoi + 2)
            if trailing > 512:
                tail = data[last_eoi + 2 : last_eoi + 66]
                has_exec_magic = tail.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF", b"%PDF"))
                findings.append(
                    RawFinding(
                        rule_code="type.trailing_payload",
                        category="type",
                        severity="high" if has_exec_magic else "medium",
                        title="Appended trailing payload detected after JPEG end-of-image marker",
                        detail={
                            "trailing_bytes": trailing,
                            "embedded_signature_detected": has_exec_magic,
                        },
                    )
                )
    elif mime_real == "image/png":
        iend_idx = data.find(b"IEND")
        if iend_idx != -1:
            expected_end = iend_idx + 8  # 'IEND' (4) + CRC32 (4)
            trailing = len(data) - expected_end
            if trailing > 64:
                findings.append(
                    RawFinding(
                        rule_code="type.trailing_payload",
                        category="type",
                        severity="medium",
                        title="Appended trailing payload detected after PNG IEND chunk",
                        detail={"trailing_bytes": trailing},
                    )
                )
    return findings


def _inspect_archive_members(data: bytes) -> list[RawFinding]:
    """Inspect ZIP/DOCX container entries safely without extracting to disk."""
    findings: list[RawFinding] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            suspicious_members: list[str] = []
            traversal_members: list[str] = []
            high_ratio_members: list[dict[str, Any]] = []

            for info in zf.infolist()[:500]:
                name = info.filename
                normalized = name.replace("\\", "/")
                if normalized.startswith("/") or ".." in normalized.split("/"):
                    traversal_members.append(name)

                ext = os.path.splitext(name.lower())[1].lstrip(".")
                if ext in DANGEROUS_EXTENSIONS:
                    suspicious_members.append(name)

                if info.compress_size > 0 and info.file_size > 10 * 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > 100:
                        high_ratio_members.append(
                            {
                                "name": name,
                                "compressed": info.compress_size,
                                "uncompressed": info.file_size,
                                "ratio": round(ratio, 1),
                            }
                        )

            if traversal_members:
                findings.append(
                    RawFinding(
                        rule_code="type.archive_path_traversal",
                        category="type",
                        severity="high",
                        title="Archive contains path-traversal entry names",
                        detail={"members": traversal_members[:20]},
                    )
                )
            if high_ratio_members:
                findings.append(
                    RawFinding(
                        rule_code="type.archive_zip_bomb_ratio",
                        category="type",
                        severity="high",
                        title="Archive exhibits extreme compression ratio (potential zip bomb)",
                        detail={"members": high_ratio_members[:10]},
                    )
                )
            if suspicious_members:
                findings.append(
                    RawFinding(
                        rule_code="type.archive_suspicious_member",
                        category="type",
                        severity="high",
                        title="Archive contains executable or script member(s)",
                        detail={"members": suspicious_members[:20]},
                    )
                )
    except zipfile.BadZipFile:
        findings.append(
            RawFinding(
                rule_code="type.extension_mime_mismatch",
                category="type",
                severity="medium",
                title="Malformed or corrupted ZIP/DOCX container structure",
                detail={"reason": "bad_zip_file"},
            )
        )
    return findings


def validate_file_type(
    data: bytes,
    filename: str,
    mime_claimed: str = "application/octet-stream",
) -> TypeValidationResult:
    """Validate file magic bytes against declared extension/MIME, double extensions, and entropy."""
    ext_claimed = extract_claimed_extension(filename)
    mime_real = detect_real_mime(data)
    entropy = compute_shannon_entropy(data)
    findings: list[RawFinding] = []
    is_spoofed = False

    has_double_ext, recognized_exts = detect_double_extension(filename)
    if has_double_ext:
        is_spoofed = True
        findings.append(
            RawFinding(
                rule_code="type.double_extension",
                category="type",
                severity="high",
                title="Suspicious double file extension detected",
                detail={"filename": filename, "extensions_found": recognized_exts},
            )
        )

    if mime_real in EXECUTABLE_MIMES:
        is_spoofed = True
        findings.append(
            RawFinding(
                rule_code="type.executable_signature",
                category="type",
                severity="critical",
                title="Executable binary signature detected inside uploaded file",
                detail={
                    "extension_claimed": ext_claimed,
                    "mime_claimed": mime_claimed,
                    "mime_real": mime_real,
                },
            )
        )

    expected_mimes = EXTENSION_MIME_MAP.get(ext_claimed, set())
    if ext_claimed == "txt":
        # Accept plain text variants; flag binary/executable/non-text payloads
        mime_matches_ext = mime_real.startswith("text/") or mime_real in expected_mimes
    elif expected_mimes:
        mime_matches_ext = mime_real in expected_mimes
    else:
        mime_matches_ext = False

    if not mime_matches_ext:
        is_spoofed = True
        if mime_real not in EXECUTABLE_MIMES:
            findings.append(
                RawFinding(
                    rule_code="type.extension_mime_mismatch",
                    category="type",
                    severity="high",
                    title="File content magic bytes do not match declared extension",
                    detail={
                        "extension_claimed": ext_claimed,
                        "expected_mimes": sorted(expected_mimes),
                        "mime_claimed": mime_claimed,
                        "mime_real": mime_real,
                    },
                )
            )
        elif expected_mimes:
            findings.append(
                RawFinding(
                    rule_code="type.extension_mime_mismatch",
                    category="type",
                    severity="critical",
                    title="Executable disguised with non-executable extension",
                    detail={
                        "extension_claimed": ext_claimed,
                        "mime_real": mime_real,
                    },
                )
            )

    # Structural & polyglot checks
    findings.extend(_inspect_trailing_payload(data, mime_real))
    if mime_real in (
        "application/zip",
        "application/x-zip-compressed",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ):
        findings.extend(_inspect_archive_members(data))

    # Entropy check on non-compressed text payloads
    if (
        (ext_claimed == "txt" or mime_real.startswith("text/"))
        and len(data) >= 128
        and entropy > 7.5
    ):
        findings.append(
            RawFinding(
                rule_code="entropy.high_non_compressed",
                category="entropy",
                severity="medium",
                title="Abnormally high Shannon entropy in non-compressed text file",
                detail={"entropy": entropy, "threshold": 7.5, "size_bytes": len(data)},
            )
        )

    return TypeValidationResult(
        mime_real=mime_real,
        extension_claimed=ext_claimed,
        entropy=entropy,
        is_spoofed=is_spoofed,
        findings=findings,
        details={
            "mime_claimed": mime_claimed,
            "mime_real": mime_real,
            "extension_claimed": ext_claimed,
            "entropy": entropy,
            "double_extension": has_double_ext,
        },
    )
