"""PDF forensics service: incremental updates, JavaScript, launch/open actions, producers."""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from typing import Any

import pikepdf

from app.services.types import RawFinding

_SUSPICIOUS_PRODUCERS: tuple[str, ...] = (
    "phantomjs",
    "wkhtmltopdf",
    "ilovepdf",
    "sejda",
    "pdfescape",
    "pdfedit",
    "exiftool",
)


@dataclass(slots=True)
class PdfForensicsResult:
    """Output of structural PDF forensic inspection."""

    details: dict[str, Any] = field(default_factory=dict)
    findings: list[RawFinding] = field(default_factory=list)


def analyze_pdf_forensics(data: bytes) -> PdfForensicsResult:
    """Inspect a PDF byte stream for incremental updates, JS, actions, and suspicious producers."""
    eof_count = len(re.findall(rb"%%EOF", data))
    xref_count = len(re.findall(rb"(?m)^xref\b", data)) + len(re.findall(rb"/Type\s*/XRef", data))

    js_hits = len(re.findall(rb"/(?:JS|JavaScript)\b", data))
    launch_hits = len(re.findall(rb"/(?:Launch|OpenAction|AA)\b", data))
    uri_form_hits = len(re.findall(rb"/(?:URI|SubmitForm|GoToR)\b", data))
    embedded_file_hits = len(re.findall(rb"/EmbeddedFiles?\b", data))

    producer = ""
    creator = ""
    is_encrypted = False
    has_catalog_open_action = False
    has_catalog_js = False
    has_catalog_embedded = False

    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            is_encrypted = pdf.is_encrypted
            docinfo = pdf.docinfo
            if "/Producer" in docinfo:
                producer = str(docinfo["/Producer"])
            if "/Creator" in docinfo:
                creator = str(docinfo["/Creator"])

            root = pdf.Root
            if "/OpenAction" in root or "/AA" in root:
                has_catalog_open_action = True
            names = root.get("/Names")
            if isinstance(names, pikepdf.Dictionary):
                if "/JavaScript" in names:
                    has_catalog_js = True
                if "/EmbeddedFiles" in names:
                    has_catalog_embedded = True
    except pikepdf.PasswordError:
        is_encrypted = True
    except Exception:
        pass

    findings: list[RawFinding] = []

    if eof_count > 2 or xref_count > 2:
        findings.append(
            RawFinding(
                rule_code="pdf.incremental_updates_many",
                category="pdf_forensics",
                severity="medium",
                title="Multiple incremental PDF updates / xref sections detected",
                detail={"eof_markers": eof_count, "xref_sections": xref_count},
            )
        )

    if js_hits > 0 or has_catalog_js:
        findings.append(
            RawFinding(
                rule_code="pdf.embedded_javascript",
                category="pdf_forensics",
                severity="high",
                title="Embedded JavaScript detected in PDF structure",
                detail={"raw_js_tokens": js_hits, "catalog_javascript": has_catalog_js},
            )
        )

    if launch_hits > 0 or has_catalog_open_action:
        findings.append(
            RawFinding(
                rule_code="pdf.launch_or_open_action",
                category="pdf_forensics",
                severity="high",
                title="Automatic OpenAction, Additional Actions, or Launch action in PDF",
                detail={
                    "raw_action_tokens": launch_hits,
                    "catalog_open_action": has_catalog_open_action,
                },
            )
        )

    if embedded_file_hits > 0 or has_catalog_embedded:
        findings.append(
            RawFinding(
                rule_code="pdf.embedded_files",
                category="pdf_forensics",
                severity="medium",
                title="Embedded file attachment(s) inside PDF container",
                detail={
                    "raw_embedded_tokens": embedded_file_hits,
                    "catalog_embedded_files": has_catalog_embedded,
                },
            )
        )

    if uri_form_hits > 0:
        findings.append(
            RawFinding(
                rule_code="pdf.suspicious_uri_or_form",
                category="pdf_forensics",
                severity="low",
                title="External URI, SubmitForm, or remote GoToR reference detected in PDF",
                detail={"raw_uri_form_tokens": uri_form_hits},
            )
        )

    if is_encrypted:
        findings.append(
            RawFinding(
                rule_code="pdf.encrypted_content",
                category="pdf_forensics",
                severity="low",
                title="PDF is encrypted or password-protected",
                detail={"is_encrypted": True},
            )
        )

    combined_tools = f"{producer} {creator}".lower()
    matched_suspicious = [p for p in _SUSPICIOUS_PRODUCERS if p in combined_tools]
    if matched_suspicious:
        findings.append(
            RawFinding(
                rule_code="metadata.suspicious_producer",
                category="pdf_forensics",
                severity="medium",
                title="PDF created or post-processed by suspicious/manipulation-prone producer",
                detail={
                    "producer": producer,
                    "creator": creator,
                    "matched": matched_suspicious,
                },
            )
        )

    return PdfForensicsResult(
        details={
            "eof_markers": eof_count,
            "xref_sections": xref_count,
            "js_tokens": js_hits,
            "launch_or_open_tokens": launch_hits,
            "embedded_file_tokens": embedded_file_hits,
            "uri_or_form_tokens": uri_form_hits,
            "is_encrypted": is_encrypted,
            "producer": producer,
            "creator": creator,
        },
        findings=findings,
    )
