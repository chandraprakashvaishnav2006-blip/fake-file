"""
PDF report generator using reportlab.

Produces a downloadable PDF per scan with:
- Header (FileGuard branding, scan metadata)
- Risk score badge (colour-coded)
- File metadata table
- Findings table with severity colour coding
- Duplicate matches section
- ELA heatmap image (if present)
- Disclaimer footer
"""

from __future__ import annotations

import io
import logging
from datetime import datetime
from typing import TYPE_CHECKING

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

if TYPE_CHECKING:
    from app.models.duplicate_match import DuplicateMatch
    from app.models.file import File as FileModel
    from app.models.finding import Finding
    from app.models.scan import Scan

log = logging.getLogger(__name__)

# ─── Colour palette ───────────────────────────────────────────────────────────

BRAND_BLUE = colors.HexColor("#3b82f6")
SAFE_GREEN = colors.HexColor("#22c55e")
SUSPICIOUS_AMBER = colors.HexColor("#f59e0b")
HIGH_RISK_RED = colors.HexColor("#ef4444")
LIGHT_GREY = colors.HexColor("#f1f5f9")
DARK_GREY = colors.HexColor("#1e293b")

SEVERITY_COLORS = {
    "low": colors.HexColor("#86efac"),
    "medium": colors.HexColor("#fde68a"),
    "high": colors.HexColor("#fca5a5"),
    "critical": colors.HexColor("#ef4444"),
}

LEVEL_COLORS = {
    "safe": SAFE_GREEN,
    "suspicious": SUSPICIOUS_AMBER,
    "high_risk": HIGH_RISK_RED,
}


def _level_color(level: str) -> colors.Color:
    return LEVEL_COLORS.get(level, colors.grey)


# ─── Main function ────────────────────────────────────────────────────────────


def generate_scan_report(
    scan: Scan,
    file_model: FileModel,
    findings: list[Finding],
    duplicate_matches: list[DuplicateMatch],
    ela_image_bytes: bytes | None = None,
) -> bytes:
    """
    Build a PDF report for *scan* and return raw bytes.

    Args:
        scan:              The Scan ORM object.
        file_model:        The File ORM object linked to the scan.
        findings:          List of Finding objects.
        duplicate_matches: List of DuplicateMatch objects.
        ela_image_bytes:   Raw PNG bytes of the ELA heatmap (optional).

    Returns:
        Raw PDF bytes.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle(
        "H1",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=BRAND_BLUE,
        spaceAfter=4,
    )
    h2 = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=DARK_GREY,
        spaceBefore=14,
        spaceAfter=4,
    )
    normal = ParagraphStyle(
        "Normal2",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
    )
    small = ParagraphStyle(
        "Small",
        parent=styles["Normal"],
        fontSize=8,
        textColor=colors.grey,
        alignment=TA_CENTER,
    )
    risk_badge = ParagraphStyle(
        "RiskBadge",
        parent=styles["Normal"],
        fontSize=28,
        textColor=_level_color(scan.risk_level or "safe"),
        alignment=TA_CENTER,
        spaceBefore=4,
        spaceAfter=4,
    )

    story: list = []

    # ── Header ─────────────────────────────────────────────────────────────────
    story.append(Paragraph("🛡 FileGuard – Scan Report", h1))
    story.append(
        Paragraph(
            f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
            normal,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1, color=BRAND_BLUE, spaceAfter=10))

    # ── Risk badge ─────────────────────────────────────────────────────────────
    level_label = (scan.risk_level or "unknown").replace("_", " ").upper()
    story.append(
        Paragraph(
            f"{scan.risk_score or 0} / 100 &mdash; {level_label}",
            risk_badge,
        )
    )

    # ── File metadata table ────────────────────────────────────────────────────
    story.append(Paragraph("File Metadata", h2))

    meta_rows = [
        ["Field", "Value"],
        ["Filename", file_model.original_filename or "—"],
        ["Size", f"{file_model.size / 1024:.1f} KB"],
        ["Declared MIME", file_model.mime_claimed or "—"],
        ["Actual MIME", file_model.mime_real or "—"],
        ["SHA-256", file_model.sha256 or "—"],
        ["Scan ID", str(scan.id)],
        ["Status", scan.status or "—"],
        ["Completed", str(scan.completed_at or "—")],
    ]

    meta_table = Table(meta_rows, colWidths=[4 * cm, 13 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), BRAND_BLUE),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 1), (-1, -1), LIGHT_GREY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_GREY]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_table)

    # ── Findings ───────────────────────────────────────────────────────────────
    story.append(Paragraph(f"Findings ({len(findings)})", h2))

    if findings:
        finding_rows = [["Category", "Severity", "Title", "Detail"]]
        for f in findings:
            detail_str = "; ".join(f"{k}={v}" for k, v in (f.detail or {}).items())[:120]
            finding_rows.append(
                [
                    f.category or "—",
                    (f.severity or "").upper(),
                    f.title or "—",
                    detail_str or "—",
                ]
            )

        find_table = Table(finding_rows, colWidths=[3 * cm, 2.5 * cm, 5 * cm, 6.5 * cm])
        sev_styles: list = [
            ("BACKGROUND", (0, 0), (-1, 0), DARK_GREY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]
        for row_idx, f in enumerate(findings, start=1):
            cell_color = SEVERITY_COLORS.get(f.severity or "low", LIGHT_GREY)
            sev_styles.append(("BACKGROUND", (1, row_idx), (1, row_idx), cell_color))
        find_table.setStyle(TableStyle(sev_styles))
        story.append(find_table)
    else:
        story.append(Paragraph("No suspicious findings detected.", normal))

    # ── Duplicate matches ─────────────────────────────────────────────────────
    story.append(Paragraph(f"Duplicate Matches ({len(duplicate_matches)})", h2))

    if duplicate_matches:
        dup_rows = [["Matched File ID", "Match Type", "Similarity %"]]
        for d in duplicate_matches:
            dup_rows.append(
                [
                    str(d.matched_file_id),
                    d.match_type or "—",
                    f"{d.similarity_pct:.1f}%",
                ]
            )
        dup_table = Table(dup_rows, colWidths=[7 * cm, 4 * cm, 6 * cm])
        dup_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), DARK_GREY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_GREY]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(dup_table)
    else:
        story.append(Paragraph("No duplicate matches found.", normal))

    # ── ELA heatmap ───────────────────────────────────────────────────────────
    if ela_image_bytes:
        story.append(Paragraph("Error Level Analysis (ELA) Heatmap", h2))
        story.append(
            Paragraph(
                "Bright areas in the heatmap indicate higher error levels and potential "
                "localised re-compression, which may indicate tampering.",
                normal,
            )
        )
        story.append(Spacer(1, 6))
        try:
            img_io = io.BytesIO(ela_image_bytes)
            img = Image(img_io, width=12 * cm, height=9 * cm, kind="proportional")
            story.append(img)
        except Exception:
            log.warning("Could not embed ELA image in PDF report")

    # ── Disclaimer ────────────────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.grey, spaceAfter=6))
    story.append(
        Paragraph(
            "⚠ Disclaimer: FileGuard's detection is probabilistic. "
            "Results are indicators of potential issues, not conclusive legal proof. "
            "Consult a qualified forensics professional before taking action.",
            small,
        )
    )

    doc.build(story)
    return buf.getvalue()
