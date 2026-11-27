"""Image forensics service: Error Level Analysis (ELA) heatmap & noise-residual checks."""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any

import cv2
import numpy as np
from PIL import Image, ImageOps

from app.services.types import RawFinding


@dataclass(slots=True)
class ImageForensicsResult:
    """Output of ELA and block-level noise residual analysis."""

    ela_score: float
    heatmap_png: bytes | None
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[RawFinding] = field(default_factory=list)


def _sensitivity_multiplier(sensitivity: str) -> float:
    return {"low": 0.85, "standard": 1.0, "high": 1.2}.get(sensitivity, 1.0)


def _block_stats(map_2d: np.ndarray, grid: int = 8) -> tuple[float, float, float]:
    """Divide a 2D map into `grid x grid` blocks and measure localized outlier intensity.

    Returns (median_block_mean, max_block_mean, mad_z_peak).
    """
    h, w = map_2d.shape[:2]
    bh = max(4, h // grid)
    bw = max(4, w // grid)
    block_means: list[float] = []
    for r in range(0, h - bh + 1, bh):
        for c in range(0, w - bw + 1, bw):
            block_means.append(float(np.mean(map_2d[r : r + bh, c : c + bw])))

    if not block_means:
        return 0.0, 0.0, 0.0

    arr = np.array(block_means, dtype=np.float32)
    med = float(np.median(arr))
    peak = float(np.max(arr))
    mad = float(np.median(np.abs(arr - med))) + 1e-3
    z_peak = (peak - med) / (1.4826 * mad)
    return med, peak, z_peak


def analyze_image_forensics(
    data: bytes,
    *,
    sensitivity: str = "standard",
    ela_quality: int = 90,
) -> ImageForensicsResult:
    """Run Error Level Analysis and noise-residual consistency checks on an image.

    Produces a color-mapped PNG heatmap and a calibrated 0-100 tamper score.
    """
    try:
        with Image.open(io.BytesIO(data)) as raw_img:
            quant_tables = getattr(raw_img, "quantization", None)
            num_quant_tables = len(quant_tables) if isinstance(quant_tables, dict) else 0
            rgb_img = ImageOps.exif_transpose(raw_img).convert("RGB")
    except Exception as exc:
        return ImageForensicsResult(
            ela_score=0.0,
            heatmap_png=None,
            details={"error": str(exc)},
            findings=[],
        )

    # Downscale oversized images slightly for fast, consistent ELA computation
    max_dim = 1280
    if max(rgb_img.size) > max_dim:
        rgb_img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)

    recomp_buf = io.BytesIO()
    rgb_img.save(recomp_buf, format="JPEG", quality=ela_quality)
    recomp_buf.seek(0)
    with Image.open(recomp_buf) as recomp_img:
        recomp_rgb = recomp_img.convert("RGB")

    orig_arr = np.asarray(rgb_img, dtype=np.int16)
    recomp_arr = np.asarray(recomp_rgb, dtype=np.int16)
    diff_arr = np.abs(orig_arr - recomp_arr).astype(np.uint8)

    # Convert RGB diff to grayscale error map and amplify for visual heatmap
    gray_diff = np.mean(diff_arr, axis=2).astype(np.float32)
    max_diff = float(np.max(gray_diff))
    scale = 255.0 / max(max_diff, 12.0)
    amplified = np.clip(gray_diff * scale, 0, 255).astype(np.uint8)
    heatmap_bgr = cv2.applyColorMap(amplified, cv2.COLORMAP_JET)
    heatmap_rgb = cv2.cvtColor(heatmap_bgr, cv2.COLOR_BGR2RGB)

    heatmap_buf = io.BytesIO()
    Image.fromarray(heatmap_rgb).save(heatmap_buf, format="PNG")
    heatmap_png = heatmap_buf.getvalue()

    # Block-level localized ELA inconsistency reduces false positives on sharp uniform edges
    med_err, peak_err, ela_z = _block_stats(gray_diff, grid=8)
    mean_err = float(np.mean(gray_diff))
    high_diff_ratio = float(np.mean(gray_diff > max(12.0, med_err * 2.5 + 4.0)))

    # Laplacian noise-residual block consistency
    gray_orig = cv2.cvtColor(orig_arr.astype(np.uint8), cv2.COLOR_RGB2GRAY)
    laplacian = np.abs(cv2.Laplacian(gray_orig, cv2.CV_32F))
    _, _, noise_z = _block_stats(laplacian, grid=8)

    # Calibrated score 0 - 100
    raw_score = (
        min(45.0, max(0.0, (peak_err - med_err) * 2.4))
        + min(25.0, max(0.0, (ela_z - 2.5) * 4.5))
        + min(20.0, high_diff_ratio * 120.0)
        + min(10.0, max(0.0, (noise_z - 4.0) * 1.8))
    )
    mult = _sensitivity_multiplier(sensitivity)
    ela_score = round(min(100.0, max(0.0, raw_score * mult)), 2)

    findings: list[RawFinding] = []
    if ela_score >= 60.0:
        findings.append(
            RawFinding(
                rule_code="image.ela_high",
                category="image_forensics",
                severity="high",
                title="High localized Error Level Analysis (ELA) inconsistency detected",
                detail={
                    "ela_score": ela_score,
                    "median_block_error": round(med_err, 2),
                    "peak_block_error": round(peak_err, 2),
                    "ela_z_peak": round(ela_z, 2),
                    "high_diff_ratio": round(high_diff_ratio, 4),
                },
            )
        )
    elif ela_score >= 32.0:
        findings.append(
            RawFinding(
                rule_code="image.ela_moderate",
                category="image_forensics",
                severity="medium",
                title="Moderate Error Level Analysis (ELA) anomaly detected",
                detail={
                    "ela_score": ela_score,
                    "median_block_error": round(med_err, 2),
                    "peak_block_error": round(peak_err, 2),
                    "ela_z_peak": round(ela_z, 2),
                },
            )
        )

    if noise_z >= 7.5 and peak_err >= 5.0:
        findings.append(
            RawFinding(
                rule_code="image.noise_inconsistency",
                category="image_forensics",
                severity="medium",
                title="Localized noise-residual inconsistency across image blocks",
                detail={"noise_z_peak": round(noise_z, 2)},
            )
        )

    if num_quant_tables > 2:
        findings.append(
            RawFinding(
                rule_code="image.double_jpeg_compression",
                category="image_forensics",
                severity="low",
                title="Non-standard JPEG quantization tables detected",
                detail={"quant_table_count": num_quant_tables},
            )
        )

    return ImageForensicsResult(
        ela_score=ela_score,
        heatmap_png=heatmap_png,
        details={
            "mean_error": round(mean_err, 2),
            "median_block_error": round(med_err, 2),
            "peak_block_error": round(peak_err, 2),
            "ela_z_peak": round(ela_z, 2),
            "noise_z_peak": round(noise_z, 2),
            "quant_table_count": num_quant_tables,
        },
        findings=findings,
    )
