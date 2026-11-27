"""Calibrated risk scoring service backed by configurable weights in scoring_config.py."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.core.scoring_config import SCORING_CONFIG, RiskScoringConfig
from app.services.types import RawFinding


@dataclass(slots=True)
class ScoredFinding:
    """Finding enriched with its configured score impact."""

    raw: RawFinding
    score_impact: int


@dataclass(slots=True)
class RiskScoreResult:
    """Final 0-100 risk score, level, scored findings, and applied correlation bonuses."""

    risk_score: int
    risk_level: str
    scored_findings: list[ScoredFinding] = field(default_factory=list)
    correlation_bonuses: dict[str, int] = field(default_factory=dict)


def score_findings(
    raw_findings: list[RawFinding],
    config: RiskScoringConfig = SCORING_CONFIG,
) -> RiskScoreResult:
    """Aggregate weighted findings, apply category caps and multi-signal correlation bonuses."""
    scored: list[ScoredFinding] = []
    category_totals: dict[str, int] = {}
    rule_codes: set[str] = set()

    for rf in raw_findings:
        rule_codes.add(rf.rule_code)
        weight = int(config.finding_weights.get(rf.rule_code, 0))
        scored.append(ScoredFinding(raw=rf, score_impact=weight))
        category_totals[rf.category] = category_totals.get(rf.category, 0) + weight

    capped_sum = 0
    for category, subtotal in category_totals.items():
        cap = config.category_caps.get(category, 100)
        capped_sum += min(subtotal, cap)

    bonuses: dict[str, int] = {}
    # Correlation 1: Image tamper cluster (metadata trace + forensic ELA/noise anomaly)
    if rule_codes & {
        "metadata.stripped_exif",
        "metadata.editing_software",
        "metadata.date_inversion",
    } and rule_codes & {"image.ela_moderate", "image.ela_high", "image.noise_inconsistency"}:
        bonuses["image_tamper_cluster"] = config.correlation_rules.get("image_tamper_cluster", 0)

    # Correlation 2: PDF active tamper cluster (incremental updates + JS/OpenAction)
    if "pdf.incremental_updates_many" in rule_codes and rule_codes & {
        "pdf.embedded_javascript",
        "pdf.launch_or_open_action",
    }:
        bonuses["pdf_active_tamper_cluster"] = config.correlation_rules.get(
            "pdf_active_tamper_cluster", 0
        )

    # Correlation 3: Spoofing + high entropy
    if (
        rule_codes & {"type.extension_mime_mismatch", "type.trailing_payload"}
        and "entropy.high_non_compressed" in rule_codes
    ):
        bonuses["spoof_with_entropy"] = config.correlation_rules.get("spoof_with_entropy", 0)

    final_score = min(config.max_score, max(0, capped_sum + sum(bonuses.values())))

    if final_score <= config.safe_max:
        risk_level = "Safe"
    elif final_score <= config.suspicious_max:
        risk_level = "Suspicious"
    else:
        risk_level = "High Risk"

    return RiskScoreResult(
        risk_score=final_score,
        risk_level=risk_level,
        scored_findings=scored,
        correlation_bonuses=bonuses,
    )
