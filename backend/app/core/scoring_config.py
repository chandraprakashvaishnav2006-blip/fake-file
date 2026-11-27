"""Single source of truth for FileGuard risk scoring weights, caps, and thresholds."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RiskScoringConfig:
    """Configurable risk scoring rules, signal weights, category caps, and correlation boosts.

    Risk levels:
      - Safe: 0 - 30
      - Suspicious: 31 - 60
      - High Risk: 61 - 100
    """

    safe_max: int = 30
    suspicious_max: int = 60
    max_score: int = 100

    # Individual finding weights keyed by finding rule code
    finding_weights: dict[str, int] = field(
        default_factory=lambda: {
            # Type & Structural spoofing
            "type.double_extension": 40,
            "type.extension_mime_mismatch": 55,
            "type.executable_signature": 75,
            "type.disallowed_real_type": 50,
            "type.trailing_payload": 35,
            "type.archive_suspicious_member": 45,
            "type.archive_path_traversal": 65,
            "type.archive_zip_bomb_ratio": 55,
            "entropy.high_non_compressed": 25,
            # Metadata anomalies
            "metadata.date_inversion": 28,
            "metadata.editing_software": 16,
            # Low standalone weight to prevent social-media false positives
            "metadata.stripped_exif": 8,
            "metadata.missing_document_metadata": 10,
            "metadata.suspicious_producer": 22,
            # Image forensics
            "image.ela_moderate": 18,
            "image.ela_high": 38,
            "image.noise_inconsistency": 24,
            "image.double_jpeg_compression": 14,
            # PDF forensics
            "pdf.embedded_javascript": 45,
            "pdf.launch_or_open_action": 45,
            "pdf.incremental_updates_many": 18,
            "pdf.embedded_files": 20,
            "pdf.suspicious_uri_or_form": 22,
            "pdf.encrypted_content": 12,
            # Malware (optional ClamAV)
            "malware.clamav_detected": 95,
            # Duplicates (informational / low risk contribution unless paired with spoofing)
            "duplicate.exact_match": 0,
            "duplicate.near_match": 0,
        }
    )

    # Cap total contribution per category so one noisy analyzer cannot saturate the score alone
    category_caps: dict[str, int] = field(
        default_factory=lambda: {
            "type": 85,
            "entropy": 30,
            "metadata": 40,
            "image_forensics": 55,
            "pdf_forensics": 70,
            "malware": 100,
            "duplicate": 0,
        }
    )

    # Multi-signal correlation bonuses for high-accuracy fake detection
    # (e.g., missing EXIF alone is benign; paired with ELA + editor trace is strong)
    correlation_rules: dict[str, int] = field(
        default_factory=lambda: {
            "image_tamper_cluster": 15,  # stripped_exif/editing_software + ela/noise anomaly
            "pdf_active_tamper_cluster": 15,  # incremental updates + JS/action
            "spoof_with_entropy": 10,  # mismatch/trailing payload + high entropy
        }
    )


SCORING_CONFIG = RiskScoringConfig()
