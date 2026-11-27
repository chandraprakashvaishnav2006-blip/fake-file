"""Shared domain dataclasses returned by FileGuard analysis services."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class RawFinding:
    """Unscored forensic finding emitted by an individual analyzer service."""

    rule_code: str
    category: str
    severity: str  # info | low | medium | high | critical
    title: str
    detail: dict[str, Any] = field(default_factory=dict)
