"""Duplicate match ORM model."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, String, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.file import FileRecord
    from app.models.scan import Scan


class DuplicateMatch(Base):
    """Links a scan to a previously uploaded exact or near-duplicate file of the same user."""

    __tablename__ = "duplicate_matches"
    __table_args__ = (
        Index("ix_duplicate_matches_scan_id", "scan_id"),
        Index("ix_duplicate_matches_matched_file_id", "matched_file_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    matched_file_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("files.id", ondelete="CASCADE"),
        nullable=False,
    )
    match_type: Mapped[str] = mapped_column(String(64), nullable=False)
    similarity_pct: Mapped[float] = mapped_column(Float, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    scan: Mapped[Scan] = relationship(back_populates="duplicate_matches")
    matched_file: Mapped[FileRecord] = relationship(back_populates="matched_in_duplicates")
