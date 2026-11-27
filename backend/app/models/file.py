"""Uploaded file metadata ORM model."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.duplicate_match import DuplicateMatch
    from app.models.fingerprint import Fingerprint
    from app.models.scan import Scan
    from app.models.user import User


class FileRecord(Base):
    """Represents an uploaded file stored in MinIO under a UUID object key."""

    __tablename__ = "files"
    __table_args__ = (
        Index("ix_files_user_id", "user_id"),
        Index("ix_files_sha256", "sha256"),
        Index("ix_files_user_sha256", "user_id", "sha256"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sanitized_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    relative_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    extension_claimed: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    mime_claimed: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/octet-stream"
    )
    mime_real: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/octet-stream"
    )
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    user: Mapped[User] = relationship(back_populates="files")
    fingerprints: Mapped[list[Fingerprint]] = relationship(
        back_populates="file",
        cascade="all, delete-orphan",
    )
    scans: Mapped[list[Scan]] = relationship(
        back_populates="file",
        cascade="all, delete-orphan",
    )
    matched_in_duplicates: Mapped[list[DuplicateMatch]] = relationship(
        back_populates="matched_file",
        cascade="all, delete-orphan",
    )
