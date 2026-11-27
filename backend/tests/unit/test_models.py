"""Unit tests for SQLAlchemy models, indexes, and Alembic migration."""

from __future__ import annotations

from alembic.config import Config
from sqlalchemy import inspect
from sqlalchemy.orm import Session

from alembic import command
from app.models import DuplicateMatch, FileRecord, Finding, Fingerprint, Scan, User


def test_schema_tables_and_indexes(db_session: Session) -> None:
    inspector = inspect(db_session.bind)
    tables = set(inspector.get_table_names())
    assert {"users", "files", "fingerprints", "scans", "findings", "duplicate_matches"} <= tables

    file_indexes = {idx["name"]: idx["column_names"] for idx in inspector.get_indexes("files")}
    assert ["sha256"] in file_indexes.values()
    assert ["user_id"] in file_indexes.values()


def test_user_file_scan_cascade_delete(db_session: Session) -> None:
    user = User(email="cascade@example.com", hashed_password="hashed", full_name="Cascade")
    db_session.add(user)
    db_session.flush()

    file_rec = FileRecord(
        user_id=user.id,
        original_filename="photo.jpg",
        sanitized_filename="photo.jpg",
        relative_path="Pictures/photo.jpg",
        extension_claimed="jpg",
        mime_claimed="image/jpeg",
        mime_real="image/jpeg",
        size=1024,
        sha256="a" * 64,
        storage_key=f"{user.id}/uuid-key",
    )
    db_session.add(file_rec)
    db_session.flush()

    fp = Fingerprint(file_id=file_rec.id, user_id=user.id, type="phash", value="0f0f0f0f0f0f0f0f")
    scan = Scan(
        user_id=user.id, file_id=file_rec.id, status="completed", progress=100, risk_score=10
    )
    db_session.add_all([fp, scan])
    db_session.flush()

    finding = Finding(
        scan_id=scan.id,
        category="metadata",
        severity="info",
        title="EXIF present",
        detail={"camera": "Canon"},
        score_impact=0,
    )
    dup = DuplicateMatch(
        scan_id=scan.id,
        matched_file_id=file_rec.id,
        match_type="exact_sha256",
        similarity_pct=100.0,
    )
    db_session.add_all([finding, dup])
    db_session.commit()

    db_session.delete(user)
    db_session.commit()

    assert db_session.query(FileRecord).count() == 0
    assert db_session.query(Scan).count() == 0
    assert db_session.query(Finding).count() == 0
    assert db_session.query(Fingerprint).count() == 0
    assert db_session.query(DuplicateMatch).count() == 0


def test_alembic_upgrade_head(tmp_path) -> None:
    db_file = tmp_path / "alembic_test.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite+pysqlite:///{db_file}")
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
