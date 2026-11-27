"""Shared pytest fixtures for FileGuard unit and integration tests."""

from __future__ import annotations

import os
import uuid
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# Ensure deterministic test settings before importing app modules
os.environ["APP_ENV"] = "test"
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-at-least-32-bytes-long-for-hs256")

from app.api.routes.files import get_scan_dispatcher  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.rate_limit import RateLimiter, get_rate_limiter  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import (  # noqa: F401, E402
    DuplicateMatch,
    FileRecord,
    Finding,
    Fingerprint,
    Scan,
    User,
)
from app.services.storage import get_storage_service  # noqa: E402
from app.workers.tasks import execute_scan_pipeline  # noqa: E402


class InMemoryStorageService:
    """Thread-safe in-memory drop-in replacement for MinIO StorageService in tests."""

    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, str]] = {}

    def ensure_bucket(self) -> None:
        return None

    def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        self.objects[key] = (data, content_type)
        return key

    def get_bytes(self, key: str) -> bytes:
        if key not in self.objects:
            raise KeyError(f"Object not found: {key}")
        return self.objects[key][0]

    def delete_object(self, key: str) -> None:
        self.objects.pop(key, None)

    def delete_prefix(self, prefix: str) -> int:
        keys = [k for k in self.objects if k.startswith(prefix)]
        for k in keys:
            del self.objects[k]
        return len(keys)


@pytest.fixture()
def fake_storage() -> InMemoryStorageService:
    """Provide an isolated in-memory object store per test."""
    return InMemoryStorageService()


@pytest.fixture()
def test_rate_limiter() -> RateLimiter:
    """Provide an isolated in-memory rate limiter per test."""
    return RateLimiter(use_redis=False)


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated in-memory SQLite database session with foreign keys enabled."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _conn_record) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(
    db_session: Session,
    fake_storage: InMemoryStorageService,
    test_rate_limiter: RateLimiter,
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to test DB, in-memory MinIO, and eager scan runner."""
    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    def _override_storage() -> InMemoryStorageService:
        return fake_storage

    def _override_rate_limiter() -> RateLimiter:
        return test_rate_limiter

    def _eager_dispatcher():
        def _dispatch(scan_id: uuid.UUID) -> None:
            execute_scan_pipeline(
                db_session,
                fake_storage,  # type: ignore[arg-type]
                scan_id,
                publisher=lambda _sid, _payload: None,
            )

        return _dispatch

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_storage_service] = _override_storage
    app.dependency_overrides[get_rate_limiter] = _override_rate_limiter
    app.dependency_overrides[get_scan_dispatcher] = _eager_dispatcher

    with TestClient(app) as test_client:
        yield test_client
