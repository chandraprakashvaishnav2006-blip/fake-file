"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application configuration backed by environment variables / .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    APP_NAME: str = "FileGuard"
    APP_ENV: str = "development"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = (
        "postgresql+psycopg://fileguard:change_me_postgres_password@localhost:5432/fileguard"
    )

    # Redis & Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # MinIO / S3
    MINIO_ENDPOINT: str = "localhost:9000"
    MINIO_ACCESS_KEY: str = "fileguard_minio"
    MINIO_SECRET_KEY: str = "change_me_minio_secret_key"
    MINIO_BUCKET: str = "fileguard-files"
    MINIO_SECURE: bool = False

    # Auth / JWT
    JWT_SECRET_KEY: str = "dev-insecure-secret-change-me-in-production-32bytes"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Upload & Detection Defaults
    MAX_UPLOAD_SIZE_MB: int = 25
    MAX_FILES_PER_UPLOAD: int = 50
    ALLOWED_EXTENSIONS: list[str] = ["jpg", "jpeg", "png", "webp", "pdf", "docx", "txt", "zip"]
    DEFAULT_IMAGE_HAMMING_THRESHOLD: int = 10
    DEFAULT_TEXT_SIMILARITY_THRESHOLD: float = 0.75
    UPLOAD_RATE_LIMIT_PER_MINUTE: int = 60
    AUTH_RATE_LIMIT_PER_MINUTE: int = 20

    # Optional ClamAV
    ENABLE_CLAMAV: bool = False
    CLAMAV_HOST: str = "clamav"
    CLAMAV_PORT: int = 3310

    # Local standalone mode (used when running without Docker/MinIO/Celery)
    USE_LOCAL_STORAGE: bool = False
    LOCAL_STORAGE_DIR: str = "./local_storage"
    USE_SYNC_PIPELINE: bool = False

    @field_validator("CORS_ORIGINS", "ALLOWED_EXTENSIONS", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @property
    def max_upload_size_bytes(self) -> int:
        """Maximum allowed single upload file size in bytes."""
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
