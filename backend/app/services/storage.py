"""MinIO / S3-compatible object storage service."""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

import boto3
from botocore.client import BaseClient
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


class StorageService:
    """Encapsulates object operations against MinIO (S3-compatible) storage."""

    def __init__(self, settings: Settings | None = None, client: BaseClient | None = None) -> None:
        self._settings = settings or get_settings()
        self._bucket = self._settings.MINIO_BUCKET
        if client is not None:
            self._client = client
        else:
            scheme = "https" if self._settings.MINIO_SECURE else "http"
            endpoint_url = f"{scheme}://{self._settings.MINIO_ENDPOINT}"
            self._client = boto3.client(
                "s3",
                endpoint_url=endpoint_url,
                aws_access_key_id=self._settings.MINIO_ACCESS_KEY,
                aws_secret_access_key=self._settings.MINIO_SECRET_KEY,
                region_name="us-east-1",
                config=BotoConfig(signature_version="s3v4"),
            )
        self._bucket_verified = False

    @property
    def bucket(self) -> str:
        """Configured bucket name."""
        return self._bucket

    def ensure_bucket(self) -> None:
        """Create the configured S3 bucket if it does not already exist."""
        if self._bucket_verified:
            return
        try:
            self._client.head_bucket(Bucket=self._bucket)
        except ClientError:
            try:
                self._client.create_bucket(Bucket=self._bucket)
            except ClientError as exc:
                error_code = exc.response.get("Error", {}).get("Code", "")
                if error_code not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                    raise
        self._bucket_verified = True

    def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        """Upload raw bytes to MinIO under `key` and return the object key."""
        self.ensure_bucket()
        self._client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentType=content_type,
        )
        return key

    def get_bytes(self, key: str) -> bytes:
        """Download raw bytes for `key` from MinIO."""
        response = self._client.get_object(Bucket=self._bucket, Key=key)
        body = response["Body"]
        try:
            return body.read()
        finally:
            body.close()

    def delete_object(self, key: str) -> None:
        """Delete a single object from MinIO, ignoring missing keys."""
        if not key:
            return
        try:
            self._client.delete_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            logger.warning("Failed deleting object %s: %s", key, exc)

    def delete_prefix(self, prefix: str) -> int:
        """Delete all objects matching `prefix` (e.g. a user's folder). Returns count deleted."""
        if not prefix:
            return 0
        deleted = 0
        paginator = self._client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self._bucket, Prefix=prefix):
            contents = page.get("Contents", [])
            if not contents:
                continue
            objects = [{"Key": item["Key"]} for item in contents]
            self._client.delete_objects(Bucket=self._bucket, Delete={"Objects": objects})
            deleted += len(objects)
        return deleted


class LocalDiskStorageService:
    """Local filesystem storage backend for standalone/dev runs without MinIO."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir).resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve_key(self, key: str) -> Path:
        target = (self._root / key.lstrip("/")).resolve()
        if not str(target).startswith(str(self._root)):
            raise ValueError("Invalid storage key path")
        return target

    def put_bytes(
        self, key: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> str:
        target = self._resolve_key(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return key

    def get_bytes(self, key: str) -> bytes:
        target = self._resolve_key(key)
        if not target.is_file():
            raise FileNotFoundError(f"Object not found: {key}")
        return target.read_bytes()

    def delete_object(self, key: str) -> None:
        if not key:
            return
        target = self._resolve_key(key)
        if target.is_file():
            target.unlink()

    def delete_prefix(self, prefix: str) -> int:
        if not prefix:
            return 0
        target = self._resolve_key(prefix.rstrip("/"))
        if target.is_dir():
            count = sum(1 for p in target.rglob("*") if p.is_file())
            shutil.rmtree(target, ignore_errors=True)
            return count
        return 0


def get_storage_service() -> StorageService | LocalDiskStorageService:
    """FastAPI dependency returning a MinIO or local-disk StorageService instance."""
    settings = get_settings()
    if settings.USE_LOCAL_STORAGE:
        return LocalDiskStorageService(settings.LOCAL_STORAGE_DIR)
    return StorageService(settings=settings)
