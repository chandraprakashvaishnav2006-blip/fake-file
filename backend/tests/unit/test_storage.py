"""Unit tests for MinIO StorageService wrapper."""

from __future__ import annotations

import io
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from app.core.config import Settings
from app.services.storage import StorageService


def test_storage_put_get_delete_with_mock_s3() -> None:
    mock_s3 = MagicMock()
    mock_s3.head_bucket.side_effect = ClientError(
        {"Error": {"Code": "404", "Message": "Not Found"}},
        "HeadBucket",
    )
    mock_s3.get_object.return_value = {"Body": io.BytesIO(b"hello-fileguard")}

    paginator = MagicMock()
    paginator.paginate.return_value = [{"Contents": [{"Key": "u1/a"}, {"Key": "u1/b"}]}]
    mock_s3.get_paginator.return_value = paginator

    service = StorageService(settings=Settings(MINIO_BUCKET="test-bucket"), client=mock_s3)
    key = service.put_bytes("u1/k1", b"hello-fileguard", content_type="text/plain")

    assert key == "u1/k1"
    mock_s3.create_bucket.assert_called_once_with(Bucket="test-bucket")
    mock_s3.put_object.assert_called_once_with(
        Bucket="test-bucket",
        Key="u1/k1",
        Body=b"hello-fileguard",
        ContentType="text/plain",
    )

    assert service.get_bytes("u1/k1") == b"hello-fileguard"
    service.delete_object("u1/k1")
    mock_s3.delete_object.assert_called_once_with(Bucket="test-bucket", Key="u1/k1")

    deleted = service.delete_prefix("u1/")
    assert deleted == 2
    mock_s3.delete_objects.assert_called_once()
