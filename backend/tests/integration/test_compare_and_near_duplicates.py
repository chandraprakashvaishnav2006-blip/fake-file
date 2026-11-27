"""Integration tests for near-duplicate pipeline matching and POST /api/compare."""

from __future__ import annotations

import io

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw


def _auth_header(client: TestClient, email: str) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!", "full_name": "Comp User"},
    )
    res = client.post("/api/auth/login", json={"email": email, "password": "Password123!"})
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _sample_image_bytes(quality: int = 95, resize: tuple[int, int] | None = None) -> bytes:
    rng = np.random.default_rng(123)
    arr = rng.integers(20, 230, size=(32, 32, 3), dtype=np.uint8)
    img = Image.fromarray(arr, mode="RGB").resize((256, 256), Image.Resampling.BILINEAR)
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, 110, 110], fill=(220, 40, 40))
    if resize:
        img = img.resize(resize, Image.Resampling.LANCZOS)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def test_near_duplicate_images_detected_across_uploads(client: TestClient) -> None:
    headers = _auth_header(client, "neardup@example.com")
    img1 = _sample_image_bytes(quality=95)
    img2 = _sample_image_bytes(quality=65, resize=(180, 180))

    up1 = client.post(
        "/api/files/upload",
        headers=headers,
        files=[("files", ("original.jpg", img1, "image/jpeg"))],
    )
    assert up1.status_code == 202
    file1_id = up1.json()["items"][0]["file_id"]

    up2 = client.post(
        "/api/files/upload",
        headers=headers,
        files=[("files", ("recompressed.jpg", img2, "image/jpeg"))],
    )
    assert up2.status_code == 202
    scan2_id = up2.json()["items"][0]["scan_id"]

    dups = client.get(f"/api/scans/{scan2_id}/duplicates", headers=headers)
    assert dups.status_code == 200
    items = dups.json()
    assert len(items) == 1
    assert items[0]["matched_file_id"] == file1_id
    assert items[0]["match_type"] == "image_phash_dhash"
    assert items[0]["similarity_pct"] >= 80.0


def test_compare_endpoint_returns_similarity_and_verdict(client: TestClient) -> None:
    headers = _auth_header(client, "compare@example.com")
    img1 = _sample_image_bytes(quality=95)
    img2 = _sample_image_bytes(quality=60, resize=(150, 150))

    res = client.post(
        "/api/compare",
        headers=headers,
        files=[
            ("file_a", ("a.jpg", img1, "image/jpeg")),
            ("file_b", ("b.jpg", img2, "image/jpeg")),
        ],
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["exact_match"] is False
    assert body["verdict"] == "Near Duplicate"
    assert body["similarity_pct"] >= 80.0
    assert body["file_a"]["mime_real"] == "image/jpeg"
    assert body["file_b"]["mime_real"] == "image/jpeg"
