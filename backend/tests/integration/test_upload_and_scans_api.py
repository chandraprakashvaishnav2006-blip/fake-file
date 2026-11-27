"""Integration tests for upload, check-hashes, SHA-256 exact duplicates, scans, and deletion."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.rate_limit import RateLimiter
from app.services.duplicate_engine import compute_sha256
from tests.conftest import InMemoryStorageService


def _auth_header(client: TestClient, email: str) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!", "full_name": "Tester"},
    )
    res = client.post("/api/auth/login", json={"email": email, "password": "Password123!"})
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_upload_exact_duplicate_and_isolation(
    client: TestClient,
    fake_storage: InMemoryStorageService,
) -> None:
    alice_headers = _auth_header(client, "alice_up@example.com")
    bob_headers = _auth_header(client, "bob_up@example.com")

    sample_bytes = b"This is a clean invoice document for testing SHA-256 exact duplicates."
    expected_sha = compute_sha256(sample_bytes)

    # 1. Alice uploads initial file with relative_path
    up1 = client.post(
        "/api/files/upload",
        headers=alice_headers,
        files=[("files", ("invoice.txt", sample_bytes, "text/plain"))],
        data={"relative_paths": "Documents/2025/invoice.txt"},
    )
    assert up1.status_code == 202, up1.text
    body1 = up1.json()
    assert body1["count"] == 1
    item1 = body1["items"][0]
    assert item1["sha256"] == expected_sha
    assert item1["relative_path"] == "Documents/2025/invoice.txt"
    assert len(fake_storage.objects) == 1

    # Storage key must be UUID-based under user_id, not original filename
    stored_key = next(iter(fake_storage.objects.keys()))
    assert "invoice.txt" not in stored_key

    # 2. Check-hashes pre-scan finds Alice's hash, not Bob's
    check_alice = client.post(
        "/api/files/check-hashes",
        headers=alice_headers,
        json={"hashes": [expected_sha, "0" * 64]},
    )
    assert check_alice.status_code == 200
    assert expected_sha in check_alice.json()["matches"]

    check_bob = client.post(
        "/api/files/check-hashes",
        headers=bob_headers,
        json={"hashes": [expected_sha]},
    )
    assert check_bob.status_code == 200
    assert check_bob.json()["matches"] == {}

    # 3. Bob uploads identical bytes -> must NOT match Alice's file
    up_bob = client.post(
        "/api/files/upload",
        headers=bob_headers,
        files=[("files", ("bob_copy.txt", sample_bytes, "text/plain"))],
    )
    assert up_bob.status_code == 202
    bob_scan_id = up_bob.json()["items"][0]["scan_id"]
    bob_dups = client.get(f"/api/scans/{bob_scan_id}/duplicates", headers=bob_headers)
    assert bob_dups.status_code == 200
    assert bob_dups.json() == []

    # 4. Alice uploads identical bytes again -> MUST detect exact duplicate of item1
    up2 = client.post(
        "/api/files/upload",
        headers=alice_headers,
        files=[("files", ("invoice_copy.txt", sample_bytes, "text/plain"))],
        data={"relative_paths": "Downloads/invoice_copy.txt"},
    )
    assert up2.status_code == 202
    scan2_id = up2.json()["items"][0]["scan_id"]

    scan2_detail = client.get(f"/api/scans/{scan2_id}", headers=alice_headers)
    assert scan2_detail.status_code == 200
    detail = scan2_detail.json()
    assert detail["status"] == "completed"
    assert len(detail["duplicate_matches"]) == 1
    assert detail["duplicate_matches"][0]["match_type"] == "exact_sha256"
    assert detail["duplicate_matches"][0]["similarity_pct"] == 100.0
    assert detail["duplicate_matches"][0]["matched_file_id"] == item1["file_id"]

    # Bob cannot read Alice's scan or delete Alice's file
    assert client.get(f"/api/scans/{scan2_id}", headers=bob_headers).status_code == 404
    assert client.delete(f"/api/files/{item1['file_id']}", headers=bob_headers).status_code == 404

    # 5. History filtering & search
    hist = client.get("/api/scans?q=invoice_copy", headers=alice_headers)
    assert hist.status_code == 200
    assert hist.json()["total"] == 1

    # 6. Delete file removes DB record & MinIO object
    del_res = client.delete(f"/api/files/{item1['file_id']}", headers=alice_headers)
    assert del_res.status_code == 204
    assert len(fake_storage.objects) == 2  # Bob's file + Alice's copy remain


def test_upload_validation_and_rate_limit(
    client: TestClient,
    test_rate_limiter: RateLimiter,
) -> None:
    headers = _auth_header(client, "val@example.com")

    # Disallowed extension (.exe)
    bad_ext = client.post(
        "/api/files/upload",
        headers=headers,
        files=[("files", ("payload.exe", b"MZ...", "application/octet-stream"))],
    )
    assert bad_ext.status_code == 415
    assert bad_ext.json()["error"]["code"] == "disallowed_file_type"

    # Empty file
    empty_res = client.post(
        "/api/files/upload",
        headers=headers,
        files=[("files", ("empty.txt", b"", "text/plain"))],
    )
    assert empty_res.status_code == 400
    assert empty_res.json()["error"]["code"] == "empty_file"

    # Reset rate limiter and verify upload rate limit enforcement
    test_rate_limiter.reset()
    from app.core.config import get_settings

    settings = get_settings()
    orig_limit = settings.UPLOAD_RATE_LIMIT_PER_MINUTE
    try:
        settings.UPLOAD_RATE_LIMIT_PER_MINUTE = 1
        ok_res = client.post(
            "/api/files/upload",
            headers=headers,
            files=[("files", ("a.txt", b"hello", "text/plain"))],
        )
        assert ok_res.status_code == 202
        limited_res = client.post(
            "/api/files/upload",
            headers=headers,
            files=[("files", ("b.txt", b"world", "text/plain"))],
        )
        assert limited_res.status_code == 429
        assert limited_res.json()["error"]["code"] == "rate_limit_exceeded"
    finally:
        settings.UPLOAD_RATE_LIMIT_PER_MINUTE = orig_limit
