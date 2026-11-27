"""Integration tests for ELA heatmap endpoint and WebSocket scan progress stream."""

from __future__ import annotations

import io

from fastapi.testclient import TestClient
from PIL import Image


def _register_login(client: TestClient, email: str) -> str:
    client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!", "full_name": "WS User"},
    )
    res = client.post("/api/auth/login", json={"email": email, "password": "Password123!"})
    return res.json()["access_token"]


def test_ela_heatmap_and_websocket_progress(client: TestClient) -> None:
    token = _register_login(client, "wsuser@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    img = Image.new("RGB", (200, 200), color=(90, 140, 200))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)

    up_res = client.post(
        "/api/files/upload",
        headers=headers,
        files=[("files", ("scene.jpg", buf.getvalue(), "image/jpeg"))],
    )
    assert up_res.status_code == 202
    scan_id = up_res.json()["items"][0]["scan_id"]

    # Fetch scan detail & ELA heatmap
    detail = client.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert detail["status"] == "completed"
    assert detail["has_ela_heatmap"] is True

    ela_res = client.get(f"/api/scans/{scan_id}/ela-heatmap", headers=headers)
    assert ela_res.status_code == 200
    assert ela_res.headers["content-type"] == "image/png"
    assert ela_res.content.startswith(b"\x89PNG\r\n\x1a\n")

    # WebSocket emits current completed snapshot
    with client.websocket_connect(f"/ws/scans/{scan_id}?token={token}") as ws:
        msg = ws.receive_json()
        assert msg["scan_id"] == scan_id
        assert msg["status"] == "completed"
        assert msg["progress"] == 100
