"""Integration tests for authentication and user settings endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _register_and_login(client: TestClient, email: str = "alice@example.com") -> dict:
    reg_res = client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!", "full_name": "Alice Guard"},
    )
    assert reg_res.status_code == 201, reg_res.text

    login_res = client.post(
        "/api/auth/login",
        json={"email": email, "password": "Password123!"},
    )
    assert login_res.status_code == 200, login_res.text
    return login_res.json()


def test_health_endpoint(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_register_duplicate_email_returns_standard_error(client: TestClient) -> None:
    _register_and_login(client, "dup@example.com")
    dup_res = client.post(
        "/api/auth/register",
        json={"email": "DUP@example.com", "password": "Password123!", "full_name": "Dup"},
    )
    assert dup_res.status_code == 409
    body = dup_res.json()
    assert body["error"]["code"] == "email_exists"


def test_login_invalid_credentials(client: TestClient) -> None:
    _register_and_login(client, "bob@example.com")
    res = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword"},
    )
    assert res.status_code == 401
    assert res.json()["error"]["code"] == "invalid_credentials"


def test_refresh_token_and_me_and_settings(client: TestClient) -> None:
    tokens = _register_and_login(client, "carol@example.com")

    me_res = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "carol@example.com"
    assert me_res.json()["settings_json"]["image_hamming_threshold"] == 10

    # Reject access token used on /refresh
    bad_refresh = client.post(
        "/api/auth/refresh",
        json={"refresh_token": tokens["access_token"]},
    )
    assert bad_refresh.status_code == 401

    # Valid refresh token yields a new token pair
    refresh_res = client.post(
        "/api/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refresh_res.status_code == 200
    new_access = refresh_res.json()["access_token"]

    # Update threshold settings
    patch_res = client.patch(
        "/api/auth/settings",
        headers={"Authorization": f"Bearer {new_access}"},
        json={"image_hamming_threshold": 6, "ela_sensitivity": "high"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["settings_json"]["image_hamming_threshold"] == 6
    assert patch_res.json()["settings_json"]["ela_sensitivity"] == "high"

    # Delete account
    del_res = client.delete(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {new_access}"},
    )
    assert del_res.status_code == 204

    # Subsequent /me fails
    after_del = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {new_access}"},
    )
    assert after_del.status_code == 401
