"""Unit tests for password hashing and JWT token helpers."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.core.exceptions import UnauthorizedError
from app.core.security import (
    _create_token,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)


def test_password_hash_and_verify() -> None:
    hashed = hash_password("StrongPass123!")
    assert hashed != "StrongPass123!"
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_access_and_refresh_token_roundtrip() -> None:
    user_id = uuid.uuid4()
    access = create_access_token(user_id)
    refresh = create_refresh_token(user_id)

    access_claims = decode_token(access, expected_type="access")
    refresh_claims = decode_token(refresh, expected_type="refresh")

    assert access_claims["sub"] == str(user_id)
    assert refresh_claims["sub"] == str(user_id)


def test_token_type_mismatch_rejected() -> None:
    user_id = uuid.uuid4()
    access = create_access_token(user_id)
    with pytest.raises(UnauthorizedError) as exc_info:
        decode_token(access, expected_type="refresh")
    assert exc_info.value.code == "invalid_token_type"


def test_expired_token_rejected() -> None:
    user_id = uuid.uuid4()
    expired = _create_token(
        subject=str(user_id),
        token_type="access",
        expires_delta=timedelta(seconds=-10),
    )
    with pytest.raises(UnauthorizedError) as exc_info:
        decode_token(expired, expected_type="access")
    assert exc_info.value.code == "token_expired"
