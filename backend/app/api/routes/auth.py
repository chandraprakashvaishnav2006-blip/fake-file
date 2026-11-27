"""Authentication and per-user settings routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import ConflictError, UnauthorizedError
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.schemas.auth import (
    TokenRefreshRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    UserSettingsUpdate,
)
from app.services.storage import StorageService, get_storage_service

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _issue_token_pair(user_id: uuid.UUID) -> TokenResponse:
    settings = get_settings()
    return TokenResponse(
        access_token=create_access_token(user_id),
        refresh_token=create_refresh_token(user_id),
        token_type="bearer",
        expires_in=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(payload: UserRegisterRequest, db: Session = Depends(get_db)) -> User:
    """Create a new FileGuard user account with hashed password."""
    normalized_email = payload.email.strip().lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise ConflictError("An account with this email already exists.", code="email_exists")

    user = User(
        email=normalized_email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name.strip(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and issue JWT access + refresh tokens",
)
def login(payload: UserLoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Verify email/password and return JWT access and refresh tokens."""
    normalized_email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not verify_password(payload.password, user.hashed_password):
        raise UnauthorizedError("Invalid email or password.", code="invalid_credentials")
    if not user.is_active:
        raise UnauthorizedError("Account is disabled.", code="account_disabled")
    return _issue_token_pair(user.id)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a valid refresh token for a new token pair",
)
def refresh_tokens(payload: TokenRefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Validate a refresh JWT and issue fresh access + refresh tokens."""
    claims = decode_token(payload.refresh_token, expected_type="refresh")
    try:
        user_id = uuid.UUID(claims["sub"])
    except (ValueError, TypeError) as exc:
        raise UnauthorizedError("Malformed token subject.", code="invalid_token") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("User account is inactive or not found.", code="user_not_found")
    return _issue_token_pair(user.id)


@router.get("/me", response_model=UserResponse, summary="Get current authenticated user")
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the authenticated user's profile and threshold settings."""
    return current_user


@router.patch(
    "/settings",
    response_model=UserResponse,
    summary="Update detection thresholds for current user",
)
def update_settings(
    payload: UserSettingsUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Update per-user perceptual hashing, text similarity, or ELA sensitivity thresholds."""
    updated = dict(current_user.settings_json or {})
    patch = payload.model_dump(exclude_none=True)
    updated.update(patch)
    current_user.settings_json = updated
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    return current_user


@router.delete(
    "/me",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete user account and associated data",
)
def delete_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """Delete the current user, MinIO objects under their prefix, and all owned DB records."""
    user_prefix = f"{current_user.id}/"
    db.delete(current_user)
    db.commit()
    try:
        storage.delete_prefix(user_prefix)
    except Exception:
        # DB records are already removed; storage cleanup failure shouldn't break account delete
        pass
    return Response(status_code=status.HTTP_204_NO_CONTENT)
