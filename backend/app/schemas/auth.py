"""Authentication and user settings schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserSettingsSchema(BaseModel):
    """Configurable per-user detection thresholds."""

    image_hamming_threshold: int = Field(default=10, ge=1, le=32)
    text_similarity_threshold: float = Field(default=0.75, ge=0.1, le=1.0)
    ela_sensitivity: Literal["low", "standard", "high"] = "standard"


class UserSettingsUpdate(BaseModel):
    """Partial update payload for user settings."""

    image_hamming_threshold: int | None = Field(default=None, ge=1, le=32)
    text_similarity_threshold: float | None = Field(default=None, ge=0.1, le=1.0)
    ela_sensitivity: Literal["low", "standard", "high"] | None = None


class UserRegisterRequest(BaseModel):
    """User registration payload."""

    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(default="", max_length=120)


class UserLoginRequest(BaseModel):
    """User login payload."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenRefreshRequest(BaseModel):
    """JWT refresh token exchange payload."""

    refresh_token: str = Field(min_length=10)


class TokenResponse(BaseModel):
    """Access + refresh JWT pair."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    """Public user profile returned by auth endpoints."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    settings_json: UserSettingsSchema
    is_active: bool
    created_at: datetime
