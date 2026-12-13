"""Request and response payloads of the IAM password endpoints."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    """Credentials submitted by the login form."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1)


class LoginResponse(BaseModel):
    """Issued access token and account flags."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    must_change_password: bool
    password_changed_at: datetime | None = None


class ChangePasswordRequest(BaseModel):
    """Payload of the change password endpoint; the old password is mandatory."""

    old_password: str = Field(min_length=1)
    new_password: str = Field(min_length=1)


class ChangePasswordResponse(BaseModel):
    """Result of a successful password change."""

    status: str = "ok"
    password_changed_at: datetime
    revoked_sessions: int


class ProfileResponse(BaseModel):
    """Minimal profile so callers can observe the account flags."""

    username: str
    mobile: str | None = None
    must_change_password: bool
    password_changed_at: datetime | None = None
    password_rehashed_at: datetime | None = None

