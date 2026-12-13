"""HTTP endpoints of the IAM module."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.iam import service
from app.iam.integration.sessions import SessionRecord, create_session, resolve_session
from app.iam.models import User
from app.iam.schemas import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    LoginRequest,
    LoginResponse,
    ProfileResponse,
)

router = APIRouter(prefix="/api/iam", tags=["iam"])


def _unauthenticated() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={"code": "UNAUTHENTICATED", "message": "A valid access token is required."},
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_session(
    authorization: Annotated[str | None, Header()] = None,
) -> SessionRecord:
    """Resolve the bearer token into a live session."""

    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    record = resolve_session(token)
    if record is None:
        raise _unauthenticated()
    return record


def get_current_user(
    record: Annotated[SessionRecord, Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    """Load the authenticated, active user of the request."""

    try:
        user_id = uuid.UUID(record.user_id)
    except (TypeError, ValueError) as exc:
        raise _unauthenticated() from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.deleted_at is not None:
        raise _unauthenticated()
    return user


@router.post("/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
) -> LoginResponse:
    """Authenticate an employee and upgrade a legacy password hash if needed."""

    try:
        user = service.authenticate(db, payload.username, payload.password)
    except service.InvalidCredentials as exc:
        raise HTTPException(
            status_code=401,
            detail={"code": "INVALID_CREDENTIALS", "message": "Username or password is incorrect."},
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    token = create_session(str(user.id))
    return LoginResponse(
        access_token=token,
        expires_in=get_settings().access_token_ttl_seconds,
        must_change_password=user.must_change_password,
        password_changed_at=user.password_changed_at,
    )


@router.get("/me", response_model=ProfileResponse)
def read_me(user: Annotated[User, Depends(get_current_user)]) -> ProfileResponse:
    """Return the account flags of the caller."""

    return ProfileResponse(
        username=user.username,
        mobile=user.mobile,
        must_change_password=user.must_change_password,
        password_changed_at=user.password_changed_at,
        password_rehashed_at=user.password_rehashed_at,
    )


@router.post("/me/password", response_model=ChangePasswordResponse)
def change_my_password(
    payload: ChangePasswordRequest,
    record: Annotated[SessionRecord, Depends(get_current_session)],
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ChangePasswordResponse:
    """Change the caller password after verifying the current one."""

    try:
        result = service.change_password(
            db,
            user,
            payload.old_password,
            payload.new_password,
            current_token=record.token,
        )
    except service.OldPasswordMismatch as exc:
        raise HTTPException(
            status_code=400,
            detail={"code": "OLD_PASSWORD_MISMATCH", "message": "The current password is incorrect."},
        ) from exc
    except service.PasswordPolicyViolation as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "PASSWORD_POLICY_VIOLATION",
                "codes": exc.codes,
                "message": "The new password violates the password policy.",
            },
        ) from exc
    return ChangePasswordResponse(
        password_changed_at=result.password_changed_at,
        revoked_sessions=result.revoked_sessions,
    )

