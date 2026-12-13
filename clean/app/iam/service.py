"""Password use cases: login, automatic rehash and password change."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.clock import ensure_utc, utcnow
from app.core.config import get_settings
from app.iam import passwords
from app.iam.integration.sessions import revoke_other_sessions
from app.iam.models import PasswordHistory, User


class InvalidCredentials(Exception):
    """The submitted username or password is not valid."""


class OldPasswordMismatch(Exception):
    """The current password supplied by the caller does not match."""


class PasswordPolicyViolation(Exception):
    """The requested password violates at least one rule."""

    def __init__(self, codes: list[str]) -> None:
        super().__init__(", ".join(codes))
        self.codes = codes


@dataclass(frozen=True)
class ChangePasswordResult:
    """Outcome of a successful password change."""

    password_changed_at: datetime
    revoked_sessions: int


def find_user_by_username(db: Session, username: str) -> User | None:
    """Return the live user with ``username`` (case insensitive)."""

    if not username:
        return None
    statement = select(User).where(
        func.lower(User.username) == username.strip().lower(),
        User.deleted_at.is_(None),
    )
    return db.scalars(statement).first()


def authenticate(db: Session, username: str, password: str) -> User:
    """Return the authenticated user, upgrading the stored hash when needed.

    A failed attempt against an unknown account still runs one bcrypt check so
    the response time does not reveal whether the username exists. The stored
    hash is rewritten only after the password was verified successfully.
    """

    user = find_user_by_username(db, username)
    if user is None or not user.is_active:
        passwords.verify_password(password, dummy_hash())
        raise InvalidCredentials()
    verification = passwords.verify_password(password, user.password_hash)
    if not verification.password_ok:
        raise InvalidCredentials()
    if verification.needs_rehash:
        user.password_hash = passwords.hash_password(password)
        user.password_rehashed_at = utcnow()
        user.updated_at = utcnow()
        db.commit()
    return user


_DUMMY_HASH: str | None = None


def dummy_hash() -> str:
    """Return a cached hash used to equalise timing for unknown accounts."""

    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = passwords.hash_password("member-space-unknown-account-sentinel")
    return _DUMMY_HASH


def recent_history_hashes(db: Session, user_id: object, limit: int) -> list[str]:
    """Return up to ``limit`` recent password hashes, newest first."""

    statement = (
        select(PasswordHistory.password_hash)
        .where(
            PasswordHistory.user_id == user_id,
            PasswordHistory.deleted_at.is_(None),
        )
        .order_by(PasswordHistory.created_at.desc())
        .limit(limit)
    )
    return list(db.scalars(statement).all())


def _next_history_created_at(db: Session, user_id: object) -> datetime:
    """Return a timestamp that is strictly newer than the latest history row."""

    latest = db.scalar(
        select(func.max(PasswordHistory.created_at)).where(PasswordHistory.user_id == user_id)
    )
    now = utcnow()
    latest_aware = ensure_utc(latest)
    if latest_aware is not None and latest_aware >= now:
        return latest_aware + timedelta(microseconds=1)
    return now


def _trim_history(db: Session, user_id: object, keep: int) -> None:
    """Delete every history row outside the newest ``keep`` entries."""

    statement = (
        select(PasswordHistory)
        .where(
            PasswordHistory.user_id == user_id,
            PasswordHistory.deleted_at.is_(None),
        )
        .order_by(PasswordHistory.created_at.desc())
    )
    rows = list(db.scalars(statement).all())
    for row in rows[keep:]:
        db.delete(row)


def record_password_history(db: Session, user: User, password_hash: str) -> None:
    """Append ``password_hash`` to the history and keep only the newest window."""

    entry = PasswordHistory(
        org_id=user.org_id,
        site_id=user.site_id,
        user_id=user.id,
        password_hash=password_hash,
        created_at=_next_history_created_at(db, user.id),
        created_by=user.created_by,
    )
    db.add(entry)
    db.flush()
    limit = get_history_limit()
    _trim_history(db, user.id, limit)


def get_history_limit() -> int:
    """Return how many history entries are retained."""

    return get_settings().password_history_limit


def change_password(
    db: Session,
    user: User,
    old_password: str,
    new_password: str,
    *,
    current_token: str | None = None,
) -> ChangePasswordResult:
    """Change the password of ``user`` after verifying the current one.

    The current password is checked first and every write happens after both the
    old password check and the policy check passed, so a rejected request leaves
    ``iam_users`` and ``password_history`` untouched.
    """

    if not passwords.verify_password(old_password, user.password_hash).password_ok:
        raise OldPasswordMismatch()

    limit = get_history_limit()
    history = recent_history_hashes(db, user.id, limit)
    codes = passwords.validate_password(user, new_password, history=history)
    if codes:
        raise PasswordPolicyViolation(codes)

    now = utcnow()
    previous_hash = user.password_hash
    user.password_hash = passwords.hash_password(new_password)
    user.password_changed_at = now
    user.must_change_password = False
    user.updated_at = now
    record_password_history(db, user, previous_hash)
    revoked = revoke_other_sessions(db, user.id, current_token)
    db.commit()
    return ChangePasswordResult(password_changed_at=now, revoked_sessions=revoked)

