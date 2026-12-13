"""Constants and small helpers shared by the test modules."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import reset_settings
from app.iam.models import PasswordHistory, User

PASSWORD = "Initial Passw0rd!42"
NEW_PASSWORD = "Brand New Passw0rd!77"
VALID_STRONG = "Tr0ub4dor&3-Halcyon"


def bearer(token: str) -> dict[str, str]:
    """Return the Authorization header for ``token``."""

    return {"Authorization": f"Bearer {token}"}


def set_bcrypt_cost(monkeypatch, cost: int) -> None:
    """Point APP_BCRYPT_COST at ``cost`` and clear the cached settings."""

    monkeypatch.setenv("APP_BCRYPT_COST", str(cost))
    reset_settings()


def history_count(db: Session, user_id) -> int:
    """Return how many history rows ``user_id`` currently has."""

    statement = select(func.count()).select_from(PasswordHistory).where(
        PasswordHistory.user_id == user_id
    )
    return int(db.scalar(statement) or 0)


def history_hashes(db: Session, user_id, limit: int = 5) -> list[str]:
    """Return the newest ``limit`` history hashes of ``user_id``."""

    statement = (
        select(PasswordHistory.password_hash)
        .where(PasswordHistory.user_id == user_id)
        .order_by(PasswordHistory.created_at.desc())
        .limit(limit)
    )
    return list(db.scalars(statement).all())


def reload_user(db: Session, user: User) -> User:
    """Expire the identity map and return ``user`` refreshed from the database."""

    db.expire_all()
    refreshed = db.get(User, user.id)
    assert refreshed is not None
    return refreshed

