"""Session store integration point owned by the ACL ticket.

The Redis backed session store of the access control ticket is not merged yet, so
this module keeps an in-process registry that mirrors the contract the password
flow needs: ``revoke_other_sessions`` invalidates every session of a user except
the caller session and returns how many sessions were dropped. Replace the three
session functions with calls to the shared store once it lands; the call site in
``app/iam/service.py`` does not change.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from app.core.clock import utcnow


@dataclass(frozen=True)
class SessionRecord:
    """One issued access token."""

    token: str
    user_id: str
    issued_at: datetime


_ACTIVE: dict[str, SessionRecord] = {}


def create_session(user_id: str) -> str:
    """Issue an opaque access token for ``user_id``."""

    token = uuid.uuid4().hex + uuid.uuid4().hex
    _ACTIVE[token] = SessionRecord(token=token, user_id=str(user_id), issued_at=utcnow())
    return token


def resolve_session(token: str | None) -> SessionRecord | None:
    """Return the live session for ``token``, or ``None`` when it is not valid."""

    if not token:
        return None
    return _ACTIVE.get(token)


def active_session_count(user_id: str) -> int:
    """Return how many sessions ``user_id`` currently holds."""

    wanted = str(user_id)
    return sum(1 for record in _ACTIVE.values() if record.user_id == wanted)


def revoke_other_sessions(
    db: object,
    user_id: object,
    current_token: str | None = None,
) -> int:
    """Invalidate every session of ``user_id`` except ``current_token``.

    The first parameter is the database session the real implementation will
    need; the in-process stub keeps the signature identical.
    """

    wanted = str(user_id)
    doomed = [
        token
        for token, record in _ACTIVE.items()
        if record.user_id == wanted and token != current_token
    ]
    for token in doomed:
        _ACTIVE.pop(token, None)
    return len(doomed)


def revoke_all_sessions(user_id: object) -> int:
    """Invalidate every session of ``user_id``."""

    return revoke_other_sessions(None, user_id, current_token=None)


def reset_sessions() -> None:
    """Clear the registry; used by the test suite between cases."""

    _ACTIVE.clear()

