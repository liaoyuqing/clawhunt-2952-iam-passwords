"""bcrypt password hashing, constant time verification and policy checks.

bcrypt only consumes the first 72 bytes of its input. Two different passwords
sharing those 72 bytes would otherwise be interchangeable, so every password is
first reduced with SHA-256 and the 32 byte digest is base64 encoded (44 bytes)
before it reaches bcrypt. The encoded form is shorter than the bcrypt limit,
contains no NUL byte (bcrypt treats NUL as a terminator) and keeps the full
entropy of the original password.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Final, Sequence

import bcrypt
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.iam.models import PasswordHistory
from app.iam.weak_list import load_weak_passwords

RULE_TOO_SHORT: Final = "too_short"
RULE_TOO_LONG: Final = "too_long"
RULE_TOO_SIMPLE: Final = "too_simple"
RULE_CONTAINS_IDENTITY: Final = "contains_identity"
RULE_WEAK_LIST: Final = "weak_list"
RULE_REUSED: Final = "reused"

#: Every rule code the workbench can render, in display order. The five codes
#: requested by the ticket are present; ``too_long`` covers the upper length
#: bound so the frontend can tell a short password from a long one.
RULE_ORDER: Final[tuple[str, ...]] = (
    RULE_TOO_SHORT,
    RULE_TOO_LONG,
    RULE_TOO_SIMPLE,
    RULE_CONTAINS_IDENTITY,
    RULE_WEAK_LIST,
    RULE_REUSED,
)
PWD_RULE_CODES: Final[frozenset[str]] = frozenset(RULE_ORDER)

BCRYPT_MAX_INPUT_BYTES: Final = 72
PREHASH_BYTES: Final = 44
MIN_CHARACTER_CLASSES: Final = 3
PHONE_TAIL_LENGTH: Final = 6

_BCRYPT_HASH_PATTERN = re.compile(r"^\$2[abxy]\$(?P<cost>\d{2})\$[./A-Za-z0-9]{53}$")


@dataclass(frozen=True)
class PasswordVerification:
    """Result of one password check against a stored hash."""

    password_ok: bool
    needs_rehash: bool
    stored_cost: int | None = None


def prehash(password: str) -> bytes:
    """Return the fixed length bcrypt input for ``password``.

    SHA-256 digests the full password (any length) and base64 keeps the result
    printable, free of NUL bytes and 44 bytes long.
    """

    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str, *, cost: int | None = None) -> str:
    """Hash ``password`` with bcrypt and the configured cost."""

    rounds = cost if cost is not None else get_settings().bcrypt_cost
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(prehash(password), salt).decode("ascii")


def extract_cost(stored_hash: str | None) -> int | None:
    """Return the cost encoded in a bcrypt hash, or ``None`` when unparseable."""

    if not stored_hash:
        return None
    match = _BCRYPT_HASH_PATTERN.match(stored_hash)
    if match is None:
        return None
    return int(match.group("cost"))


def verify_password(
    password: str,
    stored_hash: str | None,
    *,
    cost: int | None = None,
) -> PasswordVerification:
    """Check ``password`` against ``stored_hash``.

    ``bcrypt.checkpw`` compares the derived keys in constant time, so no
    early-exit string comparison of a secret happens here. ``needs_rehash`` is
    true whenever the stored cost is below the configured cost; the login path
    only rewrites the hash after a successful check.
    """

    stored_cost = extract_cost(stored_hash)
    if stored_cost is None:
        return PasswordVerification(password_ok=False, needs_rehash=False, stored_cost=None)
    target_cost = cost if cost is not None else get_settings().bcrypt_cost
    try:
        password_ok = bcrypt.checkpw(prehash(password), stored_hash.encode("ascii"))
    except ValueError:
        return PasswordVerification(password_ok=False, needs_rehash=False, stored_cost=stored_cost)
    return PasswordVerification(
        password_ok=password_ok,
        needs_rehash=stored_cost < target_cost,
        stored_cost=stored_cost,
    )


def character_class_count(password: str) -> int:
    """Count how many of upper, lower, digit and symbol classes appear."""

    classes: set[str] = set()
    for character in password:
        if character.isupper():
            classes.add("upper")
        elif character.islower():
            classes.add("lower")
        elif character.isdigit():
            classes.add("digit")
        elif character.isprintable() and not character.isspace():
            classes.add("symbol")
    return len(classes)


def _identity_tokens(user: object) -> list[str]:
    """Return the login name and the last six mobile digits of ``user``."""

    tokens: list[str] = []
    username = getattr(user, "username", None)
    if username:
        tokens.append(str(username).strip().lower())
    mobile = getattr(user, "mobile", None)
    if mobile:
        digits = re.sub(r"\D", "", str(mobile))
        if len(digits) >= PHONE_TAIL_LENGTH:
            tokens.append(digits[-PHONE_TAIL_LENGTH:])
    return [token for token in tokens if token]


def contains_identity(user: object, password: str) -> bool:
    """Return true when the password embeds the login name or mobile tail."""

    lowered = password.lower()
    return any(token in lowered for token in _identity_tokens(user))


def _recent_history_hashes(user: object, limit: int) -> list[str]:
    """Return up to ``limit`` recent password hashes of ``user``, newest first."""

    state = sa_inspect(user, raiseerr=False)
    session = getattr(state, "session", None) if state is not None else None
    if session is None or getattr(user, "id", None) is None:
        return []
    statement = (
        select(PasswordHistory.password_hash)
        .where(
            PasswordHistory.user_id == user.id,
            PasswordHistory.deleted_at.is_(None),
        )
        .order_by(PasswordHistory.created_at.desc())
        .limit(limit)
    )
    return list(session.scalars(statement).all())


def _matches_recent_password(password: str, history_hashes: Sequence[str]) -> bool:
    """Return true when ``password`` matches any hash in the history window.

    Every candidate is compared, even after a match, so the number of bcrypt
    operations does not depend on where the match sits in the window.
    """

    matched = False
    encoded = prehash(password)
    for stored_hash in history_hashes:
        try:
            if bcrypt.checkpw(encoded, stored_hash.encode("ascii")):
                matched = True
        except ValueError:
            continue
    return matched


def validate_password(
    user: object,
    new_password: str,
    *,
    history: Sequence[str] | None = None,
    settings: Settings | None = None,
) -> list[str]:
    """Return every violated rule code for ``new_password``.

    ``history`` is the password history window (newest first). When it is not
    given the recent rows are loaded through the user session; both the current
    credential and the five most recent history entries are compared.
    """

    config = settings if settings is not None else get_settings()
    codes: set[str] = set()
    length = len(new_password)
    if length < config.password_min_length:
        codes.add(RULE_TOO_SHORT)
    if length > config.password_max_length:
        codes.add(RULE_TOO_LONG)
    if character_class_count(new_password) < MIN_CHARACTER_CLASSES:
        codes.add(RULE_TOO_SIMPLE)
    if contains_identity(user, new_password):
        codes.add(RULE_CONTAINS_IDENTITY)
    if new_password.strip().lower() in load_weak_passwords():
        codes.add(RULE_WEAK_LIST)

    if history is None:
        history = _recent_history_hashes(user, config.password_history_limit)
    current_hash = getattr(user, "password_hash", None)
    candidates: list[str] = []
    if current_hash:
        candidates.append(str(current_hash))
    candidates.extend(str(item) for item in history if item)
    if _matches_recent_password(new_password, candidates):
        codes.add(RULE_REUSED)
    return [code for code in RULE_ORDER if code in codes]


