"""Password history window: five entries, no short circuit on the reuse scan."""

from __future__ import annotations

import pytest

from app.iam import passwords, service
from tests.support import PASSWORD, history_count, history_hashes

ROTATION = [f"History Passw0rd!{index:02d}" for index in range(1, 8)]


def _rotate(db, user, sequence: list[str]) -> str:
    """Change the password through every entry of ``sequence``."""

    current = PASSWORD
    for candidate in sequence:
        service.change_password(db, user, current, candidate)
        current = candidate
    return current


def test_history_keeps_only_the_five_newest_entries(make_user, db):
    """Seven changes leave exactly five rows, the five most recent ones."""

    user = make_user()
    current = _rotate(db, user, ROTATION)
    assert current == ROTATION[-1]
    assert history_count(db, user.id) == 5

    stored = history_hashes(db, user.id)
    assert len(stored) == 5
    candidates = [PASSWORD, *ROTATION[:-1]]

    def matches(candidate: str) -> bool:
        return any(
            passwords.verify_password(candidate, stored_hash).password_ok
            for stored_hash in stored
        )

    retained = [candidate for candidate in candidates if matches(candidate)]
    assert len(retained) == 5
    assert PASSWORD not in retained
    assert ROTATION[0] not in retained
    assert retained == ROTATION[1:6]


def test_password_evicted_from_the_window_can_be_used_again(make_user, db):
    """The oldest credential drops out of the comparison set."""

    user = make_user()
    _rotate(db, user, ROTATION)

    assert passwords.validate_password(user, PASSWORD) == []

    result = service.change_password(db, user, ROTATION[-1], PASSWORD)
    assert result.password_changed_at is not None
    assert passwords.verify_password(
        PASSWORD,
        passwords.hash_password(PASSWORD, cost=4),
    ).password_ok is True


def test_password_inside_the_window_is_rejected(make_user, db):
    """A recent credential is refused with the reused code."""

    user = make_user()
    _rotate(db, user, ROTATION)

    codes = passwords.validate_password(user, ROTATION[-2])
    assert codes == ["reused"]

    with pytest.raises(service.PasswordPolicyViolation) as error:
        service.change_password(db, user, ROTATION[-1], ROTATION[-2])
    assert error.value.codes == ["reused"]


def test_validation_compares_every_window_candidate(make_user, db, monkeypatch):
    """The reuse scan checks the current hash plus each history row."""

    user = make_user(with_history=("Recent Passw0rd!01", "Recent Passw0rd!02"))
    observed: list[bytes] = []
    original = passwords.bcrypt.checkpw

    def spy(password: bytes, stored_hash: bytes) -> bool:
        observed.append(stored_hash)
        return original(password, stored_hash)

    monkeypatch.setattr(passwords.bcrypt, "checkpw", spy)

    assert passwords.validate_password(user, "Completely New Passw0rd!09") == []
    assert len(observed) == 3

    observed.clear()
    assert passwords.validate_password(user, "Recent Passw0rd!01") == ["reused"]
    assert len(observed) == 3


def test_empty_history_still_checks_the_current_password(make_user):
    """A fresh account has one candidate: its current hash."""

    user = make_user()
    assert passwords.validate_password(user, PASSWORD) == ["reused"]

