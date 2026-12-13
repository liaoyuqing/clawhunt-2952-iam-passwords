"""Pytest plugin that injects one deliberate defect for the reverse controls.

Set ``REVERSE_CONTROL`` to the defect name before starting pytest. Each defect
corresponds to a mistake this ticket is meant to prevent; the matching test must
fail. The runner in ``scripts/reverse_control.py`` starts one pytest process per
defect so no state leaks between runs.
"""

from __future__ import annotations

import os


def _no_prehash() -> None:
    """Hash the raw password bytes (bcrypt then truncates at 72 bytes)."""

    from app.iam import passwords

    def truncated_prehash(password: str) -> bytes:
        return password.encode("utf-8")[:72]

    passwords.prehash = truncated_prehash


def _no_rehash_upgrade() -> None:
    """Report a successful login without ever rewriting a low cost hash."""

    from app.iam import passwords, service

    def authenticate(db, username: str, password: str):
        user = service.find_user_by_username(db, username)
        if user is None or not user.is_active:
            raise service.InvalidCredentials()
        if not passwords.verify_password(password, user.password_hash).password_ok:
            raise service.InvalidCredentials()
        return user

    service.authenticate = authenticate


def _first_code_only() -> None:
    """Return only the first violated rule, as a fail-fast implementation would."""

    from app.iam import passwords

    original = passwords.validate_password

    def validate_first_only(user, new_password, **kwargs):
        codes = original(user, new_password, **kwargs)
        return codes[:1]

    passwords.validate_password = validate_first_only


def _write_before_old_password_check() -> None:
    """Append a history row before the current password is verified."""

    from app.iam import passwords, service

    original = service.change_password

    def change_password(db, user, old_password, new_password, *, current_token=None):
        service.record_password_history(
            db,
            user,
            passwords.hash_password("mutated-history-entry", cost=4),
        )
        db.commit()
        return original(
            db,
            user,
            old_password,
            new_password,
            current_token=current_token,
        )

    service.change_password = change_password


DEFECTS = {
    "no_prehash": _no_prehash,
    "no_rehash_upgrade": _no_rehash_upgrade,
    "first_code_only": _first_code_only,
    "write_before_old_password_check": _write_before_old_password_check,
}


def pytest_configure(config) -> None:
    """Apply the defect selected through the environment."""

    name = os.environ.get("REVERSE_CONTROL", "").strip()
    if not name:
        return
    if name not in DEFECTS:
        raise RuntimeError(f"unknown REVERSE_CONTROL value: {name}")
    DEFECTS[name]()

