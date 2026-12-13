"""AC2: a cost upgrade happens on the next successful login."""

from __future__ import annotations

import pytest

from app.core.clock import ensure_utc
from app.iam import passwords, service
from app.iam.models import User
from app.iam.service import InvalidCredentials
from tests.support import PASSWORD, reload_user, set_bcrypt_cost


def _login(client, username: str = "member.alpha", password: str = PASSWORD):
    return client.post("/api/iam/login", json={"username": username, "password": password})


def test_next_successful_login_upgrades_the_hash_from_cost_10_to_12(
    make_user, client, db, monkeypatch
):
    """AC2: stored cost 10, configured 12, one login -> stored cost 12."""

    set_bcrypt_cost(monkeypatch, 10)
    user = make_user()
    assert passwords.extract_cost(user.password_hash) == 10

    set_bcrypt_cost(monkeypatch, 12)
    response = _login(client)
    assert response.status_code == 200

    refreshed = reload_user(db, user)
    assert passwords.extract_cost(refreshed.password_hash) == 12
    assert refreshed.password_rehashed_at is not None
    assert passwords.verify_password(PASSWORD, refreshed.password_hash).password_ok is True


def test_failed_login_leaves_the_low_cost_hash_untouched(
    make_user, client, db, monkeypatch
):
    """AC2: a wrong password never rewrites the stored hash."""

    set_bcrypt_cost(monkeypatch, 10)
    user = make_user()
    before_hash = user.password_hash

    set_bcrypt_cost(monkeypatch, 12)
    response = _login(client, "member.alpha", "Definitely Wrong!42")
    assert response.status_code == 401

    refreshed = reload_user(db, user)
    assert refreshed.password_hash == before_hash
    assert refreshed.password_rehashed_at is None


def test_matching_cost_does_not_write_the_row(make_user, client, db):
    """AC2: no upgrade is issued when the stored cost already matches."""

    user = make_user()
    before_hash = user.password_hash
    before_updated_at = user.updated_at

    assert _login(client).status_code == 200

    refreshed = reload_user(db, user)
    assert refreshed.password_hash == before_hash
    assert refreshed.password_rehashed_at is None
    assert ensure_utc(refreshed.updated_at) == ensure_utc(before_updated_at)


def test_needs_rehash_tracks_the_cost_gap_only(make_user):
    """The flag follows the cost comparison, independently of the check result."""

    low_cost_hash = passwords.hash_password(PASSWORD, cost=10)
    high_cost_hash = passwords.hash_password(PASSWORD, cost=12)

    assert passwords.extract_cost(low_cost_hash) == 10
    assert passwords.extract_cost(high_cost_hash) == 12
    assert passwords.verify_password(PASSWORD, low_cost_hash, cost=12).needs_rehash is True
    assert passwords.verify_password(PASSWORD, high_cost_hash, cost=12).needs_rehash is False

    wrong = passwords.verify_password("Other Passw0rd!42", low_cost_hash, cost=12)
    assert wrong.password_ok is False
    assert wrong.needs_rehash is True


def test_service_authenticate_rejects_wrong_password_before_any_upgrade(
    make_user, db, monkeypatch
):
    """The service level path keeps the same ordering guarantee."""

    set_bcrypt_cost(monkeypatch, 10)
    user = make_user()
    set_bcrypt_cost(monkeypatch, 12)

    with pytest.raises(InvalidCredentials):
        service.authenticate(db, user.username, "Nope Passw0rd!42")
    db.expire_all()
    assert passwords.extract_cost(db.get(User, user.id).password_hash) == 10

    authenticated = service.authenticate(db, user.username, PASSWORD)
    assert authenticated.id == user.id
    db.expire_all()
    assert passwords.extract_cost(db.get(User, user.id).password_hash) == 12


def test_login_response_exposes_account_flags(make_user, client):
    """The login payload tells the workbench whether a change is pending."""

    make_user(must_change_password=True)
    response = _login(client)
    body = response.json()
    assert response.status_code == 200
    assert body["token_type"] == "bearer"
    assert body["must_change_password"] is True
    assert body["access_token"]
    assert body["expires_in"] > 0


def test_unknown_account_is_rejected_without_revealing_existence(client):
    """The unknown account path still runs one bcrypt check and returns 401."""

    response = client.post(
        "/api/iam/login",
        json={"username": "nobody.here", "password": PASSWORD},
    )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "INVALID_CREDENTIALS"


def test_inactive_account_cannot_log_in(make_user, client, db):
    """A disabled employee is rejected even with the right password."""

    user = make_user()
    user.is_active = False
    db.flush()
    response = _login(client)
    assert response.status_code == 401

