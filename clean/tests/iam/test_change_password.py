"""AC4: the change password endpoint and its zero-write guarantees."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.core.clock import ensure_utc, utcnow
from app.iam import passwords, service
from tests.support import (
    NEW_PASSWORD,
    PASSWORD,
    bearer,
    history_count,
    history_hashes,
    reload_user,
)

OLD_CHANGED_AT = utcnow() - timedelta(days=45)
HISTORY = ("Previous Passw0rd!01", "Previous Passw0rd!02")


@pytest.fixture()
def employee(make_user):
    """An employee whose password must be changed at next login."""

    return make_user(
        password_changed_at=OLD_CHANGED_AT,
        must_change_password=True,
        with_history=HISTORY,
    )


def _change(client, token: str, old_password: str, new_password: str):
    return client.post(
        "/api/iam/me/password",
        headers=bearer(token),
        json={"old_password": old_password, "new_password": new_password},
    )


def test_wrong_current_password_returns_400_and_writes_nothing(employee, client, login, db):
    """AC4: 400 with a stable code, and no row changes anywhere."""

    token = login().json()["access_token"]
    before_hash = employee.password_hash
    before_changed_at = employee.password_changed_at
    before_updated_at = employee.updated_at
    before_rows = history_count(db, employee.id)

    response = _change(client, token, "Totally Wrong!42", NEW_PASSWORD)

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "OLD_PASSWORD_MISMATCH"
    refreshed = reload_user(db, employee)
    assert refreshed.password_hash == before_hash
    assert ensure_utc(refreshed.password_changed_at) == ensure_utc(before_changed_at)
    assert ensure_utc(refreshed.updated_at) == ensure_utc(before_updated_at)
    assert refreshed.must_change_password is True
    assert history_count(db, employee.id) == before_rows


def test_policy_violation_returns_422_with_every_code_and_no_writes(employee, client, login, db):
    """A rejected new password reports all codes and leaves the row untouched."""

    token = login().json()["access_token"]
    before_hash = employee.password_hash
    before_rows = history_count(db, employee.id)

    response = _change(client, token, PASSWORD, "abc")

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == "PASSWORD_POLICY_VIOLATION"
    assert detail["codes"] == ["too_short", "too_simple"]
    refreshed = reload_user(db, employee)
    assert refreshed.password_hash == before_hash
    assert history_count(db, employee.id) == before_rows


def test_successful_change_updates_state_history_and_other_sessions(employee, client, login, db):
    """A successful change rotates the hash, clears the flag and revokes peers."""

    first_token = login().json()["access_token"]
    second_token = login().json()["access_token"]
    assert first_token != second_token
    before_rows = history_count(db, employee.id)

    response = _change(client, first_token, PASSWORD, NEW_PASSWORD)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["revoked_sessions"] >= 1

    refreshed = reload_user(db, employee)
    assert refreshed.must_change_password is False
    assert ensure_utc(refreshed.password_changed_at) > OLD_CHANGED_AT
    assert history_count(db, employee.id) == before_rows + 1

    newest_history = history_hashes(db, employee.id)[0]
    assert passwords.verify_password(PASSWORD, newest_history).password_ok is True

    assert client.get("/api/iam/me", headers=bearer(second_token)).status_code == 401
    assert client.get("/api/iam/me", headers=bearer(first_token)).status_code == 200
    assert login("member.alpha", PASSWORD).status_code == 401
    assert login("member.alpha", NEW_PASSWORD).status_code == 200


def test_session_revocation_hook_is_called_exactly_once(employee, client, login, db, monkeypatch):
    """The revocation integration point is called once with the caller token."""

    calls: list[tuple[object, str | None]] = []

    def recorder(database, user_id, current_token=None):
        calls.append((user_id, current_token))
        return 2

    monkeypatch.setattr(service, "revoke_other_sessions", recorder)
    token = login().json()["access_token"]

    response = _change(client, token, PASSWORD, NEW_PASSWORD)

    assert response.status_code == 200
    assert response.json()["revoked_sessions"] == 2
    assert len(calls) == 1
    assert str(calls[0][0]) == str(employee.id)
    assert calls[0][1] == token


def test_missing_old_password_is_a_validation_error(employee, client, login):
    """The old password is a required field, so omitting it fails validation."""

    token = login().json()["access_token"]
    response = client.post(
        "/api/iam/me/password",
        headers=bearer(token),
        json={"new_password": NEW_PASSWORD},
    )
    assert response.status_code == 422
    assert isinstance(response.json()["detail"], list)


def test_change_requires_a_valid_session(client):
    """Without a bearer token the endpoint refuses the request."""

    response = client.post(
        "/api/iam/me/password",
        json={"old_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 401

    bogus = client.post(
        "/api/iam/me/password",
        headers=bearer("not-a-real-token"),
        json={"old_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert bogus.status_code == 401


def test_reusing_the_current_password_is_rejected(employee, client, login, db):
    """The new password must differ from the current credential."""

    token = login().json()["access_token"]
    before_rows = history_count(db, employee.id)

    response = _change(client, token, PASSWORD, PASSWORD)

    assert response.status_code == 422
    assert response.json()["detail"]["codes"] == ["reused"]
    assert history_count(db, employee.id) == before_rows

