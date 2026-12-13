"""Shared fixtures for the IAM password test suite.

The suite runs against SQLite by default and against PostgreSQL 16 when
``TEST_DATABASE_URL`` is exported, so the same assertions cover both dialects.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, delete
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

os.environ.setdefault("APP_BCRYPT_COST", "4")

from app.core.clock import utcnow
from app.core.config import get_settings, reset_settings
from app.core.db import Base, get_db
from app.iam import passwords
from app.iam.integration.sessions import reset_sessions
from app.iam.models import PasswordHistory, User
from app.main import create_app
from tests.support import NEW_PASSWORD, PASSWORD


def build_engine() -> Engine:
    """Create the engine for the configured test database."""

    url = os.environ.get("TEST_DATABASE_URL", "").strip()
    if url:
        return create_engine(url, future=True, pool_pre_ping=True)
    return create_engine(
        "sqlite+pysqlite://",
        future=True,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    """Create the schema once per session and drop it afterwards."""

    database = build_engine()
    Base.metadata.create_all(database)
    yield database
    Base.metadata.drop_all(database)
    database.dispose()


@pytest.fixture()
def db(engine: Engine) -> Iterator[Session]:
    """Yield a session and clear both tables after the test."""

    session = Session(bind=engine, expire_on_commit=False, autoflush=False)
    try:
        yield session
    finally:
        session.rollback()
        session.close()
        with engine.begin() as connection:
            connection.execute(delete(PasswordHistory))
            connection.execute(delete(User))


@pytest.fixture(autouse=True)
def test_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin a fast bcrypt cost and reset cached state around every test."""

    monkeypatch.setenv("APP_BCRYPT_COST", "4")
    reset_settings()
    reset_sessions()
    yield
    reset_settings()
    reset_sessions()


@pytest.fixture()
def client(db: Session) -> Iterator[TestClient]:
    """Return a test client that shares the test session."""

    application = create_app()

    def override_get_db() -> Iterator[Session]:
        yield db

    application.dependency_overrides[get_db] = override_get_db
    with TestClient(application) as test_client:
        yield test_client
    application.dependency_overrides.clear()


@pytest.fixture()
def make_user(db: Session):
    """Return a factory that inserts an employee account with optional history."""

    def factory(
        username: str = "member.alpha",
        password: str = PASSWORD,
        mobile: str | None = "13800001234",
        cost: int | None = None,
        must_change_password: bool = False,
        password_changed_at=None,
        with_history: tuple[str, ...] = (),
    ) -> User:
        user = User(
            org_id=uuid.uuid4(),
            site_id=uuid.uuid4(),
            username=username,
            mobile=mobile,
            password_hash=passwords.hash_password(password, cost=cost),
            password_changed_at=password_changed_at,
            must_change_password=must_change_password,
        )
        db.add(user)
        db.flush()
        base = utcnow() - timedelta(hours=len(with_history) + 1)
        for index, historic in enumerate(with_history):
            db.add(
                PasswordHistory(
                    user_id=user.id,
                    org_id=user.org_id,
                    password_hash=passwords.hash_password(historic, cost=cost),
                    created_at=base + timedelta(minutes=index),
                )
            )
        db.flush()
        return user

    return factory


@pytest.fixture()
def login(client: TestClient):
    """Return a helper that logs in and returns the parsed token payload."""

    def authenticate(username: str = "member.alpha", password: str = PASSWORD):
        response = client.post(
            "/api/iam/login",
            json={"username": username, "password": password},
        )
        return response

    return authenticate


def bearer(token: str) -> dict[str, str]:
    """Return the Authorization header for ``token``."""

    return {"Authorization": f"Bearer {token}"}

