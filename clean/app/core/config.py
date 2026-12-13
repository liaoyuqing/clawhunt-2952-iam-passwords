"""Runtime configuration for the password service.

Every value is read from process environment variables with the ``APP_`` prefix,
as required by the platform conventions: no credential or tunable is stored in
the repository.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Settings resolved from environment variables.

    ``APP_BCRYPT_COST`` defaults to 12 in production; test environments set 4 to
    keep the suite fast while still exercising a real bcrypt cost parameter.
    """

    model_config = SettingsConfigDict(env_prefix="APP_", extra="ignore")

    bcrypt_cost: int = Field(default=12)
    database_url: str = Field(default="sqlite+pysqlite:///./var/iam_dev.sqlite3")
    password_min_length: int = Field(default=10)
    password_max_length: int = Field(default=64)
    password_history_limit: int = Field(default=5)
    access_token_ttl_seconds: int = Field(default=1800)

    @field_validator("bcrypt_cost")
    @classmethod
    def _cost_within_bcrypt_range(cls, value: int) -> int:
        if value < 4 or value > 16:
            raise ValueError("APP_BCRYPT_COST must be between 4 and 16")
        return value

    @field_validator("password_min_length", "password_max_length")
    @classmethod
    def _positive_length(cls, value: int) -> int:
        if value < 1:
            raise ValueError("password length limits must be positive")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached settings instance."""

    return Settings()


def reset_settings() -> None:
    """Drop the cached settings so a changed environment is picked up again."""

    get_settings.cache_clear()

