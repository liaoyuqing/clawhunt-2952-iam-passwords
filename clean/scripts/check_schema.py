"""Print the database version and the IAM schema of the configured database.

Used in the delivery evidence logs after a migration; the URL is read from the
environment so no credential is part of the repository.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine, inspect, text

TABLES = ("iam_users", "password_history")


def main() -> int:
    """Print the engine version and the columns of the IAM tables."""

    url = (os.environ.get("APP_DATABASE_URL") or os.environ.get("TEST_DATABASE_URL") or "").strip()
    if not url:
        print("APP_DATABASE_URL is not set")
        return 2
    engine = create_engine(url, future=True)
    with engine.connect() as connection:
        version = str(connection.execute(text("select version()")).scalar_one())
        print("engine_version=" + version.split(" on ")[0])
        inspector = inspect(connection)
        tables = sorted(inspector.get_table_names())
        joined = ",".join(tables) if tables else "(none)"
        print("tables=" + joined)
        for table in TABLES:
            if table not in tables:
                continue
            columns = [column["name"] for column in inspector.get_columns(table)]
            print(table + "_columns=" + ",".join(columns))
            count = connection.execute(text("select count(*) from " + table)).scalar_one()
            print(table + "_rows=" + str(count))
    engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

