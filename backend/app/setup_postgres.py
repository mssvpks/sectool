from __future__ import annotations

import os

import psycopg
from psycopg import sql

from app.config import get_settings
from app.database import Base, engine
from app.seed import seed


DEFAULT_ADMIN_URL = "postgresql://postgres:postgres@localhost:5432/postgres"
APP_DB = os.getenv("SECTOOL_DB_NAME", "sectool")
APP_USER = os.getenv("SECTOOL_DB_USER", "sectool")
APP_PASSWORD = os.getenv("SECTOOL_DB_PASSWORD", "sectool")


def admin_connection() -> psycopg.Connection:
    url = os.getenv("POSTGRES_ADMIN_URL", DEFAULT_ADMIN_URL)
    return psycopg.connect(url, autocommit=True)


def ensure_role_and_database() -> None:
    with admin_connection() as conn:
        role_exists = conn.execute("select 1 from pg_roles where rolname = %s", (APP_USER,)).fetchone()
        if role_exists is None:
            conn.execute(
                sql.SQL("create role {} with login password {}").format(
                    sql.Identifier(APP_USER),
                    sql.Literal(APP_PASSWORD),
                )
            )
        else:
            conn.execute(
                sql.SQL("alter role {} with login password {}").format(
                    sql.Identifier(APP_USER),
                    sql.Literal(APP_PASSWORD),
                )
            )

        db_exists = conn.execute("select 1 from pg_database where datname = %s", (APP_DB,)).fetchone()
        if db_exists is None:
            conn.execute(
                sql.SQL("create database {} owner {}").format(
                    sql.Identifier(APP_DB),
                    sql.Identifier(APP_USER),
                )
            )


def initialize_schema() -> None:
    Base.metadata.create_all(bind=engine)
    seed()


if __name__ == "__main__":
    print("Creating SecTool Postgres role/database...")
    ensure_role_and_database()
    print(f"Initializing schema from {get_settings().database_url}...")
    initialize_schema()
    print("Postgres setup complete.")
