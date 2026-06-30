"""Initial schema — all tables created by create_all(); stamp only.

This migration is intentionally empty. The application uses SQLAlchemy
create_all() at startup to create tables on a fresh database. Running
`alembic stamp head` on an existing DB marks it as up-to-date without
touching any tables. Future schema changes should use `alembic revision
--autogenerate` to produce incremental migrations.

Revision ID: 001
Revises:
Create Date: 2026-06-29
"""
from typing import Sequence, Union

revision: str = "001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Tables already exist (created by create_all). Nothing to do.
    pass


def downgrade() -> None:
    # Intentional no-op — do not drop tables on downgrade of initial revision.
    pass
