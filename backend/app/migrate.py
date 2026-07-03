"""Run once to add Phase 2 columns to existing tables (safe — uses IF NOT EXISTS)."""
import sys
from pathlib import Path

if __name__ == "__main__" and __package__ is None:
    sys.path.append(str(Path(__file__).resolve().parents[1]))

from sqlalchemy import text
from app.database import engine, Base
from app.models import *  # noqa: F401,F403 — ensure all models are registered


MIGRATIONS = [
    # Phase 2 — Finding lifecycle columns
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS assigned_to      VARCHAR(160)",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS due_date         TIMESTAMPTZ",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_score       FLOAT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation_notes TEXT",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediated_at    TIMESTAMPTZ",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified_at      TIMESTAMPTZ",
    # Phase 8 — Workflow execution engine
    "ALTER TABLE workflow_instances ADD COLUMN IF NOT EXISTS last_error TEXT",
]


def run():
    Base.metadata.create_all(bind=engine)
    print("Tables created/verified.")

    with engine.begin() as conn:
        for sql in MIGRATIONS:
            try:
                conn.execute(text(sql))
                print(f"  OK: {sql[:60]}")
            except Exception as exc:
                print(f"  SKIP ({exc}): {sql[:60]}")

    print("Migration complete.")


if __name__ == "__main__":
    run()
