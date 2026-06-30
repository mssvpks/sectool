# SecTool backend — common development tasks
# Usage: make <target>

.PHONY: help dev migrate-new migrate-up migrate-down migrate-history \
        migrate-current migrate-stamp test test-cov lint

help:
	@echo "SecTool backend tasks:"
	@echo ""
	@echo "  make dev              Start uvicorn in reload mode"
	@echo "  make migrate-new n=   Generate a new Alembic migration"
	@echo "  make migrate-up       Apply all pending migrations"
	@echo "  make migrate-down     Roll back the last migration"
	@echo "  make migrate-history  Show migration history"
	@echo "  make migrate-current  Show current revision"
	@echo "  make migrate-stamp    Stamp existing DB as head (no DDL)"
	@echo "  make test             Run test suite"
	@echo "  make test-cov         Run tests with coverage report"

# ─── Server ────────────────────────────────────────────────────────────────────
dev:
	uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# ─── Migrations ────────────────────────────────────────────────────────────────
#
# Workflow for schema changes:
#   1. Add/modify a model in app/models.py
#   2. Run:  make migrate-new n="describe_your_change"
#            e.g. make migrate-new n="add_asset_labels_column"
#   3. Review the generated file in migrations/versions/
#   4. Run:  make migrate-up   (or alembic upgrade head)
#   5. Commit both the model change AND the migration file
#
# Fresh database (no existing tables):
#   make migrate-up   — Alembic creates all tables via the migration chain
#
# Existing database with tables already created by create_all():
#   make migrate-stamp  — marks DB as head without running any SQL
#   Then use migrate-new / migrate-up for all future changes

ifndef n
n = auto_$(shell date +%Y%m%d_%H%M%S)
endif

migrate-new:
	alembic revision --autogenerate -m "$(n)"

migrate-up:
	alembic upgrade head

migrate-down:
	alembic downgrade -1

migrate-history:
	alembic history --verbose

migrate-current:
	alembic current

migrate-stamp:
	alembic stamp head

# ─── Tests ─────────────────────────────────────────────────────────────────────
test:
	pytest tests/ -v

test-cov:
	pytest tests/ -v --cov=app --cov-report=term-missing --cov-report=html

lint:
	ruff check app/
