"""
conftest.py — session-scoped test fixtures for the SecTool FastAPI backend.

Uses SQLite in-memory so no PostgreSQL is required.  All tables are created
from the real SQLAlchemy metadata, the `get_db` dependency is overridden, and
three seed users (Admin / Analyst / Viewer) plus one Organization are inserted
before any test runs.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

# --------------------------------------------------------------------------- #
# SQLite engine (in-memory, shared cache so the same DB is visible inside the
# TestClient's worker thread AND the test thread)
# --------------------------------------------------------------------------- #
SQLITE_URL = "sqlite:///file::memory:?cache=shared&uri=true"

test_engine = create_engine(
    SQLITE_URL,
    connect_args={"check_same_thread": False},
)

# SQLite does not enforce FK constraints by default; enable them so
# cascade-delete tests behave correctly.
@event.listens_for(test_engine, "connect")
def _set_sqlite_pragma(dbapi_conn, _rec):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


# --------------------------------------------------------------------------- #
# Import app *after* engine is ready — we override get_db before the first
# request is processed.
# --------------------------------------------------------------------------- #
from app.database import Base, get_db  # noqa: E402
from app.main import app               # noqa: E402
from app.models import Organization, User  # noqa: E402
from app.security import hash_password, create_access_token  # noqa: E402


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db

# --------------------------------------------------------------------------- #
# Background tasks (CIS audit threads, schedulers, workflow/scan executors)
# create their own sessions via SessionLocal instead of the get_db dependency.
# Rebind SessionLocal to the SQLite testing factory in app.database (covers
# lazy `from app.database import SessionLocal` inside functions) and in every
# module that imported the name at module load — otherwise those code paths
# hit the real PostgreSQL and hang on connection timeouts.
# --------------------------------------------------------------------------- #
import app.database as _app_database          # noqa: E402
import app.cis_auditor as _cis_auditor        # noqa: E402
import app.cis_router as _cis_router          # noqa: E402
import app.cis_scheduler as _cis_scheduler    # noqa: E402
import app.scan_router as _scan_router        # noqa: E402
import app.workflow_router as _workflow_router  # noqa: E402

for _mod in (_app_database, _cis_auditor, _cis_router, _cis_scheduler, _scan_router, _workflow_router):
    _mod.SessionLocal = TestingSessionLocal


# --------------------------------------------------------------------------- #
# One-time DB setup (session scope)
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session", autouse=True)
def setup_database():
    """Create all tables and seed seed data exactly once per test session."""
    Base.metadata.create_all(bind=test_engine)

    db = TestingSessionLocal()
    try:
        # Organisation
        org = Organization(name="Test Corp", slug="test-corp")
        db.add(org)
        db.flush()

        # Admin user
        admin = User(
            organization_id=org.id,
            email="admin@test.com",
            full_name="Test Admin",
            role="Admin",
            password_hash=hash_password("AdminPass1!"),
            is_active=True,
        )
        # Analyst user
        analyst = User(
            organization_id=org.id,
            email="analyst@test.com",
            full_name="Test Analyst",
            role="Analyst",
            password_hash=hash_password("AnalystPass1!"),
            is_active=True,
        )
        # Viewer user (no recognised role — hierarchy level 0, below Analyst)
        viewer = User(
            organization_id=org.id,
            email="viewer@test.com",
            full_name="Test Viewer",
            role="Viewer",
            password_hash=hash_password("ViewerPass1!"),
            is_active=True,
        )
        # Inactive user (for auth tests)
        inactive = User(
            organization_id=org.id,
            email="inactive@test.com",
            full_name="Inactive User",
            role="Analyst",
            password_hash=hash_password("InactivePass1!"),
            is_active=False,
        )
        db.add_all([admin, analyst, viewer, inactive])
        db.commit()
    finally:
        db.close()

    yield

    Base.metadata.drop_all(bind=test_engine)


# --------------------------------------------------------------------------- #
# TestClient (session-scoped — one HTTP client for the whole run)
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session")
def client(setup_database):
    with TestClient(app) as c:
        yield c


# --------------------------------------------------------------------------- #
# Auth-header helpers
# --------------------------------------------------------------------------- #
def _make_headers(email: str, password: str, client: TestClient) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, f"Login failed for {email}: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def auth_headers(client):
    """Bearer token headers for the Admin user."""
    return _make_headers("admin@test.com", "AdminPass1!", client)


@pytest.fixture(scope="session")
def analyst_headers(client):
    """Bearer token headers for the Analyst user."""
    return _make_headers("analyst@test.com", "AnalystPass1!", client)


@pytest.fixture(scope="session")
def viewer_headers(client):
    """Bearer token headers for the Viewer user (role not in hierarchy)."""
    return _make_headers("viewer@test.com", "ViewerPass1!", client)
