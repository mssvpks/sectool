# SecTool

SecTool is a unified security operations MVP inspired by the asset visibility of Qualys, endpoint telemetry of CrowdStrike, and observability workflows of Datadog.

## What is included

- React dashboard with asset inventory, endpoint health, vulnerabilities, alerts, and telemetry charts.
- Login, JWT-style bearer tokens, roles, and organization-aware data access.
- FastAPI backend with REST endpoints for assets, telemetry, findings, alerts, software inventory, detection rules, incidents, reports, and agent check-ins.
- Agent enrollment keys for authenticated endpoint check-ins.
- Lightweight CVE matching against collected software inventory.
- SQLAlchemy models with SQLite by default and PostgreSQL support through `DATABASE_URL`.
- Agent simulator that sends realistic endpoint data into the backend.
- Docker Compose stack for API, web, and Postgres.

## Quick start

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.seed
uvicorn app.main:app --reload --port 8000
```

Default login:

- Email: `admin@sectool.local`
- Password: `ChangeMe123!`

Default development agent token:

- `agt_dev_enrollment_token`

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

### Agent simulator

With the API running:

```powershell
cd agent
python simulator.py --api http://localhost:8000 --interval 10
```

## Docker

```powershell
docker compose up --build
```

The web app runs at `http://localhost:5173` and the API at `http://localhost:8000`.

## Product direction

The MVP starts with asset inventory and telemetry ingestion. The next major milestones are:

- Real endpoint agent in Go or Rust.
- Authenticated vulnerability scanning.
- CVE enrichment with EPSS, CISA KEV, and vendor advisories.
- Detection rules engine for process/network/file events.
- Alert routing, suppression, and incident workflows.
- OpenTelemetry ingestion for logs, metrics, and traces.
"# sectool" 
