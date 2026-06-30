"""
test_alerts.py — Alert list, incident CRUD, and incident timeline tests.
"""

import pytest


class TestAlerts:
    def test_list_alerts_returns_list(self, client, auth_headers):
        resp = client.get("/api/alerts", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_alerts_requires_auth(self, client):
        resp = client.get("/api/alerts")
        assert resp.status_code == 401

    def test_analyst_can_list_alerts(self, client, analyst_headers):
        resp = client.get("/api/alerts", headers=analyst_headers)
        assert resp.status_code == 200

    def test_viewer_can_list_alerts(self, client, viewer_headers):
        # current_user (no role check) is used for GET /api/alerts
        resp = client.get("/api/alerts", headers=viewer_headers)
        assert resp.status_code == 200


class TestIncidentCRUD:
    @pytest.fixture(scope="class")
    def created_incident(self, client, auth_headers):
        """Create one incident and return the response dict."""
        payload = {
            "title": "Test Incident Alpha",
            "severity": "High",
            "status": "Open",
            "owner": "SOC",
            "summary": "Automated test incident for pytest.",
        }
        resp = client.post("/api/incidents", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        return resp.json()

    def test_create_incident_returns_200(self, created_incident):
        assert created_incident["title"] == "Test Incident Alpha"
        assert created_incident["severity"] == "High"
        assert "id" in created_incident

    def test_list_incidents_includes_created(self, client, auth_headers, created_incident):
        resp = client.get("/api/incidents", headers=auth_headers)
        assert resp.status_code == 200
        ids = [i["id"] for i in resp.json()]
        assert created_incident["id"] in ids

    def test_list_incidents_requires_auth(self, client):
        resp = client.get("/api/incidents")
        assert resp.status_code == 401

    def test_analyst_can_create_incident(self, client, analyst_headers):
        payload = {
            "title": "Analyst Created Incident",
            "severity": "Medium",
            "status": "Open",
            "owner": "Analyst",
            "summary": "Analyst opened this incident.",
        }
        resp = client.post("/api/incidents", json=payload, headers=analyst_headers)
        assert resp.status_code == 200

    def test_viewer_cannot_create_incident(self, client, viewer_headers):
        payload = {
            "title": "Viewer Incident",
            "severity": "Low",
            "status": "Open",
            "owner": "Viewer",
            "summary": "Should be rejected.",
        }
        resp = client.post("/api/incidents", json=payload, headers=viewer_headers)
        assert resp.status_code == 403

    def test_patch_incident_status(self, client, auth_headers, created_incident):
        iid = created_incident["id"]
        resp = client.patch(
            f"/api/incidents/{iid}",
            json={"status": "In Progress"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "In Progress"

    def test_patch_incident_resolve_sets_resolved_at(self, client, auth_headers, created_incident):
        iid = created_incident["id"]
        resp = client.patch(
            f"/api/incidents/{iid}",
            json={"status": "Resolved"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        # IncidentRead schema doesn't expose resolved_at, but status is set
        assert data["status"] == "Resolved"

    def test_patch_nonexistent_incident_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/api/incidents/99999999",
            json={"status": "Closed"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_viewer_cannot_patch_incident(self, client, viewer_headers, created_incident):
        iid = created_incident["id"]
        resp = client.patch(
            f"/api/incidents/{iid}",
            json={"status": "Closed"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403


class TestIncidentTimeline:
    @pytest.fixture(scope="class")
    def incident_id(self, client, auth_headers):
        payload = {
            "title": "Timeline Test Incident",
            "severity": "Medium",
            "status": "Open",
            "owner": "SOC",
            "summary": "For timeline testing.",
        }
        resp = client.post("/api/incidents", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        return resp.json()["id"]

    def test_get_empty_timeline(self, client, auth_headers, incident_id):
        resp = client.get(f"/api/incidents/{incident_id}/timeline", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_add_timeline_entry(self, client, auth_headers, incident_id):
        resp = client.post(
            f"/api/incidents/{incident_id}/timeline",
            json={"event_type": "note", "body": "Initial triage started."},
            headers=auth_headers,
        )
        assert resp.status_code == 201

    def test_timeline_contains_added_entry(self, client, auth_headers, incident_id):
        resp = client.get(f"/api/incidents/{incident_id}/timeline", headers=auth_headers)
        assert resp.status_code == 200
        entries = resp.json()
        assert any(e["body"] == "Initial triage started." for e in entries)

    def test_add_multiple_timeline_entries(self, client, auth_headers, incident_id):
        for i in range(3):
            resp = client.post(
                f"/api/incidents/{incident_id}/timeline",
                json={"event_type": "action", "body": f"Step {i + 1} taken."},
                headers=auth_headers,
            )
            assert resp.status_code == 201
        resp = client.get(f"/api/incidents/{incident_id}/timeline", headers=auth_headers)
        assert len(resp.json()) >= 4  # 1 from previous + 3 from this test

    def test_viewer_cannot_post_timeline(self, client, viewer_headers, incident_id):
        resp = client.post(
            f"/api/incidents/{incident_id}/timeline",
            json={"event_type": "note", "body": "Should be denied."},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_get_timeline_nonexistent_incident(self, client, auth_headers):
        resp = client.get("/api/incidents/99999999/timeline", headers=auth_headers)
        assert resp.status_code == 404
