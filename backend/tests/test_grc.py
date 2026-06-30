"""
test_grc.py — GRC risks, policies, and frameworks CRUD tests.
Routes live under /api/grc/ (grc_router).
"""

import pytest


class TestGrcRisks:
    @pytest.fixture(scope="class")
    def created_risk(self, client, auth_headers):
        payload = {
            "title": "Test Risk: Unpatched OpenSSL",
            "description": "Critical CVE exposure on prod servers.",
            "category": "Security",
            "likelihood": 4,
            "impact": 5,
            "status": "Open",
            "owner": "security-team@test.com",
        }
        resp = client.post("/api/grc/risks", json=payload, headers=auth_headers)
        assert resp.status_code == 201, resp.text
        return resp.json()

    def test_create_risk_returns_201(self, created_risk):
        assert created_risk["title"] == "Test Risk: Unpatched OpenSSL"
        assert created_risk["likelihood"] == 4
        assert created_risk["impact"] == 5
        assert created_risk["risk_score"] == 20  # 4 * 5

    def test_list_risks_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/risks", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_risks_includes_created(self, client, auth_headers, created_risk):
        resp = client.get("/api/grc/risks", headers=auth_headers)
        ids = [r["id"] for r in resp.json()]
        assert created_risk["id"] in ids

    def test_list_risks_filter_status(self, client, auth_headers):
        resp = client.get("/api/grc/risks?status=Open", headers=auth_headers)
        assert resp.status_code == 200
        for risk in resp.json():
            assert risk["status"] == "Open"

    def test_list_risks_filter_category(self, client, auth_headers):
        resp = client.get("/api/grc/risks?category=Security", headers=auth_headers)
        assert resp.status_code == 200
        for risk in resp.json():
            assert risk["category"] == "Security"

    def test_viewer_cannot_list_risks(self, client, viewer_headers):
        # require_role("Admin", "Analyst") — Viewer is below Analyst
        resp = client.get("/api/grc/risks", headers=viewer_headers)
        assert resp.status_code == 403

    def test_update_risk(self, client, auth_headers, created_risk):
        risk_id = created_risk["id"]
        resp = client.patch(
            f"/api/grc/risks/{risk_id}",
            json={
                "title": "Updated Risk Title",
                "likelihood": 3,
                "impact": 4,
                "category": "Security",
                "status": "Mitigated",
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["title"] == "Updated Risk Title"
        assert data["risk_score"] == 12  # 3 * 4

    def test_update_nonexistent_risk_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/api/grc/risks/99999999",
            json={"title": "Ghost", "likelihood": 1, "impact": 1, "category": "Security"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_analyst_can_create_risk(self, client, analyst_headers):
        payload = {
            "title": "Analyst Created Risk",
            "category": "Operational",
            "likelihood": 2,
            "impact": 2,
        }
        resp = client.post("/api/grc/risks", json=payload, headers=analyst_headers)
        assert resp.status_code == 201

    def test_viewer_cannot_create_risk(self, client, viewer_headers):
        resp = client.post(
            "/api/grc/risks",
            json={"title": "Viewer Risk", "likelihood": 1, "impact": 1},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_delete_risk_admin(self, client, auth_headers):
        # Create a throwaway risk then delete it
        resp = client.post(
            "/api/grc/risks",
            json={"title": "Delete Me", "likelihood": 1, "impact": 1, "category": "Security"},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        risk_id = resp.json()["id"]
        del_resp = client.delete(f"/api/grc/risks/{risk_id}", headers=auth_headers)
        assert del_resp.status_code == 204

    def test_delete_risk_analyst_forbidden(self, client, analyst_headers):
        # Create a risk as admin, then analyst tries to delete it
        from tests.conftest import TestingSessionLocal
        from app.models import GrcRisk
        db = TestingSessionLocal()
        try:
            risk = GrcRisk(
                organization_id=1,
                title="Analyst Cannot Delete",
                category="Security",
                likelihood=1,
                impact=1,
                risk_score=1,
                created_by="admin@test.com",
            )
            db.add(risk)
            db.commit()
            risk_id = risk.id
        finally:
            db.close()

        resp = client.delete(f"/api/grc/risks/{risk_id}", headers=analyst_headers)
        assert resp.status_code == 403


class TestGrcPolicies:
    @pytest.fixture(scope="class")
    def created_policy(self, client, auth_headers):
        payload = {
            "title": "Acceptable Use Policy v1",
            "category": "Information Security",
            "content": "Users shall not use company systems for personal gain.",
            "version": "1.0",
            "status": "Draft",
            "owner": "CISO",
        }
        resp = client.post("/api/grc/policies", json=payload, headers=auth_headers)
        assert resp.status_code == 201, resp.text
        return resp.json()

    def test_create_policy_returns_201(self, created_policy):
        assert created_policy["title"] == "Acceptable Use Policy v1"
        assert created_policy["status"] == "Draft"

    def test_list_policies_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/policies", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_policies_includes_created(self, client, auth_headers, created_policy):
        resp = client.get("/api/grc/policies", headers=auth_headers)
        ids = [p["id"] for p in resp.json()]
        assert created_policy["id"] in ids

    def test_get_policy_by_id(self, client, auth_headers, created_policy):
        pid = created_policy["id"]
        resp = client.get(f"/api/grc/policies/{pid}", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["id"] == pid

    def test_get_nonexistent_policy_returns_404(self, client, auth_headers):
        resp = client.get("/api/grc/policies/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_viewer_cannot_list_policies(self, client, viewer_headers):
        resp = client.get("/api/grc/policies", headers=viewer_headers)
        assert resp.status_code == 403

    def test_analyst_can_create_policy(self, client, analyst_headers):
        payload = {
            "title": "Analyst Policy",
            "category": "Privacy",
            "status": "Draft",
        }
        resp = client.post("/api/grc/policies", json=payload, headers=analyst_headers)
        assert resp.status_code == 201


class TestGrcFrameworks:
    def test_list_frameworks_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/frameworks", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)

    def test_viewer_cannot_list_frameworks(self, client, viewer_headers):
        resp = client.get("/api/grc/frameworks", headers=viewer_headers)
        assert resp.status_code == 403
