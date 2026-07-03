"""
test_grc.py -- GRC (Governance, Risk & Compliance) endpoint tests.

Covers /api/grc/risks, /api/grc/policies, and /api/grc/audits CRUD plus
auth-enforcement for all three resources.
"""

import pytest


# -- helpers ------------------------------------------------------------------

def _risk_payload(suffix: str = "") -> dict:
    return {
        "title": f"Test Risk{suffix}",
        "description": "A risk created by the test suite",
        "category": "Security",
        "likelihood": 3,
        "impact": 4,
        "status": "Open",
    }


def _policy_payload(suffix: str = "") -> dict:
    return {
        "title": f"Test Policy{suffix}",
        "category": "Information Security",
        "content": "Policy content goes here.",
        "version": "1.0",
        "status": "Draft",
    }


def _audit_payload(suffix: str = "") -> dict:
    return {
        "name": f"Test GRC Audit{suffix}",
        "audit_type": "Internal",
        "scope": "Entire organisation",
    }


# -- Risk register ------------------------------------------------------------

class TestGrcRiskList:
    def test_list_risks_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/risks", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_risks_requires_auth(self, client):
        resp = client.get("/api/grc/risks")
        assert resp.status_code == 401

    def test_viewer_cannot_list_risks(self, client, viewer_headers):
        # _analyst requires Admin or Analyst; Viewer is neither
        resp = client.get("/api/grc/risks", headers=viewer_headers)
        assert resp.status_code == 403


class TestGrcRiskCreate:
    def test_admin_can_create_risk(self, client, auth_headers):
        payload = _risk_payload("-admin")
        resp = client.post("/api/grc/risks", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["title"] == payload["title"]
        assert data["likelihood"] == payload["likelihood"]
        assert data["impact"] == payload["impact"]
        assert data["risk_score"] == payload["likelihood"] * payload["impact"]
        assert "id" in data

    def test_analyst_can_create_risk(self, client, analyst_headers):
        resp = client.post("/api/grc/risks", json=_risk_payload("-analyst"), headers=analyst_headers)
        assert resp.status_code == 201

    def test_create_risk_requires_auth(self, client):
        resp = client.post("/api/grc/risks", json=_risk_payload("-unauth"))
        assert resp.status_code == 401

    def test_list_risks_contains_created_risk(self, client, auth_headers):
        title = "Unique-List-Risk-XYZ"
        client.post("/api/grc/risks", json={**_risk_payload(), "title": title}, headers=auth_headers)
        risks = client.get("/api/grc/risks", headers=auth_headers).json()
        titles = [r["title"] for r in risks]
        assert title in titles


class TestGrcRiskUpdate:
    @pytest.fixture(scope="class")
    def risk_id(self, client, auth_headers):
        resp = client.post("/api/grc/risks", json=_risk_payload("-update"), headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_patch_risk_updates_treatment_plan(self, client, auth_headers, risk_id):
        resp = client.patch(
            f"/api/grc/risks/{risk_id}",
            json={**_risk_payload("-update"), "treatment_plan": "Apply firewall rules"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["treatment_plan"] == "Apply firewall rules"

    def test_patch_risk_updates_status(self, client, auth_headers, risk_id):
        resp = client.patch(
            f"/api/grc/risks/{risk_id}",
            json={**_risk_payload("-update"), "status": "Accepted"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "Accepted"

    def test_patch_nonexistent_risk_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/api/grc/risks/99999999",
            json=_risk_payload(),
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_patch_risk_requires_auth(self, client, risk_id):
        resp = client.patch(f"/api/grc/risks/{risk_id}", json=_risk_payload())
        assert resp.status_code == 401


class TestGrcRiskDelete:
    @pytest.fixture(scope="class")
    def deletable_risk_id(self, client, auth_headers):
        resp = client.post("/api/grc/risks", json=_risk_payload("-delete"), headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_analyst_cannot_delete_risk(self, client, analyst_headers, deletable_risk_id):
        # delete_risk requires Admin role
        resp = client.delete(f"/api/grc/risks/{deletable_risk_id}", headers=analyst_headers)
        assert resp.status_code == 403

    def test_admin_can_delete_risk(self, client, auth_headers, deletable_risk_id):
        resp = client.delete(f"/api/grc/risks/{deletable_risk_id}", headers=auth_headers)
        assert resp.status_code == 204

    def test_delete_nonexistent_risk_returns_404(self, client, auth_headers):
        resp = client.delete("/api/grc/risks/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_risk_requires_auth(self, client, deletable_risk_id):
        resp = client.delete(f"/api/grc/risks/{deletable_risk_id}")
        assert resp.status_code == 401


# -- Policy library -----------------------------------------------------------

class TestGrcPolicyList:
    def test_list_policies_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/policies", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_policies_requires_auth(self, client):
        resp = client.get("/api/grc/policies")
        assert resp.status_code == 401


class TestGrcPolicyCreate:
    def test_admin_can_create_policy(self, client, auth_headers):
        payload = _policy_payload("-admin")
        resp = client.post("/api/grc/policies", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["title"] == payload["title"]
        assert data["category"] == payload["category"]
        assert data["status"] == "Draft"
        assert "id" in data

    def test_analyst_can_create_policy(self, client, analyst_headers):
        resp = client.post("/api/grc/policies", json=_policy_payload("-analyst"), headers=analyst_headers)
        assert resp.status_code == 201

    def test_create_policy_requires_auth(self, client):
        resp = client.post("/api/grc/policies", json=_policy_payload("-unauth"))
        assert resp.status_code == 401

    def test_list_policies_contains_created_policy(self, client, auth_headers):
        title = "Unique-Policy-ABC-123"
        client.post("/api/grc/policies", json={**_policy_payload(), "title": title}, headers=auth_headers)
        policies = client.get("/api/grc/policies", headers=auth_headers).json()
        titles = [p["title"] for p in policies]
        assert title in titles


# -- GRC audits ---------------------------------------------------------------

class TestGrcAuditList:
    def test_list_grc_audits_returns_list(self, client, auth_headers):
        resp = client.get("/api/grc/audits", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_grc_audits_requires_auth(self, client):
        resp = client.get("/api/grc/audits")
        assert resp.status_code == 401


class TestGrcAuditCreate:
    def test_admin_can_create_grc_audit(self, client, auth_headers):
        payload = _audit_payload("-admin")
        resp = client.post("/api/grc/audits", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == payload["name"]
        assert data["audit_type"] == "Internal"
        assert "id" in data

    def test_analyst_can_create_grc_audit(self, client, analyst_headers):
        resp = client.post("/api/grc/audits", json=_audit_payload("-analyst"), headers=analyst_headers)
        assert resp.status_code == 201

    def test_create_grc_audit_requires_auth(self, client):
        resp = client.post("/api/grc/audits", json=_audit_payload("-unauth"))
        assert resp.status_code == 401

    def test_list_grc_audits_contains_created_audit(self, client, auth_headers):
        name = "Unique-GRC-Audit-ZZZ"
        client.post("/api/grc/audits", json={**_audit_payload(), "name": name}, headers=auth_headers)
        audits = client.get("/api/grc/audits", headers=auth_headers).json()
        names = [a["name"] for a in audits]
        assert name in names
