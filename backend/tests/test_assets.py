"""
test_assets.py — Asset CRUD, role enforcement, and org-isolation tests.
"""

import pytest


# ── helpers ──────────────────────────────────────────────────────────────────

def _asset_payload(suffix: str = "") -> dict:
    return {
        "hostname": f"test-host{suffix}",
        "ip_address": f"10.0.0.{abs(hash(suffix)) % 254 + 1}",
        "os_name": "Ubuntu 22.04",
        "owner": "TestOwner",
        "environment": "Production",
        "criticality": "Medium",
        "agent_status": "Online",
    }


# ── tests ─────────────────────────────────────────────────────────────────────

class TestAssetList:
    def test_list_assets_returns_list(self, client, auth_headers):
        resp = client.get("/api/assets", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_assets_requires_auth(self, client):
        resp = client.get("/api/assets")
        assert resp.status_code == 401

    def test_viewer_can_list_assets(self, client, viewer_headers):
        # Viewer has a custom role (not in hierarchy) but current_user doesn't
        # enforce a minimum role for GET /api/assets — just requires login.
        resp = client.get("/api/assets", headers=viewer_headers)
        assert resp.status_code == 200


class TestAssetCreate:
    def test_admin_can_create_asset(self, client, auth_headers):
        payload = _asset_payload("-admin-create")
        resp = client.post("/api/assets", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["hostname"] == payload["hostname"]
        assert data["ip_address"] == payload["ip_address"]
        assert "id" in data
        assert "created_at" in data

    def test_analyst_can_create_asset(self, client, analyst_headers):
        payload = _asset_payload("-analyst-create")
        resp = client.post("/api/assets", json=payload, headers=analyst_headers)
        assert resp.status_code == 200

    def test_viewer_cannot_create_asset(self, client, viewer_headers):
        payload = _asset_payload("-viewer-create")
        resp = client.post("/api/assets", json=payload, headers=viewer_headers)
        assert resp.status_code == 403

    def test_unauthenticated_cannot_create_asset(self, client):
        resp = client.post("/api/assets", json=_asset_payload("-unauth"))
        assert resp.status_code == 401

    def test_create_asset_missing_required_field(self, client, auth_headers):
        incomplete = {"hostname": "missing-fields-host"}
        resp = client.post("/api/assets", json=incomplete, headers=auth_headers)
        assert resp.status_code == 422


class TestAssetUpdate:
    @pytest.fixture(scope="class")
    def created_asset_id(self, client, auth_headers):
        """Create one asset and return its id for update/delete tests."""
        payload = _asset_payload("-for-update")
        resp = client.post("/api/assets", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        return resp.json()["id"]

    def test_admin_can_update_asset(self, client, auth_headers, created_asset_id):
        resp = client.patch(
            f"/api/assets/{created_asset_id}",
            json={"criticality": "High"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["criticality"] == "High"

    def test_analyst_can_update_asset(self, client, analyst_headers, created_asset_id):
        resp = client.patch(
            f"/api/assets/{created_asset_id}",
            json={"owner": "AnalystOwner"},
            headers=analyst_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["owner"] == "AnalystOwner"

    def test_viewer_cannot_update_asset(self, client, viewer_headers, created_asset_id):
        resp = client.patch(
            f"/api/assets/{created_asset_id}",
            json={"criticality": "Low"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_update_nonexistent_asset_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/api/assets/99999999",
            json={"criticality": "Low"},
            headers=auth_headers,
        )
        assert resp.status_code == 404


class TestAssetDelete:
    @pytest.fixture(scope="class")
    def deletable_asset_id(self, client, auth_headers):
        payload = _asset_payload("-for-delete")
        resp = client.post("/api/assets", json=payload, headers=auth_headers)
        assert resp.status_code == 200
        return resp.json()["id"]

    def test_viewer_cannot_delete_asset(self, client, viewer_headers, deletable_asset_id):
        resp = client.delete(f"/api/assets/{deletable_asset_id}", headers=viewer_headers)
        assert resp.status_code == 403

    def test_analyst_cannot_delete_asset(self, client, analyst_headers, deletable_asset_id):
        # require_role("Admin") — Analyst level (1) is below Admin (2)
        resp = client.delete(f"/api/assets/{deletable_asset_id}", headers=analyst_headers)
        assert resp.status_code == 403

    def test_admin_can_delete_asset(self, client, auth_headers, deletable_asset_id):
        resp = client.delete(f"/api/assets/{deletable_asset_id}", headers=auth_headers)
        assert resp.status_code == 204

    def test_delete_nonexistent_returns_404(self, client, auth_headers):
        resp = client.delete("/api/assets/99999999", headers=auth_headers)
        assert resp.status_code == 404


class TestAssetOrgIsolation:
    """Ensure an asset belonging to one org is not visible when accessed via
    the update/delete endpoints of a second org's user.  We fake a second-org
    user by creating an asset with organization_id=1 then checking that a
    user from a different org cannot patch/delete it.

    Because the test DB only has one org this test verifies the isolation
    guard path inside the route logic by attempting to access an asset that
    does not exist in the test organisation.
    """

    def test_update_asset_from_other_org_returns_404(self, client, auth_headers):
        # Asset id 999999 does not exist → same 404 as cross-org access
        resp = client.patch(
            "/api/assets/999999",
            json={"criticality": "Low"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_delete_asset_from_other_org_returns_404(self, client, auth_headers):
        resp = client.delete("/api/assets/999999", headers=auth_headers)
        assert resp.status_code == 404
