"""
test_edr.py -- EDR & Threat Detection endpoint tests.

Covers /api/edr/iocs, /api/edr/threats, /api/edr/fim, and asset-specific
process/network endpoints.  No real agent connections are made.
"""

import pytest


# -- helpers ------------------------------------------------------------------

def _asset_payload(suffix: str = "") -> dict:
    return {
        "hostname": f"edr-test-host{suffix}",
        "ip_address": f"10.10.{abs(hash(suffix)) % 254}.1",
        "os_name": "Ubuntu 22.04",
        "owner": "EDRTestOwner",
        "environment": "Staging",
        "criticality": "Low",
        "agent_status": "Online",
    }


def _ioc_payload(suffix: str = "") -> dict:
    return {
        "ioc_type": "hash",
        "value": f"abc123def456{suffix}",
        "severity": "high",
        "source": "manual",
        "description": f"Test IOC{suffix}",
    }


# -- IOC list -----------------------------------------------------------------

class TestEdrIocList:
    def test_list_iocs_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/iocs", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_iocs_requires_auth(self, client):
        resp = client.get("/api/edr/iocs")
        assert resp.status_code == 401


# -- IOC create ---------------------------------------------------------------

class TestEdrIocCreate:
    def test_admin_can_create_ioc(self, client, auth_headers):
        payload = _ioc_payload("-admin")
        resp = client.post("/api/edr/iocs", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["ioc_type"] == "hash"
        assert data["value"] == payload["value"]
        assert data["severity"] == "high"
        assert data["source"] == "manual"
        assert data["active"] is True
        assert "id" in data

    def test_analyst_can_create_ioc(self, client, analyst_headers):
        resp = client.post("/api/edr/iocs", json=_ioc_payload("-analyst"), headers=analyst_headers)
        assert resp.status_code == 201

    def test_create_ioc_requires_auth(self, client):
        resp = client.post("/api/edr/iocs", json=_ioc_payload("-unauth"))
        assert resp.status_code == 401

    def test_create_ioc_invalid_type_returns_400(self, client, auth_headers):
        payload = {**_ioc_payload("-bad"), "ioc_type": "invalid_type"}
        resp = client.post("/api/edr/iocs", json=payload, headers=auth_headers)
        assert resp.status_code == 400

    def test_create_ioc_missing_value_returns_400(self, client, auth_headers):
        payload = {"ioc_type": "hash"}  # missing "value"
        resp = client.post("/api/edr/iocs", json=payload, headers=auth_headers)
        assert resp.status_code == 400

    def test_list_iocs_contains_created_ioc(self, client, auth_headers):
        unique_value = "unique-hash-list-check-999"
        client.post(
            "/api/edr/iocs",
            json={**_ioc_payload(), "value": unique_value},
            headers=auth_headers,
        )
        iocs = client.get("/api/edr/iocs", headers=auth_headers).json()
        values = [i["value"] for i in iocs]
        assert unique_value in values


# -- IOC update ---------------------------------------------------------------

class TestEdrIocUpdate:
    @pytest.fixture(scope="class")
    def ioc_id(self, client, auth_headers):
        resp = client.post("/api/edr/iocs", json=_ioc_payload("-patch"), headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_patch_ioc_updates_severity(self, client, auth_headers, ioc_id):
        resp = client.patch(
            f"/api/edr/iocs/{ioc_id}",
            json={"severity": "low"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["severity"] == "low"

    def test_patch_ioc_deactivate(self, client, auth_headers, ioc_id):
        resp = client.patch(
            f"/api/edr/iocs/{ioc_id}",
            json={"active": False},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["active"] is False

    def test_patch_nonexistent_ioc_returns_404(self, client, auth_headers):
        resp = client.patch(
            "/api/edr/iocs/99999999",
            json={"severity": "low"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_patch_ioc_requires_auth(self, client, ioc_id):
        resp = client.patch(f"/api/edr/iocs/{ioc_id}", json={"severity": "low"})
        assert resp.status_code == 401


# -- IOC delete ---------------------------------------------------------------

class TestEdrIocDelete:
    @pytest.fixture(scope="class")
    def deletable_ioc_id(self, client, auth_headers):
        resp = client.post("/api/edr/iocs", json=_ioc_payload("-delete"), headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_analyst_cannot_delete_ioc(self, client, analyst_headers, deletable_ioc_id):
        # delete_ioc requires Admin
        resp = client.delete(f"/api/edr/iocs/{deletable_ioc_id}", headers=analyst_headers)
        assert resp.status_code == 403

    def test_admin_can_delete_ioc(self, client, auth_headers, deletable_ioc_id):
        resp = client.delete(f"/api/edr/iocs/{deletable_ioc_id}", headers=auth_headers)
        assert resp.status_code == 204

    def test_delete_nonexistent_ioc_returns_404(self, client, auth_headers):
        resp = client.delete("/api/edr/iocs/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_ioc_requires_auth(self, client, deletable_ioc_id):
        resp = client.delete(f"/api/edr/iocs/{deletable_ioc_id}")
        assert resp.status_code == 401


# -- Threat hits --------------------------------------------------------------

class TestEdrThreatList:
    def test_list_threats_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/threats", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_threats_requires_auth(self, client):
        resp = client.get("/api/edr/threats")
        assert resp.status_code == 401


# -- FIM events ---------------------------------------------------------------

class TestEdrFimList:
    def test_list_fim_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/fim", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_fim_requires_auth(self, client):
        resp = client.get("/api/edr/fim")
        assert resp.status_code == 401


# -- Asset-specific process & network endpoints -------------------------------

class TestEdrAssetEndpoints:
    @pytest.fixture(scope="class")
    def asset_id(self, client, auth_headers):
        """Create an asset via the assets API so EDR asset-scoped routes work."""
        resp = client.post("/api/assets", json=_asset_payload("-edr"), headers=auth_headers)
        assert resp.status_code == 200
        return resp.json()["id"]

    def test_get_processes_returns_list(self, client, auth_headers, asset_id):
        resp = client.get(f"/api/edr/assets/{asset_id}/processes", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_get_processes_requires_auth(self, client, asset_id):
        resp = client.get(f"/api/edr/assets/{asset_id}/processes")
        assert resp.status_code == 401

    def test_get_processes_nonexistent_asset_returns_404(self, client, auth_headers):
        resp = client.get("/api/edr/assets/99999999/processes", headers=auth_headers)
        assert resp.status_code == 404

    def test_get_network_returns_list(self, client, auth_headers, asset_id):
        resp = client.get(f"/api/edr/assets/{asset_id}/network", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_get_network_requires_auth(self, client, asset_id):
        resp = client.get(f"/api/edr/assets/{asset_id}/network")
        assert resp.status_code == 401

    def test_get_network_nonexistent_asset_returns_404(self, client, auth_headers):
        resp = client.get("/api/edr/assets/99999999/network", headers=auth_headers)
        assert resp.status_code == 404
