"""
test_edr.py — EDR IOC, threat hits, response actions, and agent check-in tests.
Routes live under /api/edr/ (edr_router) and /api/agent/check-in (main.py).
"""

import pytest


# ── IOC tests ─────────────────────────────────────────────────────────────────

class TestIOC:
    @pytest.fixture(scope="class")
    def created_ioc(self, client, auth_headers):
        payload = {
            "ioc_type": "ip",
            "value": "198.51.100.42",
            "description": "Known C2 server IP.",
            "severity": "Critical",
            "source": "Threat Intel Feed",
        }
        resp = client.post("/api/edr/iocs", json=payload, headers=auth_headers)
        assert resp.status_code == 201, resp.text
        return resp.json()

    def test_create_ioc_returns_201(self, created_ioc):
        assert created_ioc["ioc_type"] == "ip"
        assert created_ioc["value"] == "198.51.100.42"
        assert created_ioc["severity"] == "Critical"

    def test_list_iocs_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/iocs", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_iocs_includes_created(self, client, auth_headers, created_ioc):
        resp = client.get("/api/edr/iocs", headers=auth_headers)
        values = [i["value"] for i in resp.json()]
        assert "198.51.100.42" in values

    def test_list_iocs_filter_type(self, client, auth_headers):
        resp = client.get("/api/edr/iocs?ioc_type=ip", headers=auth_headers)
        assert resp.status_code == 200
        for ioc in resp.json():
            assert ioc["ioc_type"] == "ip"

    def test_create_ioc_invalid_type(self, client, auth_headers):
        payload = {"ioc_type": "invalid_type", "value": "something"}
        resp = client.post("/api/edr/iocs", json=payload, headers=auth_headers)
        assert resp.status_code == 400

    def test_viewer_cannot_create_ioc(self, client, viewer_headers):
        payload = {"ioc_type": "domain", "value": "evil.example.com"}
        resp = client.post("/api/edr/iocs", json=payload, headers=viewer_headers)
        assert resp.status_code == 403

    def test_list_iocs_requires_auth(self, client):
        resp = client.get("/api/edr/iocs")
        assert resp.status_code == 401

    def test_analyst_can_create_ioc(self, client, analyst_headers):
        payload = {
            "ioc_type": "domain",
            "value": "malicious-analyst-test.example.com",
            "severity": "High",
        }
        resp = client.post("/api/edr/iocs", json=payload, headers=analyst_headers)
        assert resp.status_code == 201

    def test_update_ioc(self, client, auth_headers, created_ioc):
        ioc_id = created_ioc["id"]
        resp = client.patch(
            f"/api/edr/iocs/{ioc_id}",
            json={"description": "Updated description.", "severity": "High"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["description"] == "Updated description."

    def test_delete_ioc_admin(self, client, auth_headers):
        # Create and immediately delete
        resp = client.post(
            "/api/edr/iocs",
            json={"ioc_type": "hash", "value": "abc123deleteme", "severity": "Medium"},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        ioc_id = resp.json()["id"]
        del_resp = client.delete(f"/api/edr/iocs/{ioc_id}", headers=auth_headers)
        assert del_resp.status_code == 204

    def test_delete_ioc_analyst_forbidden(self, client, analyst_headers, created_ioc):
        ioc_id = created_ioc["id"]
        resp = client.delete(f"/api/edr/iocs/{ioc_id}", headers=analyst_headers)
        assert resp.status_code == 403


# ── Threat hits tests ─────────────────────────────────────────────────────────

class TestThreatHits:
    def test_list_threat_hits_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/threats", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_threat_hits_requires_auth(self, client):
        resp = client.get("/api/edr/threats")
        assert resp.status_code == 401


# ── Response actions tests ────────────────────────────────────────────────────

class TestResponseActions:
    def test_list_response_actions_returns_list(self, client, auth_headers):
        resp = client.get("/api/edr/response", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_response_actions_requires_auth(self, client):
        resp = client.get("/api/edr/response")
        assert resp.status_code == 401

    def test_create_response_action_requires_asset(self, client, auth_headers):
        # Non-existent asset should return 404
        resp = client.post(
            "/api/edr/response/99999999",
            json={"action_type": "isolate"},
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_create_response_action_viewer_forbidden(self, client, viewer_headers):
        resp = client.post(
            "/api/edr/response/1",
            json={"action_type": "isolate"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403


# ── Agent check-in tests ──────────────────────────────────────────────────────

class TestAgentCheckIn:
    @pytest.fixture(scope="class")
    def enrollment_token(self, client, auth_headers):
        """Create an enrollment key and return the raw token."""
        resp = client.post(
            "/api/enrollment-keys",
            json={"name": "Agent CI Key"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        return resp.json()["token"]

    def test_check_in_with_valid_token(self, client, enrollment_token):
        payload = {
            "hostname": "agent-ci-host-001",
            "ip_address": "10.20.30.40",
            "os_name": "Ubuntu 22.04",
            "cpu_percent": 12.5,
            "memory_percent": 45.0,
            "disk_percent": 30.0,
            "process_count": 120,
            "network_connections": 8,
            "enrollment_token": enrollment_token,
            "software": [],
            "processes": [],
            "connections": [],
            "fim_events": [],
            "logs": [],
        }
        resp = client.post("/api/agent/check-in", json=payload)
        assert resp.status_code == 200
        data = resp.json()
        assert data["cpu_percent"] == pytest.approx(12.5)

    def test_check_in_creates_asset(self, client, auth_headers, enrollment_token):
        payload = {
            "hostname": "agent-auto-created-host",
            "ip_address": "10.20.30.50",
            "os_name": "CentOS 8",
            "cpu_percent": 5.0,
            "memory_percent": 20.0,
            "disk_percent": 15.0,
            "process_count": 80,
            "network_connections": 3,
            "enrollment_token": enrollment_token,
            "software": [{"name": "openssl", "version": "3.0.1", "vendor": "OpenSSL"}],
            "processes": [],
            "connections": [],
            "fim_events": [],
            "logs": [],
        }
        client.post("/api/agent/check-in", json=payload)

        # Asset should now appear in the asset list
        resp = client.get("/api/assets", headers=auth_headers)
        hostnames = [a["hostname"] for a in resp.json()]
        assert "agent-auto-created-host" in hostnames

    def test_check_in_missing_token_returns_401(self, client):
        payload = {
            "hostname": "no-token-host",
            "ip_address": "10.0.0.1",
            "os_name": "Linux",
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "disk_percent": 0.0,
            "process_count": 0,
            "network_connections": 0,
            "software": [],
            "processes": [],
            "connections": [],
            "fim_events": [],
            "logs": [],
        }
        resp = client.post("/api/agent/check-in", json=payload)
        assert resp.status_code == 401

    def test_check_in_invalid_token_returns_401(self, client):
        payload = {
            "hostname": "bad-token-host",
            "ip_address": "10.0.0.2",
            "os_name": "Linux",
            "cpu_percent": 0.0,
            "memory_percent": 0.0,
            "disk_percent": 0.0,
            "process_count": 0,
            "network_connections": 0,
            "enrollment_token": "agt_thisisnotavalidtoken",
            "software": [],
            "processes": [],
            "connections": [],
            "fim_events": [],
            "logs": [],
        }
        resp = client.post("/api/agent/check-in", json=payload)
        assert resp.status_code == 401

    def test_check_in_bearer_token_in_header(self, client, enrollment_token):
        payload = {
            "hostname": "agent-bearer-host",
            "ip_address": "10.20.30.60",
            "os_name": "Windows Server 2022",
            "cpu_percent": 20.0,
            "memory_percent": 60.0,
            "disk_percent": 55.0,
            "process_count": 200,
            "network_connections": 15,
            "software": [],
            "processes": [],
            "connections": [],
            "fim_events": [],
            "logs": [],
        }
        resp = client.post(
            "/api/agent/check-in",
            json=payload,
            headers={"Authorization": f"Bearer {enrollment_token}"},
        )
        assert resp.status_code == 200
