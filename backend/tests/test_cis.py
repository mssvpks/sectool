"""
test_cis.py — CIS Benchmark Auditor endpoint tests.

Covers /api/cis/hosts and /api/cis/audits CRUD, auth-enforcement, and the
async audit-trigger endpoint (202, no real SSH).
"""

import pytest


# ── helpers ───────────────────────────────────────────────────────────────────

def _host_payload(suffix: str = "") -> dict:
    return {
        "name": f"test-cis-host{suffix}",
        "hostname": f"192.168.1.{abs(hash(suffix)) % 200 + 10}",
        "port": 22,
        "username": "auditor",
        "password": "S3cr3tPass!",
        "os_type": "ubuntu_22",
    }


# ── Host list ─────────────────────────────────────────────────────────────────

class TestCisHostList:
    def test_list_hosts_returns_list(self, client, auth_headers):
        resp = client.get("/api/cis/hosts", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_hosts_requires_auth(self, client):
        resp = client.get("/api/cis/hosts")
        assert resp.status_code == 401


# ── Host create ───────────────────────────────────────────────────────────────

class TestCisHostCreate:
    def test_admin_can_create_host(self, client, auth_headers):
        payload = _host_payload("-create")
        resp = client.post("/api/cis/hosts", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["hostname"] == payload["hostname"]
        assert data["username"] == payload["username"]
        assert data["os_type"] == payload["os_type"]
        assert "id" in data

    def test_create_host_requires_auth(self, client):
        resp = client.post("/api/cis/hosts", json=_host_payload("-unauth"))
        assert resp.status_code == 401

    def test_analyst_cannot_create_host(self, client, analyst_headers):
        # create_host requires Admin role
        resp = client.post("/api/cis/hosts", json=_host_payload("-analyst"), headers=analyst_headers)
        assert resp.status_code == 403


# ── Host get / update / delete (class-scoped fixture) ─────────────────────────

class TestCisHostCrud:
    @pytest.fixture(scope="class")
    def host_id(self, client, auth_headers):
        payload = _host_payload("-crud")
        resp = client.post("/api/cis/hosts", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_get_host_by_id(self, client, auth_headers, host_id):
        resp = client.get(f"/api/cis/hosts/{host_id}", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["id"] == host_id

    def test_get_nonexistent_host_returns_404(self, client, auth_headers):
        resp = client.get("/api/cis/hosts/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_patch_host_updates_fields(self, client, auth_headers, host_id):
        resp = client.patch(
            f"/api/cis/hosts/{host_id}",
            json={"description": "Updated description"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["description"] == "Updated description"

    def test_patch_host_requires_auth(self, client, host_id):
        resp = client.patch(f"/api/cis/hosts/{host_id}", json={"description": "x"})
        assert resp.status_code == 401

    def test_patch_nonexistent_host_returns_404(self, client, auth_headers):
        resp = client.patch("/api/cis/hosts/99999999", json={"port": 2222}, headers=auth_headers)
        assert resp.status_code == 404


# ── Audit trigger ─────────────────────────────────────────────────────────────

class TestCisAuditTrigger:
    @pytest.fixture(scope="class")
    def auditable_host_id(self, client, auth_headers):
        payload = _host_payload("-audit")
        resp = client.post("/api/cis/hosts", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_trigger_audit_returns_202(self, client, auth_headers, auditable_host_id):
        resp = client.post(
            f"/api/cis/hosts/{auditable_host_id}/audit",
            headers=auth_headers,
        )
        assert resp.status_code == 202
        data = resp.json()
        assert "audit_id" in data
        assert data["status"] == "running"

    def test_trigger_audit_creates_audit_record(self, client, auth_headers, auditable_host_id):
        # Trigger a second audit so at least one exists for the host
        resp = client.post(
            f"/api/cis/hosts/{auditable_host_id}/audit",
            headers=auth_headers,
        )
        assert resp.status_code == 202
        audit_id = resp.json()["audit_id"]
        assert isinstance(audit_id, int)

    def test_trigger_audit_on_nonexistent_host_returns_404(self, client, auth_headers):
        resp = client.post("/api/cis/hosts/99999999/audit", headers=auth_headers)
        assert resp.status_code == 404

    def test_trigger_audit_requires_auth(self, client, auditable_host_id):
        resp = client.post(f"/api/cis/hosts/{auditable_host_id}/audit")
        assert resp.status_code == 401


# ── Audit list ────────────────────────────────────────────────────────────────

class TestCisAuditList:
    def test_list_audits_returns_list(self, client, auth_headers):
        resp = client.get("/api/cis/audits", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_audits_requires_auth(self, client):
        resp = client.get("/api/cis/audits")
        assert resp.status_code == 401

    def test_list_audits_after_trigger_contains_record(self, client, auth_headers):
        # Create a host and trigger an audit so the list is non-empty
        host_resp = client.post(
            "/api/cis/hosts",
            json=_host_payload("-list-audit"),
            headers=auth_headers,
        )
        assert host_resp.status_code == 201
        host_id = host_resp.json()["id"]

        client.post(f"/api/cis/hosts/{host_id}/audit", headers=auth_headers)

        audits = client.get("/api/cis/audits", headers=auth_headers).json()
        assert isinstance(audits, list)
        host_audit_ids = [a["host_id"] for a in audits]
        assert host_id in host_audit_ids


# ── Host delete ───────────────────────────────────────────────────────────────

class TestCisHostDelete:
    @pytest.fixture(scope="class")
    def deletable_host_id(self, client, auth_headers):
        payload = _host_payload("-delete")
        resp = client.post("/api/cis/hosts", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        return resp.json()["id"]

    def test_analyst_cannot_delete_host(self, client, analyst_headers, deletable_host_id):
        resp = client.delete(f"/api/cis/hosts/{deletable_host_id}", headers=analyst_headers)
        assert resp.status_code == 403

    def test_admin_can_delete_host(self, client, auth_headers, deletable_host_id):
        resp = client.delete(f"/api/cis/hosts/{deletable_host_id}", headers=auth_headers)
        assert resp.status_code == 204

    def test_deleted_host_returns_404(self, client, auth_headers, deletable_host_id):
        resp = client.get(f"/api/cis/hosts/{deletable_host_id}", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_nonexistent_host_returns_404(self, client, auth_headers):
        resp = client.delete("/api/cis/hosts/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_host_requires_auth(self, client, deletable_host_id):
        # host already deleted above; any 401/404 means auth was checked first
        resp = client.delete(f"/api/cis/hosts/{deletable_host_id}")
        assert resp.status_code == 401
