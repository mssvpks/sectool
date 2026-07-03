"""
test_crowdstrike.py — CrowdStrike parity routes: YARA rules, identity event ingest,
ransomware indicators, and device control policies.

Routes live under /api/cs/ (crowdstrike_router).
"""


# ── YARA rule tests ───────────────────────────────────────────────────────────

class TestYaraRules:
    """Tests for GET /api/cs/yara/rules, POST, PATCH, DELETE."""

    RULE_TEXT = (
        'rule TestRule { strings: $a = "malware" condition: $a }'
    )

    def test_list_yara_rules(self, client, auth_headers):
        resp = client.get("/api/cs/yara/rules", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_create_yara_rule(self, client, auth_headers):
        payload = {
            "name": "CI Test YARA Rule",
            "description": "Detects the string 'malware'.",
            "rule_text": self.RULE_TEXT,
            "severity": "high",
            "enabled": True,
            "tags": ["test", "ci"],
        }
        resp = client.post("/api/cs/yara/rules", json=payload, headers=auth_headers)
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == "CI Test YARA Rule"

    def test_patch_yara_rule(self, client, auth_headers):
        # Create first
        create_resp = client.post(
            "/api/cs/yara/rules",
            json={
                "name": "Patch Target Rule",
                "rule_text": self.RULE_TEXT,
                "severity": "medium",
            },
            headers=auth_headers,
        )
        assert create_resp.status_code == 201
        rule_id = create_resp.json()["id"]

        patch_resp = client.patch(
            f"/api/cs/yara/rules/{rule_id}",
            json={"severity": "high", "enabled": False},
            headers=auth_headers,
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["severity"] == "high"
        assert patch_resp.json()["enabled"] is False

    def test_delete_yara_rule_admin(self, client, auth_headers):
        create_resp = client.post(
            "/api/cs/yara/rules",
            json={"name": "Delete Target Rule", "rule_text": self.RULE_TEXT},
            headers=auth_headers,
        )
        assert create_resp.status_code == 201
        rule_id = create_resp.json()["id"]

        del_resp = client.delete(
            f"/api/cs/yara/rules/{rule_id}", headers=auth_headers
        )
        assert del_resp.status_code == 204

    def test_delete_yara_rule_analyst_forbidden(self, client, analyst_headers):
        # DELETE requires Admin; Analyst should get 403
        resp = client.delete("/api/cs/yara/rules/1", headers=analyst_headers)
        assert resp.status_code == 403

    def test_list_yara_rules_requires_auth(self, client):
        resp = client.get("/api/cs/yara/rules")
        assert resp.status_code == 401


# ── Identity event ingest ─────────────────────────────────────────────────────

class TestIdentityEvents:
    def test_ingest_identity_events(self, client, auth_headers):
        payload = {
            "events": [
                {
                    "event_id": 4625,
                    "username": "jdoe",
                    "domain": "TESTCORP",
                    "source_ip": "192.168.1.10",
                    "workstation": "WORKSTATION01",
                    "logon_type": 3,
                    "failure_reason": "Bad password",
                }
            ]
        }
        resp = client.post(
            "/api/cs/identity/events/ingest", json=payload, headers=auth_headers
        )
        assert resp.status_code == 200
        assert resp.json()["ingested"] == 1

    def test_list_identity_events(self, client, auth_headers):
        resp = client.get("/api/cs/identity/events", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_identity_events_requires_auth(self, client):
        resp = client.get("/api/cs/identity/events")
        assert resp.status_code == 401


# ── Ransomware indicators ─────────────────────────────────────────────────────

class TestRansomwareIndicators:
    def test_list_ransomware_indicators(self, client, auth_headers):
        resp = client.get("/api/cs/ransomware/indicators", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_ransomware_indicators_requires_auth(self, client):
        resp = client.get("/api/cs/ransomware/indicators")
        assert resp.status_code == 401


# ── Device control policies ───────────────────────────────────────────────────

class TestDeviceControlPolicies:
    def test_list_dc_policies(self, client, auth_headers):
        resp = client.get("/api/cs/device-control/policies", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_create_dc_policy_admin(self, client, auth_headers):
        payload = {
            "name": "Block All USB Storage",
            "action": "block",
            "device_class": "MassStorage",
            "description": "Prevent mass storage USB devices.",
            "enabled": True,
        }
        resp = client.post(
            "/api/cs/device-control/policies", json=payload, headers=auth_headers
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == "Block All USB Storage"
        assert data["action"] == "block"

    def test_create_dc_policy_analyst_forbidden(self, client, analyst_headers):
        payload = {"name": "Analyst Policy Attempt", "action": "block"}
        resp = client.post(
            "/api/cs/device-control/policies", json=payload, headers=analyst_headers
        )
        assert resp.status_code == 403

    def test_dc_policies_requires_auth(self, client):
        resp = client.get("/api/cs/device-control/policies")
        assert resp.status_code == 401
