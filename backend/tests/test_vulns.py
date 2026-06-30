"""
test_vulns.py — Vulnerability / finding routes under /api/findings and /api/vuln/.
"""

import pytest


class TestFindingsList:
    def test_list_findings_returns_list(self, client, auth_headers):
        resp = client.get("/api/findings", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_findings_requires_auth(self, client):
        resp = client.get("/api/findings")
        assert resp.status_code == 401

    def test_analyst_can_list_findings(self, client, analyst_headers):
        resp = client.get("/api/findings", headers=analyst_headers)
        assert resp.status_code == 200

    def test_viewer_can_list_findings(self, client, viewer_headers):
        resp = client.get("/api/findings", headers=viewer_headers)
        assert resp.status_code == 200


class TestVulnRouterFindings:
    """Tests for the /api/vuln/findings router (Phase 2 vuln management)."""

    def test_list_vuln_findings(self, client, auth_headers):
        resp = client.get("/api/vuln/findings", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_vuln_findings_filter_severity(self, client, auth_headers):
        resp = client.get("/api/vuln/findings?severity=Critical", headers=auth_headers)
        assert resp.status_code == 200
        for finding in resp.json():
            assert finding["severity"] == "Critical"

    def test_list_vuln_findings_filter_status(self, client, auth_headers):
        resp = client.get("/api/vuln/findings?status=Open", headers=auth_headers)
        assert resp.status_code == 200
        for finding in resp.json():
            assert finding["status"] == "Open"

    def test_vuln_findings_pagination(self, client, auth_headers):
        resp = client.get("/api/vuln/findings?limit=5&offset=0", headers=auth_headers)
        assert resp.status_code == 200
        assert len(resp.json()) <= 5

    def test_get_nonexistent_finding_returns_404(self, client, auth_headers):
        resp = client.get("/api/vuln/findings/99999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_vuln_stats_returns_dict(self, client, auth_headers):
        resp = client.get("/api/vuln/stats", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "by_severity" in data
        assert "by_status" in data


class TestVulnFindingWithSeedData:
    """Create an asset + finding in the test DB, then verify retrieval."""

    @pytest.fixture(scope="class")
    def seeded_finding(self, client, auth_headers):
        """Seed an asset and a finding, return the finding dict."""
        # Create asset
        asset_resp = client.post(
            "/api/assets",
            json={
                "hostname": "vuln-test-host",
                "ip_address": "10.99.0.1",
                "os_name": "Debian 11",
                "owner": "VulnTester",
                "environment": "Production",
                "criticality": "High",
                "agent_status": "Online",
            },
            headers=auth_headers,
        )
        assert asset_resp.status_code == 200
        asset_id = asset_resp.json()["id"]

        # Insert finding directly via DB (no route creates a single finding)
        from tests.conftest import TestingSessionLocal
        from app.models import Finding
        from datetime import datetime, timezone

        db = TestingSessionLocal()
        try:
            finding = Finding(
                asset_id=asset_id,
                cve="CVE-2024-12345",
                package_name="testlib",
                severity="High",
                cvss=8.5,
                status="Open",
                description="Test finding for pytest",
                detected_at=datetime.now(timezone.utc),
            )
            db.add(finding)
            db.commit()
            db.refresh(finding)
            fid = finding.id
        finally:
            db.close()

        return {"finding_id": fid, "asset_id": asset_id}

    def test_get_finding_by_id(self, client, auth_headers, seeded_finding):
        fid = seeded_finding["finding_id"]
        resp = client.get(f"/api/vuln/findings/{fid}", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["cve"] == "CVE-2024-12345"
        assert data["severity"] == "High"

    def test_update_finding_status(self, client, auth_headers, seeded_finding):
        fid = seeded_finding["finding_id"]
        resp = client.patch(
            f"/api/vuln/findings/{fid}",
            json={"status": "In Progress", "assigned_to": "admin@test.com"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "In Progress"

    def test_add_comment_to_finding(self, client, auth_headers, seeded_finding):
        fid = seeded_finding["finding_id"]
        resp = client.post(
            f"/api/vuln/findings/{fid}/comments",
            json={"body": "Looking into this CVE now."},
            headers=auth_headers,
        )
        assert resp.status_code == 201
        assert resp.json()["body"] == "Looking into this CVE now."

    def test_list_comments_on_finding(self, client, auth_headers, seeded_finding):
        fid = seeded_finding["finding_id"]
        resp = client.get(f"/api/vuln/findings/{fid}/comments", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)
