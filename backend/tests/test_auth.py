"""
test_auth.py — Authentication, MFA status, and enrollment-key creation tests.
"""

import pytest


class TestLogin:
    def test_login_success_admin(self, client):
        resp = client.post(
            "/api/auth/login",
            json={"email": "admin@test.com", "password": "AdminPass1!"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert data["user"]["email"] == "admin@test.com"
        assert data["user"]["role"] == "Admin"

    def test_login_success_analyst(self, client):
        resp = client.post(
            "/api/auth/login",
            json={"email": "analyst@test.com", "password": "AnalystPass1!"},
        )
        assert resp.status_code == 200
        assert resp.json()["user"]["role"] == "Analyst"

    def test_login_wrong_password(self, client):
        resp = client.post(
            "/api/auth/login",
            json={"email": "admin@test.com", "password": "wrongpassword"},
        )
        assert resp.status_code == 401
        assert "Invalid" in resp.json()["detail"]

    def test_login_unknown_email(self, client):
        resp = client.post(
            "/api/auth/login",
            json={"email": "nobody@test.com", "password": "whatever"},
        )
        assert resp.status_code == 401

    def test_login_inactive_user_returns_401(self, client):
        # inactive@test.com has is_active=False; the login query filters on is_active
        # so no user is found → 401 (not 403)
        resp = client.post(
            "/api/auth/login",
            json={"email": "inactive@test.com", "password": "InactivePass1!"},
        )
        assert resp.status_code == 401

    def test_login_missing_fields(self, client):
        resp = client.post("/api/auth/login", json={"email": "admin@test.com"})
        assert resp.status_code == 422  # Pydantic validation error

    def test_token_allows_me_endpoint(self, client, auth_headers):
        resp = client.get("/api/me", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["email"] == "admin@test.com"

    def test_me_requires_auth(self, client):
        resp = client.get("/api/me")
        assert resp.status_code == 401

    def test_me_invalid_token(self, client):
        resp = client.get("/api/me", headers={"Authorization": "Bearer bogus.token.here"})
        assert resp.status_code == 401


class TestEnrollmentKeys:
    def test_list_enrollment_keys_admin(self, client, auth_headers):
        resp = client.get("/api/enrollment-keys", headers=auth_headers)
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_list_enrollment_keys_analyst(self, client, analyst_headers):
        resp = client.get("/api/enrollment-keys", headers=analyst_headers)
        assert resp.status_code == 200

    def test_create_enrollment_key_admin(self, client, auth_headers):
        resp = client.post(
            "/api/enrollment-keys",
            json={"name": "CI Runner Key"},
            headers=auth_headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "CI Runner Key"
        # The plain token is returned only on creation
        assert "token" in data
        assert data["token"].startswith("agt_")

    def test_create_enrollment_key_viewer_forbidden(self, client, viewer_headers):
        resp = client.post(
            "/api/enrollment-keys",
            json={"name": "Viewer Key"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403

    def test_health_endpoint(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
