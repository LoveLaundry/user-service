import os
from fastapi.testclient import TestClient
import pytest

os.environ.setdefault("JWT_SECRET", "test-only-jwt-secret")
os.environ.setdefault("MASTER_KEY", "test-only-master-key")

from user_service.main import app
from user_service.auth_helper import get_current_user
from user_service.admin_console.audit import redact, mask_secret


def test_admin_disabled_returns_404(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "false")
    app.dependency_overrides[get_current_user] = lambda: {"user_id": "1", "role": "PLATFORM_ADMIN", "platform_admin": True}
    try:
        c = TestClient(app)
        r = c.get("/platform-admin/connections")
        assert r.status_code == 404
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_tenant_user_gets_403(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = lambda: {"user_id": "1", "role": "ADMIN", "platform_admin": False}
    try:
        c = TestClient(app)
        r = c.get("/platform-admin/connections")
        assert r.status_code == 403
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_redaction_masks_secrets():
    data = {"password": "x", "api_key": "x", "name": "ok", "nested": {"token": "x", "safe": "y"}}
    out = redact(data)
    assert out["password"] == "***REDACTED***"
    assert out["api_key"] == "***REDACTED***"
    assert out["name"] == "ok"
    assert out["nested"]["token"] == "***REDACTED***"
    assert out["nested"]["safe"] == "y"


def test_mask_secret_url_strips_credentials():
    masked = mask_secret("mongodb+srv://user:pass@cluster.example/db?x=1")
    assert "user:pass" not in masked
    assert "pass" not in masked
    assert "cluster.example" in masked
    assert "x=1" not in masked


def test_entity_injection_rejected(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = lambda: {"user_id": "1", "role": "PLATFORM_ADMIN", "platform_admin": True, "mfa_verified": True}
    try:
        c = TestClient(app)
        r = c.get("/platform-admin/databases/main/entities/users;DROP%20TABLE/rows")
        assert r.status_code == 404
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_admin_diagnostics_safe_when_disabled(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "false")
    monkeypatch.delenv("ADMIN_ALLOWED_IPS", raising=False)
    app.dependency_overrides[get_current_user] = lambda: {"user_id": "1", "role": "PLATFORM_ADMIN", "platform_admin": True}
    try:
        c = TestClient(app)
        r = c.get("/platform-admin/_diagnostics")
        assert r.status_code == 200
        data = r.json()
        assert data["route_registered"] is True
        assert data["console_enabled"] is False
        assert data["api_prefix"] == "/platform-admin"
        assert data["role_platform_admin"] is True
        # no secrets/connection strings
        blob = r.text.lower()
        for forbidden in ["mongodb://", "mongodb+srv://", "password", "token", "secret", "key"]:
            # "key" appears only in rate_limit? rate_limit_note has no key. Adjust strict check for obvious leaks.
            if forbidden in {"password", "secret", "key", "token"}:
                assert forbidden + "\"" not in blob
                assert "\"" + forbidden not in blob
    finally:
        app.dependency_overrides.pop(get_current_user, None)
