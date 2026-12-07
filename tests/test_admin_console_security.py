import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from user_service.admin_console.security import (
    check_admin_session,
    check_mfa,
    check_rate_limit,
    ip_allowed,
    verify_totp,
)


def test_ip_allowed_exact_and_cidr_and_empty():
    assert ip_allowed("127.0.0.1", "")
    assert ip_allowed("127.0.0.1", "127.0.0.1")
    assert ip_allowed("10.0.0.5", "10.0.0.0/24")
    assert not ip_allowed("10.1.0.5", "10.0.0.0/24")
    assert not ip_allowed(None, "127.0.0.1")
    assert ip_allowed(None, "")


def test_check_admin_session_expired(monkeypatch):
    monkeypatch.setenv("ADMIN_SESSION_MINUTES", "1")
    with pytest.raises(HTTPException) as e:
        check_admin_session({"iat": time.time() - 120})
    assert e.value.status_code == 401
    check_admin_session({"iat": time.time()})


def test_check_mfa_required(monkeypatch):
    monkeypatch.setenv("ADMIN_REQUIRE_MFA", "true")
    with pytest.raises(HTTPException) as e:
        check_mfa({})
    assert e.value.status_code == 403
    check_mfa({"mfa_verified": True})


def test_verify_totp_rfc6238_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert verify_totp(secret, "94287082", for_time=59, period=30, digits=8)
    assert not verify_totp(secret, "00000000", for_time=59, period=30, digits=8)


def test_check_rate_limit(monkeypatch):
    monkeypatch.setenv("ADMIN_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv("ADMIN_RATE_LIMIT_DISABLED", "false")
    from user_service.admin_console import security
    security._hits.clear()
    req = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), url=SimpleNamespace(path="/platform-admin/audit"))
    check_rate_limit(req, {"user_id": "admin"})  # type: ignore[arg-type]
    with pytest.raises(HTTPException) as e:
        check_rate_limit(req, {"user_id": "admin"})  # type: ignore[arg-type]
    assert e.value.status_code == 429


def test_external_webhook_alert_is_minimal_and_redacted(monkeypatch):
    monkeypatch.setenv("ADMIN_ALERT_WEBHOOK_URL", "https://hooks.example.invalid/SECRET_HOOK")
    from user_service.admin_console.alerts import send_alert
    import httpx
    seen = {}
    def fake_post(url, json=None, timeout=None):
        seen["url"] = url
        seen["json"] = json
        return None
    monkeypatch.setattr(httpx, "post", fake_post)
    ok = send_alert({
        "action": "admin.mfa_recovery_codes_expiry_warning",
        "reveal_reason": "expiring_soon",
        "route": "/platform-admin/mfa/status",
        "database": "main",
        "entity": "mfa",
        "admin_id": "admin1",
        "ip": "127.0.0.1",
        "tenant_id": "laundry-secret-tenant",
        "password": "PASSWORD_SHOULD_NOT_LEAK",
        "recovery_code": "CODE_SHOULD_NOT_LEAK",
        "filters": {"x": "y"},
    })
    assert ok is True
    payload = seen["json"]
    blob = repr(payload)
    assert payload["text"].startswith("Platform admin alert")
    assert payload["event"]["reveal_reason"] == "expiring_soon"
    for forbidden in [
        "PASSWORD_SHOULD_NOT_LEAK", "CODE_SHOULD_NOT_LEAK", "laundry-secret-tenant",
        "admin1", "127.0.0.1", "SECRET_HOOK", "CODE_SHOULD_NOT_LEAK",
    ]:
        assert forbidden not in blob
    assert seen["url"] == "https://hooks.example.invalid/SECRET_HOOK"  # passed to httpx, not logged/returned
