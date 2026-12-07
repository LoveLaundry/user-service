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
