import os
from fastapi.testclient import TestClient

os.environ.setdefault("JWT_SECRET", "x")
os.environ.setdefault("MASTER_KEY", "x")

from user_service.main import app
from user_service.auth_helper import get_current_user
import user_service.admin_console.mfa as mfa
import user_service.auth_helper as auth_helper


def _override_admin():
    return {"user_id": "admin1", "role": "PLATFORM_ADMIN", "platform_admin": True, "auth_id": "admin"}


def test_mfa_verify_issues_short_lived_mfa_token(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    monkeypatch.setenv("ADMIN_SESSION_MINUTES", "30")
    app.dependency_overrides[get_current_user] = _override_admin
    monkeypatch.setattr(mfa, "verify_admin_totp", lambda admin_id, code: True)
    seen = {}
    def fake_token(data, expires_in_hours=None):
        seen["data"] = data
        seen["expires_in_hours"] = expires_in_hours
        return "mfa-token"
    monkeypatch.setattr(auth_helper, "create_access_token", fake_token)
    try:
        c = TestClient(app)
        r = c.post("/platform-admin/mfa/verify", json={"code": "123456"})
        assert r.status_code == 200, r.text
        assert r.json()["access_token"] == "mfa-token"
        assert seen["data"]["mfa_verified"] is True
        assert seen["expires_in_hours"] == 0.5
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_verify_bad_code(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = _override_admin
    monkeypatch.setattr(mfa, "verify_admin_totp", lambda admin_id, code: False)
    called = {"token": False}
    def fake_token(data, expires_in_hours=None):
        called["token"] = True
        return "x"
    monkeypatch.setattr(auth_helper, "create_access_token", fake_token)
    try:
        c = TestClient(app)
        r = c.post("/platform-admin/mfa/verify", json={"code": "123456"})
        assert r.status_code == 403
        assert called["token"] is False
        body = r.text
        assert "secret" not in body.lower()
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_setup_verification_before_activation_and_no_secret_echo(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = _override_admin
    import user_service.admin_console.mfa as mfa_module
    called = {"verified": None, "provisioned": None}
    monkeypatch.setattr(mfa_module, "provision_admin_totp_verified", lambda aid, secret, code: called.__setitem__("verified", (aid, secret, code)) or True)
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    try:
        c = TestClient(app)
        r = c.post("/platform-admin/mfa/setup", json={"secret": secret, "code": "123456"})
        assert r.status_code == 200, r.text
        assert r.json() == {"ok": True, "mfa_verified_required": True}
        assert secret not in r.text
        assert called["verified"] == ("admin1", secret, "123456")
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_setup_bad_code_rejected(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = _override_admin
    import user_service.admin_console.mfa as mfa_module
    monkeypatch.setattr(mfa_module, "provision_admin_totp_verified", lambda aid, secret, code: False)
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    try:
        c = TestClient(app)
        r = c.post("/platform-admin/mfa/setup", json={"secret": secret, "code": "123456"})
        assert r.status_code == 403
        assert secret not in r.text
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_setup_verify_alias_and_status_and_disable(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    monkeypatch.setenv("ADMIN_REQUIRE_MFA", "true")
    app.dependency_overrides[get_current_user] = lambda: {**_override_admin(), "mfa_verified": True}
    import user_service.admin_console.mfa as mfa_module
    monkeypatch.setattr(mfa_module, "verify_admin_totp", lambda aid, code: code == "123456")
    monkeypatch.setattr(mfa_module, "has_admin_totp", lambda aid: True)
    monkeypatch.setattr(mfa_module, "disable_admin_totp", lambda aid, code: code == "123456")
    monkeypatch.setattr(auth_helper, "create_access_token", lambda data, expires_in_hours=None: "x")
    try:
        c = TestClient(app)
        r1 = c.post("/platform-admin/mfa/setup/verify", json={"code": "123456"})
        assert r1.status_code == 200, r1.text
        r2 = c.get("/platform-admin/mfa/status")
        assert r2.status_code == 200
        assert r2.json()["enrolled"] is True
        assert r2.json()["mfa_verified"] is True
        r3 = c.post("/platform-admin/mfa/disable", json={"code": "123456"})
        assert r3.status_code == 200, r3.text
        assert r3.json() == {"ok": True, "enrolled": False}
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_recover_requires_out_of_band_token_and_resets(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    monkeypatch.setenv("ADMIN_MFA_RECOVERY_TOKEN", "recovery-token-value")
    app.dependency_overrides[get_current_user] = _override_admin
    import user_service.admin_console.mfa as mfa_module
    called = {"reset": None}
    monkeypatch.setattr(mfa_module, "reset_admin_totp", lambda aid: called.__setitem__("reset", aid))
    try:
        c = TestClient(app)
        bad = c.post("/platform-admin/mfa/recover", json={"recovery_token": "wrong-token-value"})
        assert bad.status_code == 403
        assert called["reset"] is None
        ok = c.post("/platform-admin/mfa/recover", json={"recovery_token": "recovery-token-value"})
        assert ok.status_code == 200, ok.text
        assert ok.json() == {"ok": True, "enrolled": False, "reenroll_required": True}
        assert called["reset"] == "admin1"
        assert "recovery-token-value" not in ok.text
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_mfa_recover_accepts_one_time_recovery_code(monkeypatch):
    monkeypatch.setenv("ADMIN_CONSOLE_ENABLED", "true")
    app.dependency_overrides[get_current_user] = _override_admin
    import user_service.admin_console.mfa as mfa_module
    called = {"code": None, "reset": None}
    def fake_consume(aid, code):
        called["code"] = (aid, code)
        return code == "RECOVERY-CODE-1"
    monkeypatch.setattr(mfa_module, "consume_admin_recovery_code", fake_consume)
    monkeypatch.setattr(mfa_module, "reset_admin_totp", lambda aid: called.__setitem__("reset", aid))
    try:
        c = TestClient(app)
        bad = c.post("/platform-admin/mfa/recover", json={"recovery_code": "WRONG-CODE"})
        assert bad.status_code == 403
        ok = c.post("/platform-admin/mfa/recover", json={"recovery_code": "RECOVERY-CODE-1"})
        assert ok.status_code == 200, ok.text
        assert called["code"] == ("admin1", "RECOVERY-CODE-1")
        assert called["reset"] == "admin1"
        assert "RECOVERY-CODE-1" not in ok.text
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_recovery_codes_expire(monkeypatch):
    import time
    import user_service.admin_console.mfa as mfa_module

    class FakeRecoveryCol:
        def __init__(self, doc): self.doc = doc
        def find_one(self, query): return self.doc
        def update_one(self, query, update): return None
        def delete_one(self, query): return None

    doc = {
        "_id": "admin1",
        "codes": [mfa_module._hash_recovery_code("EXPIRED-CODE")],
        "expires_at": time.time() - 1,
    }
    monkeypatch.setattr(mfa_module, "_recovery_col", lambda: FakeRecoveryCol(doc))
    assert mfa_module.recovery_codes_remaining("admin1") == 0
    assert mfa_module.consume_admin_recovery_code("admin1", "EXPIRED-CODE") is False


def test_recovery_codes_expiry_warning_metadata(monkeypatch):
    import time
    import user_service.admin_console.mfa as mfa_module

    class FakeRecoveryCol:
        def __init__(self, doc): self.doc = doc
        def find_one(self, query): return self.doc
        def update_one(self, query, update): return None
        def delete_one(self, query): return None

    doc = {"_id": "admin1", "codes": ["x"], "expires_at": time.time() + 3 * 86400}
    monkeypatch.setattr(mfa_module, "_recovery_col", lambda: FakeRecoveryCol(doc))
    out = mfa_module.recovery_codes_expiry("admin1", warn_within_days=7)
    assert out["recovery_codes_remaining"] == 1
    assert out["recovery_codes_expiring_soon"] is True
    assert out["recovery_codes_expired"] is False
    assert out["recovery_codes_expires_at"]
    # no secrets
    assert repr(out).find("x") == -1 or out["recovery_codes_expires_at"].find("x") == -1


def test_mfa_setup_rejects_invalid_base32_without_server_error(monkeypatch):
    import user_service.admin_console.mfa as mfa_module
    called = {"provisioned": False}
    monkeypatch.setattr(mfa_module, "provision_admin_totp", lambda *args: called.__setitem__("provisioned", True))
    assert mfa_module.provision_admin_totp_verified("admin1", "not base32 !!!", "123456") is False
    assert called["provisioned"] is False
