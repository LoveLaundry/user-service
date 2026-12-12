"""Login throttling: per-account + per-IP lockout (Phase 3.15).

Counters live in the shared ``rate_limit_counters`` collection (mocked per
test by conftest). The throttle must fail OPEN on store errors so a counter
outage never locks users out.
"""
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from user_service.services import login_throttle


@pytest.fixture()
def client(mocked_db):
    from user_service.main import app

    return TestClient(app)


def test_account_locks_after_max_failures():
    for _ in range(login_throttle.ACCOUNT_MAX_FAILURES):
        login_throttle.record_login_failure("Alice", "10.0.0.1")
    with pytest.raises(HTTPException) as exc:
        # Normalisation + a different IP must not dodge the account lock.
        login_throttle.assert_login_allowed("alice", "10.0.0.2")
    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"]


def test_success_resets_account_counter():
    for _ in range(login_throttle.ACCOUNT_MAX_FAILURES - 1):
        login_throttle.record_login_failure("bob", "10.0.0.1")
    login_throttle.record_login_success("BOB")
    login_throttle.assert_login_allowed("bob", "10.0.0.1")  # no raise


def test_ip_locks_after_max_failures():
    for i in range(login_throttle.IP_MAX_FAILURES):
        login_throttle.record_login_failure(f"user{i}", "192.0.2.1")
    with pytest.raises(HTTPException) as exc:
        login_throttle.assert_login_allowed("fresh-user", "192.0.2.1")
    assert exc.value.status_code == 429


def test_different_ip_is_not_locked_by_account_failures_elsewhere():
    for _ in range(login_throttle.ACCOUNT_MAX_FAILURES):
        login_throttle.record_login_failure("carol", "10.0.0.9")
    # Same account is locked regardless of IP — that IS the point — but a
    # different account on the same IP stays allowed until the IP cap.
    login_throttle.assert_login_allowed("dave", "10.0.0.9")


def test_throttle_fails_open_when_store_down(monkeypatch):
    def boom():
        raise RuntimeError("db down")

    monkeypatch.setattr(login_throttle, "_collection", boom)
    login_throttle.assert_login_allowed("x", "1.1.1.1")  # no raise
    login_throttle.record_login_failure("x", "1.1.1.1")  # no raise
    login_throttle.record_login_success("x")  # no raise


def test_client_login_locks_out_after_repeated_bad_passwords(client):
    from user_service import client_accounts as ca

    ca.create_client_account(
        laundry_id="lovelaundry",
        client_name="Lock Inn",
        auth_id="lockme",
        user_name="Desk",
        password="goodpass1",
    )
    codes = [
        client.post(
            "/client/auth/login",
            json={"auth_id": "lockme", "password": "badpass99"},
        ).status_code
        for _ in range(login_throttle.ACCOUNT_MAX_FAILURES + 1)
    ]
    assert codes[: login_throttle.ACCOUNT_MAX_FAILURES] == [400] * (
        login_throttle.ACCOUNT_MAX_FAILURES
    )
    assert codes[-1] == 429


def test_staff_login_locks_out_after_repeated_bad_passwords(client, mocked_db):
    """Same lockout on the staff /auth/login path."""
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    repo.create(
        {
            "user_name": "Staff Lock",
            "email": "stafflock@example.com",
            "password": "rightpass1",
            "auth_id": "stafflock",
            "employee_id": "EMP-SL1",
            "role_id": "STAFF",
            "mobile_number": "0770000001",
        }
    )
    codes = [
        client.post(
            "/auth/login",
            json={"username": "stafflock", "password": "wrongpass9"},
        ).status_code
        for _ in range(login_throttle.ACCOUNT_MAX_FAILURES + 1)
    ]
    assert codes[-1] == 429
