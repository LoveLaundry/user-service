"""Security regressions for organisation isolation and workspace boundaries.

These tests pin the reported critical failures:
- hotel/shop organisation users must not enter the laundry staff workspace
- a user assigned to one laundry must not access another laundry
- platform administration remains separate from tenant administration
"""
import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(mocked_db):
    from user_service.main import app

    return TestClient(app)


def _create_user(repo, **overrides):
    base = {
        "auth_id": "user1",
        "user_name": "User One",
        "password": "password123",
        "email": "u1@example.com",
        "role_id": "STAFF",
        "status": "active",
    }
    base.update(overrides)
    return repo.create(base)


def _login(client, username, password, laundry_id=None):
    payload = {"username": username, "password": password}
    if laundry_id:
        payload["laundry_id"] = laundry_id
    return client.post("/auth/login", json=payload)


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_hotel_role_without_laundry_membership_cannot_login_staff_workspace(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    _create_user(
        repo,
        auth_id="hotel_admin",
        user_name="Hotel Admin",
        role_id="HOTEL_ADMIN",
        hotels=[{"id": "hotel-a", "name": "Hotel A", "role": "HOTEL_ADMIN", "status": "ACTIVE"}],
    )

    res = _login(client, "hotel_admin", "password123")
    assert res.status_code == 403
    detail = str(res.json().get("detail", "")).lower()
    assert "no active laundry workspace" in detail or "hotel or shop" in detail


def test_legacy_synthetic_laundry_membership_not_granted_to_hotel_user(client, mocked_db):
    from user_service.repository_factory import get_repository
    from user_service.memberships import effective_memberships

    repo = next(get_repository())
    user = _create_user(
        repo,
        auth_id="hotel_mgr",
        role_id="HOTEL_MANAGER",
        hotels=[{"id": "hotel-a", "name": "Hotel A", "role": "HOTEL_MANAGER", "status": "ACTIVE"}],
    )
    assert effective_memberships(user) == []


def test_user_assigned_to_one_laundry_cannot_switch_to_another(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    # Seed two laundries
    mocked_db["laundries_collection"].insert_many([
        {"laundry_id": "laundry-a", "name": "Laundry A", "status": "ACTIVE"},
        {"laundry_id": "laundry-b", "name": "Laundry B", "status": "ACTIVE"},
    ])
    _create_user(
        repo,
        auth_id="staff_a",
        role_id="STAFF",
        laundries=[{"id": "laundry-a", "name": "Laundry A", "role": "STAFF", "status": "ACTIVE"}],
    )

    login = _login(client, "staff_a", "password123")
    assert login.status_code == 200
    token = login.json()["access_token"]

    switch = client.post("/auth/laundry", json={"laundry_id": "laundry-b"}, headers=_auth(token))
    assert switch.status_code in (403, 404)


def test_tenant_admin_cannot_list_platform_laundry_registry(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    mocked_db["laundries_collection"].insert_one({"laundry_id": "laundry-a", "name": "Laundry A", "status": "ACTIVE"})
    _create_user(
        repo,
        auth_id="admin_a",
        role_id="ADMIN",
        laundries=[{"id": "laundry-a", "name": "Laundry A", "role": "ADMIN", "status": "ACTIVE"}],
    )

    login = _login(client, "admin_a", "password123")
    assert login.status_code == 200
    token = login.json()["access_token"]

    res = client.get("/laundries", headers=_auth(token))
    assert res.status_code == 403


def test_platform_admin_can_list_laundry_registry(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    mocked_db["laundries_collection"].insert_one({"laundry_id": "laundry-a", "name": "Laundry A", "status": "ACTIVE"})
    _create_user(
        repo,
        auth_id="platform",
        role_id="PLATFORM_ADMIN",
        platform_admin=True,
    )

    login = _login(client, "platform", "password123")
    assert login.status_code == 200
    token = login.json()["access_token"]

    res = client.get("/laundries", headers=_auth(token))
    assert res.status_code == 200
    assert isinstance(res.json().get("items"), list)

def test_hotel_scoped_user_with_admin_role_cannot_login_staff_workspace(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    _create_user(
        repo,
        auth_id="hotel_admin_like",
        user_name="Hotel Admin Like",
        role_id="ADMIN",
        hotels=[{"id": "hotel-a", "name": "Hotel A", "role": "HOTEL_ADMIN", "status": "ACTIVE"}],
    )

    res = _login(client, "hotel_admin_like", "password123")
    assert res.status_code == 403
