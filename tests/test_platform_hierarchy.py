"""Platform hierarchy tree reads the side-car quotation-hotel links."""
import mongomock
from fastapi.testclient import TestClient

from user_service.auth_helper import create_access_token
from user_service.crypto_helper import encrypt_dict
from user_service.main import app
from user_service.mongodb_repository import SENSITIVE_FIELDS
import user_service.routers.laundries as laundries_router


class _FakeMainDb:
    def __init__(self, db_name="mock_user"):
        self.name = db_name
        self.client = mongomock.MongoClient()


def _seed_platform_admin(db):
    result = db["users_collection"].insert_one(
        encrypt_dict(
            {
                "auth_id": "root",
                "user_name": "Root",
                "role_id": "PLATFORM_ADMIN",
                "status": "active",
                "platform_admin": True,
                "laundries": [],
            },
            SENSITIVE_FIELDS,
        )
    )
    token = create_access_token(
        {
            "user_id": str(result.inserted_id),
            "auth_id": "root",
            "user_name": "Root",
            "role": "PLATFORM_ADMIN",
            "status": "active",
            "platform_admin": True,
            "laundries": [],
        }
    )
    return {"Authorization": f"Bearer {token}"}


def _fixture(monkeypatch, mocked_db):
    fake_db = _FakeMainDb(mocked_db.name)
    monkeypatch.setattr(laundries_router, "_db", fake_db)

    mocked_db["laundries_collection"].insert_one(
        {"laundry_id": "acme", "name": "Acme Laundry", "status": "ACTIVE"}
    )
    mocked_db["hotels_collection"].insert_one(
        {
            "hotel_id": "grand-hotel",
            "name": "Grand Hotel",
            "hotel_code": "GH",
            "associated_laundry_id": "acme",
            "status": "ACTIVE",
        }
    )
    mocked_db["client_accounts_collection"].insert_one(
        {
            "laundry_id": "acme",
            "client_type": "HOTEL",
            "hotel_id": "grand-hotel",
            "auth_id": "hotel-admin",
            "user_name": "Hotel Admin",
            "role_id": "HOTEL_ADMIN",
            "status": "ACTIVE",
        }
    )
    return TestClient(app), fake_db.client["quotations_db"]


def test_hierarchy_uses_active_links_and_unlinks(monkeypatch, mocked_db):
    client, q_db = _fixture(monkeypatch, mocked_db)
    auth = _seed_platform_admin(mocked_db)

    q_db["quotations"].insert_one(
        {
            "_id": "quote-1",
            "client_name": "Original Walk In",
            "quotation_title": "Legacy rate card",
            "line_items": [],
            "tag": "shop",
            "shop_id": "city-shop",
            "laundry_id": "acme",
            "status": "draft",
        }
    )
    q_db["quotation_hotel_links"].insert_one(
        {
            "link_id": "link-1",
            "quotation_id": "quote-1",
            "laundry_id": "acme",
            "hotel_id": "grand-hotel",
            "status": "ACTIVE",
        }
    )

    first = client.get("/platform/hierarchy", headers=auth)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["stats"]["linked_quotations"] == 1
    hotel = body["laundries"][0]["hotels"][0]
    assert [q["id"] for q in hotel["linked_quotations"]] == ["quote-1"]
    assert hotel["linked_quotations"][0]["client_name"] == "Original Walk In"

    q_db["quotation_hotel_links"].update_one(
        {"link_id": "link-1"}, {"$set": {"status": "INACTIVE"}}
    )
    second = client.get("/platform/hierarchy", headers=auth)
    assert second.status_code == 200, second.text
    body = second.json()
    assert body["stats"]["unlinked_quotations"] == 1
    assert body["unlinked_quotations"][0]["id"] == "quote-1"
    assert body["laundries"][0]["hotels"][0]["linked_quotations"] == []


def test_non_platform_admin_is_denied(monkeypatch, mocked_db):
    client, _ = _fixture(monkeypatch, mocked_db)
    result = mocked_db["users_collection"].insert_one(
        encrypt_dict(
            {
                "auth_id": "tenant-admin",
                "user_name": "Tenant Admin",
                "role_id": "ADMIN",
                "status": "active",
                "platform_admin": False,
                "laundries": [{"id": "acme", "role": "ADMIN", "status": "ACTIVE"}],
            },
            SENSITIVE_FIELDS,
        )
    )
    token = create_access_token(
        {
            "user_id": str(result.inserted_id),
            "auth_id": "tenant-admin",
            "user_name": "Tenant Admin",
            "role": "ADMIN",
            "status": "active",
            "platform_admin": False,
            "laundries": [{"id": "acme", "role": "ADMIN", "status": "ACTIVE"}],
            "laundry_id": "acme",
        }
    )
    response = client.get(
        "/platform/hierarchy", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 403


def test_hierarchy_matches_legacy_hotel_id_spellings(monkeypatch, mocked_db):
    client, q_db = _fixture(monkeypatch, mocked_db)
    auth = _seed_platform_admin(mocked_db)

    mocked_db["hotels_collection"].update_one(
        {"hotel_id": "grand-hotel"},
        {"$set": {"hotel_id": "Grand-Hotel"}},
    )
    q_db["quotations"].insert_one(
        {
            "_id": "quote-legacy",
            "client_name": "Legacy Hotel",
            "line_items": [],
            "tag": "shop",
            "laundry_id": "acme",
            "status": "draft",
        }
    )
    q_db["quotation_hotel_links"].insert_one(
        {
            "link_id": "link-legacy",
            "quotation_id": "quote-legacy",
            "laundry_id": "acme",
            "hotel_id": "grand-hotel",
            "status": "ACTIVE",
        }
    )

    response = client.get("/platform/hierarchy", headers=auth)
    assert response.status_code == 200, response.text
    hotel = response.json()["laundries"][0]["hotels"][0]
    assert [q["id"] for q in hotel["linked_quotations"]] == ["quote-legacy"]
