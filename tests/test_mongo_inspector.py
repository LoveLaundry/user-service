import os
os.environ.setdefault("JWT_SECRET", "x")
os.environ.setdefault("MASTER_KEY", "x")

from user_service.admin_console.mongo_inspector import MongoDatabaseInspector, MASK

def test_browse_masks_sensitive_and_scopes_tenant():
    from mongomock import MongoClient
    db = MongoClient()["t"]
    db.users.insert_one({"_id": "1", "laundry_id": "laundry_a", "name": "A", "password": "SECRET", "nested": {"token": "X", "ok": 1}})
    db.users.insert_one({"_id": "2", "laundry_id": "laundry_b", "name": "B", "password": "SECRET"})
    insp = MongoDatabaseInspector(db)
    out = insp.browse("users", tenant_id="laundry_a", limit=50)
    assert len(out["items"]) == 1
    item = out["items"][0]
    assert item["laundry_id"] == "laundry_a"
    assert item["password"] == MASK
    assert item["nested"]["token"] == MASK
    assert item["nested"]["ok"] == 1
    # secret value must not appear anywhere
    blob = repr(out)
    assert "SECRET" not in blob
    assert '"X"' not in blob and "'X'" not in blob

def test_entity_injection_rejected():
    from mongomock import MongoClient
    from fastapi import HTTPException
    db = MongoClient()["t"]
    db.users.insert_one({"laundry_id": "a"})
    insp = MongoDatabaseInspector(db)
    try:
        insp.browse("users;drop", limit=10)
        assert False, "should reject"
    except HTTPException as e:
        assert e.status_code == 404

def test_column_injection_rejected():
    from mongomock import MongoClient
    from fastapi import HTTPException
    db = MongoClient()["t"]
    db.users.insert_one({"laundry_id": "a", "name": "x"})
    insp = MongoDatabaseInspector(db)
    try:
        insp.browse("users", filters={"$where": "1==1"}, limit=10)
        assert False, "should reject"
    except HTTPException as e:
        assert e.status_code == 400

def test_count_by_tenant():
    from mongomock import MongoClient
    db = MongoClient()["t"]
    db.users.insert_many([
        {"laundry_id": "a"}, {"laundry_id": "a"}, {"laundry_id": "b"}, {"name": "x"}
    ])
    insp = MongoDatabaseInspector(db)
    out = insp.count_by_tenant("users")
    counts = {r["tenant_id"]: r["count"] for r in out}
    assert counts.get("a") == 2 and counts.get("b") == 1
