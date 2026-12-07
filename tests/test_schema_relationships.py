import os
os.environ.setdefault("JWT_SECRET", "x")
os.environ.setdefault("MASTER_KEY", "x")

from sqlalchemy import create_engine
from mongomock import MongoClient

from user_service.admin_console.router import _collect_schema_with_relationships
from user_service.admin_console.sql_inspector import SqlDatabaseInspector
from user_service.admin_console.mongo_inspector import MongoDatabaseInspector


def test_sql_declared_foreign_keys_and_all_fields():
    eng = create_engine("sqlite:///:memory:")
    with eng.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE laundries (id TEXT PRIMARY KEY, name TEXT NOT NULL)")
        conn.exec_driver_sql("CREATE TABLE users (id TEXT PRIMARY KEY, laundry_id TEXT NOT NULL REFERENCES laundries(id), password TEXT, status TEXT)")
    out = _collect_schema_with_relationships(SqlDatabaseInspector(eng))
    rels = out["relationships"]
    assert any(r["source_entity"] == "users" and r["source_fields"] == ["laundry_id"] and r["target_entity"] == "laundries" and r["target_fields"] == ["id"] and r["kind"] == "foreign_key" for r in rels)
    users = [e for e in out["entities"] if e["name"] == "users"][0]
    assert any(f["name"] == "password" and f["sensitive"] for f in users["fields"])
    assert any(f["name"] == "laundry_id" and not f["nullability"] is True for f in users["fields"])


def test_mongo_inferred_references():
    db = MongoClient()["rels"]
    db.users.insert_one({"_id": "u1", "laundry_id": "a"})
    db.laundries.insert_one({"_id": "a"})
    db.orders.insert_one({"_id": "o1", "user_id": "u1", "laundry_id": "a", "hotel_id": "h1"})
    db.hotels.insert_one({"_id": "h1"})
    out = _collect_schema_with_relationships(MongoDatabaseInspector(db))
    rels = out["relationships"]
    assert any(r["source_entity"] == "orders" and r["source_fields"] == ["user_id"] and r["target_entity"] == "users" and r["kind"] == "inferred" for r in rels)
    assert any(r["source_entity"] == "orders" and r["source_fields"] == ["laundry_id"] and r["target_entity"] == "laundries" for r in rels)
    assert any(r["source_entity"] == "orders" and r["source_fields"] == ["hotel_id"] and r["target_entity"] == "hotels" for r in rels)
