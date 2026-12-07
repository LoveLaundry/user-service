import os
os.environ.setdefault("JWT_SECRET", "x")
os.environ.setdefault("MASTER_KEY", "x")

from sqlalchemy import create_engine

from user_service.admin_console.sql_inspector import SqlDatabaseInspector
from user_service.admin_console.mongo_inspector import MASK


def make_engine():
    eng = create_engine("sqlite:///:memory:", poolclass=None)
    with eng.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, laundry_id TEXT NOT NULL, name TEXT, password TEXT)")
        conn.exec_driver_sql("INSERT INTO users (id, laundry_id, name, password) VALUES (1, 'a', 'A', 'SECRET')")
        conn.exec_driver_sql("INSERT INTO users (id, laundry_id, name, password) VALUES (2, 'b', 'B', 'SECRET')")
        conn.exec_driver_sql("INSERT INTO users (id, laundry_id, name, password) VALUES (3, 'a', 'C', 'SECRET')")
    return eng


def test_sql_inspector_list_describe_browse_mask_count():
    insp = SqlDatabaseInspector(make_engine(), id="sqlite")
    entities = insp.list_entities()
    users = [e for e in entities if e["name"] == "users"][0]
    assert users["tenant_owned"] is True
    assert users["approx_count"] == 3
    desc = insp.describe_entity("users")
    assert any(f["name"] == "password" and f["sensitive"] for f in desc["fields"])
    out = insp.browse("users", tenant_id="a", sort="id", limit=50)
    assert len(out["items"]) == 2
    assert all(r["laundry_id"] == "a" for r in out["items"])
    assert all(r["password"] == MASK for r in out["items"])
    assert "SECRET" not in repr(out)
    counts = {r["tenant_id"]: r["count"] for r in insp.count_by_tenant("users")}
    assert counts["a"] == 2 and counts["b"] == 1


def test_sql_inspector_rejects_injection():
    insp = SqlDatabaseInspector(make_engine())
    from fastapi import HTTPException
    for entity in ["users;DROP TABLE users", "users DROP", "users--"]:
        with pytest_raises(HTTPException):
            insp.browse(entity, limit=10)
    with pytest_raises(HTTPException):
        insp.browse("users", filters={"name;DROP": "x"}, limit=10)
    with pytest_raises(HTTPException):
        insp.browse("users", filters={"password": "x"}, limit=10)


class pytest_raises:
    def __init__(self, exc): self.exc = exc
    def __enter__(self): return self
    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            raise AssertionError("did not raise")
        return issubclass(exc_type, self.exc)
