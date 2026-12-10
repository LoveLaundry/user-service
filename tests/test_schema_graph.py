"""Graph builder tests: relational + document engines produce UML-ready edges."""
import os

os.environ.setdefault("JWT_SECRET", "x")
os.environ.setdefault("MASTER_KEY", "x")

from sqlalchemy import create_engine

from user_service.admin_console.schema_graph import build_schema_graph, connection_catalog, engine_kind
from user_service.admin_console.sql_inspector import SqlDatabaseInspector


class FakeDocumentInspector:
    """Minimal MongoDB-shaped inspector (collections, nested docs, no deps)."""

    id = "mongodb"

    def __init__(self, collections):
        self.collections = collections

    def list_entities(self):
        return [
            {
                "name": name,
                "approx_count": 5,
                "tenant_owned": any(f["name"] in {"laundry_id", "tenant_id"} for f in spec["fields"]),
                "control_plane": False,
            }
            for name, spec in self.collections.items()
        ]

    def describe_entity(self, name):
        spec = self.collections[name]
        return {
            "name": name,
            "fields": spec["fields"],
            "indexes": spec.get("indexes") or [],
            "nested": spec.get("nested") or {},
        }

    def ping(self):
        return {"ok": True, "latency_ms": 1.0}


def _collection(fields, nested=None, indexes=None):
    return {
        "fields": [{"name": n, "type": t} for n, t in fields],
        "nested": nested or {},
        "indexes": indexes or [],
    }


def test_document_graph_infers_references_arrays_and_embedded():
    insp = FakeDocumentInspector(
        {
            "laundries": _collection([("_id", "ObjectId"), ("laundry_id", "str")]),
            "hotels": _collection(
                [("_id", "ObjectId"), ("hotel_id", "str"), ("associated_laundry_id", "str"), ("address", "document")],
                nested={"address": {"city": "str", "laundry_id": "str"}},
            ),
            "client_accounts": _collection(
                [("_id", "ObjectId"), ("laundry_id", "str"), ("hotel_id", "str"), ("order_ids", "array")]
            ),
            "orders": _collection([("_id", "ObjectId")]),
            "sync_queue": _collection([("_id", "ObjectId"), ("status", "str")]),
        }
    )

    graph = build_schema_graph(insp, db_id="main", engine="mongodb")

    assert graph["engine_kind"] == "document"
    assert {e["name"] for e in graph["entities"]} == {
        "laundries", "hotels", "client_accounts", "orders", "sync_queue"
    }

    rels = graph["relationships"]
    by_sig = {(r["source_entity"], tuple(r["source_fields"]), r["target_entity"]) for r in rels}
    assert ("hotels", ("associated_laundry_id",), "laundries") in by_sig
    assert ("client_accounts", ("hotel_id",), "hotels") in by_sig
    assert ("client_accounts", ("order_ids",), "orders") in by_sig

    laundry_to_hotel = [
        r for r in rels
        if r["source_entity"] == "hotels" and r["kind"] == "embedded" and r["via"] == "address.laundry_id"
    ]
    assert laundry_to_hotel and laundry_to_hotel[0]["target_entity"] == "laundries"

    array_rel = next(r for r in rels if r["source_entity"] == "client_accounts" and r["source_fields"] == ["order_ids"])
    assert array_rel["cardinality"] == "n-n"
    assert graph["stats"]["isolated"] == ["sync_queue"]

    hotels = next(e for e in graph["entities"] if e["name"] == "hotels")
    address = next(f for f in hotels["fields"] if f["name"] == "address")
    assert address["embedded"] is True and "laundry_id" in address["nested"]


def test_relational_graph_uses_declared_foreign_keys():
    eng = create_engine("sqlite:///:memory:")
    with eng.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE laundries (id TEXT PRIMARY KEY, name TEXT NOT NULL)")
        conn.exec_driver_sql(
            "CREATE TABLE users (id TEXT PRIMARY KEY, laundry_id TEXT NOT NULL REFERENCES laundries(id), password_hash TEXT)"
        )

    graph = build_schema_graph(SqlDatabaseInspector(eng), db_id="main", engine="postgres")

    assert graph["engine_kind"] == "relational"
    fk = [r for r in graph["relationships"] if r["kind"] == "foreign_key"]
    assert fk, "declared foreign key should be reported"
    assert fk[0]["source_entity"] == "users"
    assert fk[0]["source_fields"] == ["laundry_id"]
    assert fk[0]["target_entity"] == "laundries"

    users = next(e for e in graph["entities"] if e["name"] == "users")
    password = next(f for f in users["fields"] if f["name"] == "password_hash")
    assert password["sensitive"] is True
    laundry = next(f for f in users["fields"] if f["name"] == "laundry_id")
    assert laundry["reference"] is True and laundry["nullability"] is False


def test_connection_catalog_lists_every_target_and_masks_secrets(monkeypatch):
    monkeypatch.setenv("DB_POSTGRES_URL", "postgresql://user:secret@db.internal:5432/love")
    catalog = connection_catalog(
        db_type="mongodb",
        database_url="mongodb+srv://user:secret@cluster.mongodb.net/love",
        extra_engines=["postgres"],
        entity_count=12,
        latency_ms=2.5,
        status="ok",
    )
    assert [c["engine"] for c in catalog] == ["mongodb", "postgres"]
    assert catalog[0]["role"] == "primary" and catalog[0]["inspected"] is True
    assert catalog[1]["status"] == "configured" and catalog[1]["inspected"] is False
    assert "secret" not in (catalog[0]["masked_url"] or "")
    assert "secret" not in (catalog[1]["masked_url"] or "")
    assert catalog[0]["kind"] == "document" and catalog[1]["kind"] == "relational"


def test_engine_kind_classification():
    assert engine_kind("mongodb") == "document"
    assert engine_kind("postgres") == "relational"
    assert engine_kind("weird-store") == "unknown"
