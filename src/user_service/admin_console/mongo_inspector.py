"""MongoDB DatabaseInspector (read-only, Phase 9).

- list discovered collections + estimated counts
- schema inference from sampled documents + indexes
- tenant-owned detection (laundry_id/tenant_id presence)
- scoped browse with allow-listed entity + column names; masked sensitive fields
- pagination/timeouts/row caps; never concatenates request input into queries
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

from typing import Any, Optional
from bson import ObjectId

from .audit import SENSITIVE_PATTERNS
from .inspector import DatabaseInspector

MASK = "••••"
MAX_LIMIT = 100


def _is_sensitive_key(key: str) -> bool:
    lk = key.lower()
    return any(p in lk for p in SENSITIVE_PATTERNS)


def _to_json_safe(value: Any, *, mask_sensitive_keys: bool = False, key: str = "") -> Any:
    if _is_sensitive_key(key):
        return MASK
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, bytes):
        return MASK
    if isinstance(value, dict):
        return {k: _to_json_safe(v, mask_sensitive_keys=True, key=k) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_json_safe(v, mask_sensitive_keys=mask_sensitive_keys, key=key) for v in value]
    try:
        from datetime import datetime, date
        if isinstance(value, (datetime, date)):
            return value.isoformat()
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)
    return value


def _mask_doc(doc: dict[str, Any]) -> dict[str, Any]:
    return _to_json_safe(doc, mask_sensitive_keys=True)  # type: ignore[return-value]


class MongoDatabaseInspector(DatabaseInspector):
    def __init__(self, db, *, role: str = "primary", id: str = "mongodb", query_timeout_ms: int = 3000):
        self._db = db
        self.role = role
        self.id = id
        self.query_timeout_ms = query_timeout_ms
        self._names_cache: list[str] | None = None

    # --- helpers ---
    def _entity_names(self) -> list[str]:
        if self._names_cache is not None:
            return self._names_cache
        try:
            names = list(self._db.list_collection_names())
        except Exception:
            names = []
        self._names_cache = sorted(n for n in names if not n.startswith("system."))
        return self._names_cache

    def _sample_fields(self, name: str, limit: int = 50) -> dict[str, str]:
        fields: dict[str, str] = {}
        try:
            cursor = self._db[name].find({}).limit(limit).max_time_ms(self.query_timeout_ms)
            for doc in cursor:
                for k, v in doc.items():
                    if k in fields:
                        continue
                    t = type(v).__name__
                    if isinstance(v, ObjectId):
                        t = "ObjectId"
                    elif isinstance(v, dict):
                        t = "document"
                    elif isinstance(v, list):
                        t = "array"
                    fields[k] = t
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)
        return fields

    # --- port ---
    def _sample_nested(self, name: str, limit: int = 50, max_parents: int = 40) -> dict[str, dict[str, str]]:
        """One level of embedded-document keys (composition), names/types only."""
        nested: dict[str, dict[str, str]] = {}
        try:
            cursor = self._db[name].find({}).limit(limit).max_time_ms(self.query_timeout_ms)
            for doc in cursor:
                for k, v in doc.items():
                    if len(nested) >= max_parents and k not in nested:
                        continue
                    child = None
                    if isinstance(v, dict):
                        child = v
                    elif isinstance(v, list) and v and isinstance(v[0], dict):
                        child = v[0]
                    if not isinstance(child, dict):
                        continue
                    bucket = nested.setdefault(k, {})
                    for ck, cv in child.items():
                        if ck in bucket:
                            continue
                        ct = type(cv).__name__
                        if isinstance(cv, ObjectId):
                            ct = "ObjectId"
                        elif isinstance(cv, dict):
                            ct = "document"
                        elif isinstance(cv, list):
                            ct = "array"
                        bucket[ck] = ct
        except Exception:
            pass
        return nested

    def ping(self) -> dict[str, Any]:
        t0 = __import__("time").perf_counter()
        ok = False
        err = None
        try:
            self._db.client.admin.command("ping")
            ok = True
        except Exception as e:
            err = str(e)[:200]
        latency_ms = (__import__("time").perf_counter() - t0) * 1000
        return {"ok": ok, "latency_ms": round(latency_ms, 2), "error": err}

    def server_info(self) -> dict[str, Any]:
        try:
            info = self._db.client.server_info()
            return {
                "engine": "mongodb",
                "version": info.get("version"),
                "uptime": info.get("uptime"),
                "max_wire_version": info.get("maxWireVersion"),
            }
        except Exception as e:
            return {"engine": "mongodb", "error": str(e)[:200]}

    def pool_stats(self) -> dict[str, Any]:
        try:
            client = self._db.client
            pool = {}
            # pymongo exposes limited pool introspection; return safe zeros if unavailable.
            return {
                "size": getattr(client, "max_pool_size", None),
                "in_use": None,
                "idle": None,
                "waiting": None,
                **pool,
            }
        except Exception:
            return {"size": None, "in_use": None, "idle": None, "waiting": None}

    def list_entities(self) -> list[dict[str, Any]]:
        out = []
        for name in self._entity_names():
            approx = None
            try:
                approx = self._db[name].estimated_document_count()
            except Exception:
                approx = None
            fields = self._sample_fields(name, limit=10)
            tenant_owned = any(k in fields for k in ("laundry_id", "tenant_id"))
            out.append({
                "name": name,
                "approx_count": approx,
                "tenant_owned": tenant_owned,
                "control_plane": name in {"laundries", "tenant_registry", "platform_admins", "migrations"} or not tenant_owned,
            })
        return out

    def describe_entity(self, name: str, sample_limit: int = 100) -> dict[str, Any]:
        known = set(self._entity_names())
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        fields = self._sample_fields(name, limit=max(10, min(int(sample_limit or 100), 100)))
        indexes = []
        try:
            for idx_name, spec in (self._db[name].index_information() or {}).items():
                keys = [(k, v) for k, v in (spec.get("key") or [])]
                indexes.append({
                    "name": idx_name,
                    "keys": keys,
                    "unique": bool(spec.get("unique")),
                    "sparse": bool(spec.get("sparse")),
                })
        except Exception:
            indexes = []
        nullability = {k: True for k in fields}  # schemaless; can't prove non-null without full scan
        nested = self._sample_nested(name, limit=min(50, max(10, int(sample_limit or 50))))
        return {
            "name": name,
            "fields": [
                {"name": k, "type": v, "sensitive": _is_sensitive_key(k), "nested": sorted((nested.get(k) or {}).keys())}
                for k, v in sorted(fields.items())
            ],
            "nullability": nullability,
            "nested": nested,
            "indexes": indexes,
            "tenant_owned": any(k in fields for k in ("laundry_id", "tenant_id")),
            "control_plane": name in {"laundries", "tenant_registry", "platform_admins", "migrations"},
        }

    def browse(self, name: str, *, tenant_id: Optional[str] = None, filters=None, sort=None, cursor=None, limit: int = 50) -> dict[str, Any]:
        known = {e["name"] for e in self.list_entities()}
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        limit = max(1, min(int(limit or 50), MAX_LIMIT))
        sample_fields = self._sample_fields(name, limit=50)
        allowed_fields = set(sample_fields.keys()) | {"_id", "laundry_id", "tenant_id"}
        filt: dict[str, Any] = {}
        if tenant_id:
            tfield = "laundry_id" if "laundry_id" in allowed_fields else ("tenant_id" if "tenant_id" in allowed_fields else None)
            if tfield:
                filt[tfield] = str(tenant_id).strip().lower()
        for k, v in (filters or {}).items():
            if k not in allowed_fields:
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Column not allowed")
            if _is_sensitive_key(k):
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Column not allowed")
            if isinstance(v, (str, int, float, bool)) or v is None:
                filt[k] = v
        sort_field = "_id"
        sort_dir = 1
        if sort:
            field, _, direction = str(sort).partition(":")
            if field not in allowed_fields:
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Sort column not allowed")
            if _is_sensitive_key(field):
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Sort column not allowed")
            sort_field = field
            sort_dir = -1 if direction.lower() in {"desc", "-1"} else 1
        if cursor:
            try:
                filt["_id"] = {"$gt": ObjectId(cursor)}
            except Exception:
                filt["_id"] = {"$gt": cursor}
        try:
            cur = (
                self._db[name]
                .find(filt)
                .sort([(sort_field, sort_dir), ("_id", 1)])
                .limit(limit + 1)
                .max_time_ms(self.query_timeout_ms)
            )
            raw = list(cur)
        except Exception as e:
            from fastapi import HTTPException
            raise HTTPException(status_code=503, detail="Query failed") from e
        has_more = len(raw) > limit
        items = [_mask_doc(d) for d in raw[:limit]]
        next_cursor = None
        if has_more and items:
            last = raw[limit - 1].get("_id")
            next_cursor = str(last)
        return {"items": items, "next_cursor": next_cursor, "entity": name, "tenant_id": tenant_id, "masked": True}

    def count_by_tenant(self, name: str) -> list[dict[str, Any]]:
        known = {e["name"] for e in self.list_entities()}
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        tfield = None
        fields = self._sample_fields(name, limit=20)
        for cand in ("laundry_id", "tenant_id"):
            if cand in fields:
                tfield = cand
                break
        if not tfield:
            return []
        pipeline = [
            {"$match": {tfield: {"$exists": True, "$nin": [None, ""]}}},
            {"$group": {"_id": f"${tfield}", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 100},
        ]
        try:
            rows = list(self._db[name].aggregate(pipeline, maxTimeMS=self.query_timeout_ms))
        except Exception:
            rows = []
        return [{"tenant_id": str(r.get("_id")), "count": r.get("count", 0)} for r in rows]
