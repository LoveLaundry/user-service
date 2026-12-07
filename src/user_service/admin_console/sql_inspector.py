"""SQL (Postgres/MySQL) DatabaseInspector - read-only.

- discovered tables + columns + indexes + nullability + tenant/control-plane
- allow-listed entity/column names (never concatenated from raw request)
- masked sensitive fields; capped pagination; query timeouts
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Optional

from sqlalchemy import inspect, select, func
from sqlalchemy.sql import table as sa_table

from .audit import SENSITIVE_PATTERNS
from .inspector import DatabaseInspector
from .mongo_inspector import MASK, _is_sensitive_key, _to_json_safe

MAX_LIMIT = 100

CONTROL_PLANE = {
    "laundries", "tenant_registry", "platform_admins", "migrations",
    "platform_admin_audit", "platform_admin_mfa", "platform_admin_mfa_recovery",
    "alembic_version",
}


class SqlDatabaseInspector(DatabaseInspector):
    def __init__(self, engine, *, id: str = "sql", query_timeout_ms: int = 3000):
        self.engine = engine
        self.id = id
        self.query_timeout_ms = query_timeout_ms

    def _dialect(self) -> str:
        try:
            return (self.engine.dialect.name or "").lower()
        except Exception:
            return ""

    def _entity_names(self) -> list[str]:
        try:
            insp = inspect(self.engine)
            names = list(insp.get_table_names())
        except Exception:
            names = []
        return sorted(n for n in names if not n.startswith("sqlite_") and not n.startswith("system."))

    def _cols(self, name: str) -> list[dict[str, Any]]:
        try:
            insp = inspect(self.engine)
            cols = insp.get_columns(name)
        except Exception:
            return []
        out = []
        for c in cols:
            t = str(c.get("type") or "unknown")
            cname = str(c.get("name"))
            out.append({
                "name": cname,
                "type": t,
                "nullability": bool(c.get("nullable", True)),
                "sensitive": _is_sensitive_key(cname),
                "primary_key": bool(c.get("primary_key")),
            })
        return out

    def _allowed_fields(self, name: str) -> set[str]:
        return {c["name"] for c in self._cols(name)}

    def _read_only_conn(self):
        conn = self.engine.connect()
        try:
            dialect = self._dialect()
            if dialect == "postgresql":
                conn.exec_driver_sql("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET SESSION statement_timeout = {int(self.query_timeout_ms)}")
            elif dialect == "mysql":
                conn.exec_driver_sql("SET SESSION TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET SESSION max_execution_time={int(self.query_timeout_ms)}")
        except Exception:
            # read-only construction still blocks write statements; query shape is SELECT-only.
            pass
        return conn

    def ping(self) -> dict[str, Any]:
        t0 = __import__("time").perf_counter()
        ok = False
        err = None
        try:
            with self._read_only_conn() as conn:
                conn.exec_driver_sql("SELECT 1").fetchone()
            ok = True
        except Exception as e:
            err = str(e)[:200]
        latency_ms = (__import__("time").perf_counter() - t0) * 1000
        return {"ok": ok, "latency_ms": round(latency_ms, 2), "error": err}

    def server_info(self) -> dict[str, Any]:
        engine = self._dialect() or "sql"
        version = None
        try:
            with self._read_only_conn() as conn:
                row = conn.exec_driver_sql("SELECT version()").fetchone()
                version = row[0] if row else None
        except Exception:
            try:
                with self._read_only_conn() as conn:
                    row = conn.exec_driver_sql("SELECT sqlite_version()").fetchone()
                    version = row[0] if row else None
            except Exception:
                version = None
        return {"engine": engine, "version": version, "uptime": None}

    def pool_stats(self) -> dict[str, Any]:
        try:
            pool = self.engine.pool
            return {
                "size": pool.size(),
                "in_use": pool.checkedout(),
                "idle": pool.checkedin(),
                "waiting": pool.overflow(),
            }
        except Exception:
            return {"size": None, "in_use": None, "idle": None, "waiting": None}

    def list_entities(self) -> list[dict[str, Any]]:
        out = []
        for name in self._entity_names():
            cols = self._cols(name)
            tenant_owned = any(c["name"] in {"laundry_id", "tenant_id"} for c in cols)
            approx = None
            try:
                t = sa_table(name)
                with self._read_only_conn() as conn:
                    approx = conn.execute(select(func.count()).select_from(t)).scalar()
            except Exception:
                approx = None
            out.append({
                "name": name,
                "approx_count": approx,
                "tenant_owned": tenant_owned,
                "control_plane": name in CONTROL_PLANE or not tenant_owned,
            })
        return out

    def describe_entity(self, name: str) -> dict[str, Any]:
        known = set(self._entity_names())
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        cols = self._cols(name)
        indexes = []
        foreign_keys = []
        try:
            insp = inspect(self.engine)
            for idx in insp.get_indexes(name):
                indexes.append({
                    "name": idx.get("name"),
                    "keys": [(k, 1) for k in (idx.get("column_names") or [])],
                    "unique": bool(idx.get("unique")),
                })
            for pk in (insp.get_pk_constraint(name) or {}).get("constrained_columns") or []:
                indexes.append({"name": "PRIMARY", "keys": [(pk, 1)], "unique": True})
            for fk in insp.get_foreign_keys(name) or []:
                source_fields = list(fk.get("constrained_columns") or [])
                target_fields = list(fk.get("referred_columns") or ["id"])
                target = fk.get("referred_table")
                fk_name = fk.get("name") or "foreign_key"
                indexes.append({"name": fk_name, "keys": [(k, 1) for k in source_fields], "unique": False, "foreign_key": True})
                if target:
                    foreign_keys.append({
                        "name": fk_name,
                        "source_fields": source_fields,
                        "target_entity": str(target),
                        "target_fields": target_fields,
                        "on_delete": (fk.get("options") or {}).get("ondelete") or (fk.get("options") or {}).get("on_delete"),
                        "on_update": (fk.get("options") or {}).get("onupdate") or (fk.get("options") or {}).get("on_update"),
                    })
        except Exception:
            indexes = []
            foreign_keys = []
        return {
            "name": name,
            "fields": cols,
            "nullability": {c["name"]: c["nullability"] for c in cols},
            "indexes": indexes,
            "foreign_keys": foreign_keys,
            "constraints": [{"type": "foreign_key", **fk} for fk in foreign_keys],
            "tenant_owned": any(c["name"] in {"laundry_id", "tenant_id"} for c in cols),
            "control_plane": name in CONTROL_PLANE,
        }

    def _json_safe(self, value: Any, key: str = "") -> Any:
        if _is_sensitive_key(key):
            return MASK
        if isinstance(value, (bytes, bytearray, memoryview)):
            return MASK
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, dict):
            return {k: self._json_safe(v, key=k) for k, v in value.items()}
        if isinstance(value, list):
            return [self._json_safe(v, key=key) for v in value]
        return value

    def browse(self, name: str, *, tenant_id: Optional[str] = None, filters=None, sort=None, cursor=None, limit: int = 50) -> dict[str, Any]:
        known = {e["name"] for e in self.list_entities()}
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        limit = max(1, min(int(limit or 50), MAX_LIMIT))
        fields = self._allowed_fields(name)
        filt: dict[str, Any] = {}
        if tenant_id:
            tfield = "laundry_id" if "laundry_id" in fields else ("tenant_id" if "tenant_id" in fields else None)
            if tfield:
                filt[tfield] = str(tenant_id).strip().lower()
        for k, v in (filters or {}).items():
            if k not in fields:
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Column not allowed")
            if _is_sensitive_key(k):
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Column not allowed")
            if isinstance(v, (str, int, float, bool)) or v is None:
                filt[k] = v
        sort_field = "id" if "id" in fields else ("_id" if "_id" in fields else sorted(fields)[0] if fields else "1")
        sort_dir = 1
        if sort:
            field, _, direction = str(sort).partition(":")
            if field not in fields:
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Sort column not allowed")
            if _is_sensitive_key(field):
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Sort column not allowed")
            sort_field = field
            sort_dir = -1 if direction.lower() in {"desc", "-1"} else 1

        from sqlalchemy import column
        tbl = sa_table(name, *[column(f) for f in fields]) if fields else sa_table(name)
        stmt = select(tbl)
        for k, v in filt.items():
            c = column(k)
            stmt = stmt.where(c.is_(None) if v is None else c == v)
        if cursor:
            id_field = "id" if "id" in fields else ("_id" if "_id" in fields else None)
            if id_field:
                cur_val: Any = cursor
                # numeric id conversion when cursor digits
                if str(cursor).isdigit():
                    cur_val = int(cursor)
                stmt = stmt.where(column(id_field) > cur_val)
        if sort_field != "1":
            order_col = column(sort_field)
            stmt = stmt.order_by(order_col.desc() if sort_dir == -1 else order_col.asc())
        stmt = stmt.limit(limit + 1)

        try:
            with self._read_only_conn() as conn:
                raw = list(conn.execute(stmt.execution_options(timeout=self.query_timeout_ms / 1000)).mappings())
        except Exception as e:
            from fastapi import HTTPException
            raise HTTPException(status_code=503, detail="Query failed") from e

        has_more = len(raw) > limit
        rows = [{k: self._json_safe(v, key=k) for k, v in dict(r).items()} for r in raw[:limit]]
        next_cursor = None
        if has_more and rows:
            id_field = "id" if "id" in rows[0] else ("_id" if "_id" in rows[0] else None)
            if id_field:
                next_cursor = str(raw[limit - 1].get(id_field))
        return {"items": rows, "next_cursor": next_cursor, "entity": name, "tenant_id": tenant_id, "masked": True}

    def count_by_tenant(self, name: str) -> list[dict[str, Any]]:
        known = {e["name"] for e in self.list_entities()}
        if name not in known:
            from fastapi import HTTPException
            raise HTTPException(status_code=404, detail="Entity not found")
        fields = self._allowed_fields(name)
        tfield = "laundry_id" if "laundry_id" in fields else ("tenant_id" if "tenant_id" in fields else None)
        if not tfield:
            return []
        tcol = column(tfield)
        tbl = sa_table(name, tcol)
        stmt = select(tcol, func.count()).select_from(tbl).where(tcol.is_not(None)).where(tcol != "").group_by(tcol).order_by(func.count().desc()).limit(100)
        try:
            with self._read_only_conn() as conn:
                rows = conn.execute(stmt).all()
        except Exception:
            rows = []
        return [{"tenant_id": str(r[0]), "count": int(r[1])} for r in rows]


def column(name: str):
    from sqlalchemy import column as _column
    return _column(name)
