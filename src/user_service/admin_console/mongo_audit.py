"""Persistent append-only admin audit (Mongo pilot).

Collection: platform_admin_audit (control-plane; exempt from tenant key; still
has tenant_id field on records when applicable).

- inserts only; no update/delete API
- entries are redacted before storage (see audit.redact)
- never stores secrets
"""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


def _col():
    from ..database.main_db import _db
    return _db.get_collection("platform_admin_audit")


def persist(entry: dict[str, Any]) -> None:
    try:
        doc = dict(entry)
        # _id from ULID id; never allow overwrite.
        doc["_id"] = doc.pop("id", None) or doc.get("_id")
        if not doc.get("_id"):
            from ..domain.ids import new_ulid
            doc["_id"] = new_ulid()
        _col().insert_one(doc)
    except Exception:
        # in-memory mirror still has it; never break admin paths on audit backend hiccup
        logger.exception("platform_admin_audit persist failed")


def query(limit: int = 200) -> list[dict[str, Any]]:
    try:
        cur = _col().find({}).sort("ts", -1).limit(max(1, min(limit, 500)))
        out = []
        for d in cur:
            d = dict(d)
            d["id"] = str(d.pop("_id", ""))
            out.append(d)
        out.reverse()
        return out
    except Exception:
        logger.exception("platform_admin_audit query failed")
        return []
