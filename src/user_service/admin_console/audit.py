"""Append-only admin audit log (Phase 9).

Never stores secrets. Admins cannot edit/delete entries through API.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import logging
from typing import Any, Optional
import threading

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_AUDIT: list[dict[str, Any]] = []
_EVENTS: list[dict[str, Any]] = []
MAX_EVENTS = 1000


SENSITIVE_PATTERNS = ("password", "secret", "token", "key", "hash", "otp", "ssn", "card")


def mask_secret(value: Optional[str]) -> Optional[str]:
    if not value:
        return value
    s = str(value)
    if "://" in s:
        # mask credentials in URLs
        try:
            from urllib.parse import urlsplit, urlunsplit
            p = urlsplit(s)
            netloc = p.hostname or ""
            if p.port:
                netloc += f":{p.port}"
            if p.username or p.password:
                netloc = f"***@{netloc}"
            return urlunsplit((p.scheme, netloc, p.path, "", ""))
        except Exception:
            return "***"
    if len(s) <= 6:
        return "***"
    return s[:2] + "***" + s[-2:]


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if any(p in lk for p in SENSITIVE_PATTERNS):
                out[k] = "***REDACTED***"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def record(action: str, *, admin_id: str | None, ip: str | None, **fields: Any) -> dict[str, Any]:
    try:
        from ..domain.ids import new_ulid
        event_id = new_ulid()
    except Exception:
        event_id = None
    entry = {
        "id": event_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "admin_id": admin_id,
        "ip": ip,
        **redact(fields),
    }
    # Audit schema completeness (all fields present; safe defaults)
    entry.setdefault("route", None)
    entry.setdefault("user_agent", None)
    entry.setdefault("database", None)
    entry.setdefault("entity", None)
    entry.setdefault("tenant_id", None)
    entry.setdefault("filters", None)
    entry.setdefault("row_counts", None)
    entry.setdefault("reveal_reason", None)
    entry.setdefault("export", None)
    entry.setdefault("write", None)

    with _lock:
        _AUDIT.append(entry)
        _EVENTS.append(entry)
        del _EVENTS[:-MAX_EVENTS]
    # Persistent append-only audit + alerts run off the request path: the
    # in-memory mirror above is the bounded fallback, Mongo is the primary
    # store, and a backend hiccup must never block or break admin requests.
    threading.Thread(target=_post_write, args=(entry,), daemon=True).start()
    return entry


def _post_write(entry: dict[str, Any]) -> None:
    try:
        from .mongo_audit import persist
        persist(entry)
    except Exception:
        logger.exception("admin audit persist failed")
    try:
        from .alerts import send_alert
        send_alert(entry)
    except Exception:
        logger.exception("admin audit alert dispatch failed")


def list_audit(limit: int = 200) -> list[dict[str, Any]]:
    # Prefer persistent log; fall back to in-memory.
    try:
        from .mongo_audit import query
        rows = query(limit=limit)
        if rows:
            return rows
    except Exception:
        logger.exception("admin audit query failed; using in-memory mirror")
    with _lock:
        return list(_AUDIT[-limit:])


def list_events(since: int = 0) -> tuple[list[dict[str, Any]], int]:
    with _lock:
        items = list(_EVENTS[since:])
        return items, len(_EVENTS)
