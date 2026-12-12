"""Platform admin console API (Phase 9, pilot).

SECURITY:
- disabled unless ADMIN_CONSOLE_ENABLED=true
- platform_admin only + separate /platform-admin prefix
- read-only by default; writes require ADMIN_ALLOW_WRITES=true (not implemented for mutations here)
- secrets masked; all access audited (append-only)
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

import asyncio
import json
import os
from typing import Any

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from fastapi.responses import StreamingResponse

from ..auth_helper import require_platform_admin
from ..db_config import load_db_config
from .audit import list_audit, list_events, mask_secret, record
from .schema_graph import build_schema_graph, connection_catalog

router = APIRouter(prefix="/platform-admin", tags=["platform-admin"])


def _enabled() -> None:
    if (os.getenv("ADMIN_CONSOLE_ENABLED", "false") or "").strip().lower() not in {"1", "true", "yes"}:
        raise HTTPException(status_code=404, detail="Not found")


def _admin_id(current_user: dict) -> str | None:
    return str(current_user.get("user_id") or current_user.get("auth_id") or "")


def _ua(request: Request) -> str | None:
    try:
        return request.headers.get("user-agent")
    except Exception:
        return None


def require_admin_console(request: Request, current_user=Depends(require_platform_admin)) -> dict:
    from .security import require_admin_hardening
    return require_admin_hardening(request, current_user)


def _rec(action: str, request: Request, current_user: dict, **fields):
    record(
        action,
        admin_id=_admin_id(current_user),
        ip=request.client.host if request.client else None,
        user_agent=_ua(request),
        route=str(request.url.path),
        **fields,
    )


@router.get("/_diagnostics")
def admin_diagnostics(request: Request, current_user=Depends(require_platform_admin)):
    """Safe diagnostic booleans; disabled console can still be diagnosed."""
    from .mfa import has_admin_totp
    from .security import check_admin_session, ip_allowed, mfa_required

    admin_id = _admin_id(current_user) or ""
    session_ok = True
    try:
        check_admin_session(current_user)
    except HTTPException:
        session_ok = False
    ip_ok = ip_allowed(request.client.host if request.client else None, os.getenv("ADMIN_ALLOWED_IPS", ""))
    console_enabled = (os.getenv("ADMIN_CONSOLE_ENABLED", "false") or "").strip().lower() in {"1", "true", "yes"}
    db_type = (os.getenv("DB_TYPE") or "mongodb").strip().lower()
    return {
        "route_registered": True,
        "console_enabled": console_enabled,
        "api_prefix": "/platform-admin",
        "proxy_hint": "/api/user/platform-admin (check reverse proxy when using web)",
        "db_type": db_type,
        "mfa_required": mfa_required(),
        "mfa_verified": bool(current_user.get("mfa_verified")),
        "mfa_enrolled": has_admin_totp(admin_id),
        "ip_allowlist_ok": ip_ok,
        "session_ok": session_ok,
        "role_platform_admin": bool(current_user.get("platform_admin")) or str(current_user.get("role") or "").upper() == "PLATFORM_ADMIN",
        "rate_limit_note": "check_429_response_if_rate_limited",
    }


@router.get("/connections")
def list_connections(request: Request, current_user=Depends(require_admin_console)):
    """Every configured connection with masked URLs and live status."""
    _enabled()
    try:
        cfg = load_db_config()
        db_type = cfg.db_type
        database_url = cfg.database_url
        tenancy_mode, db_routing = cfg.tenancy_mode, cfg.db_routing
        targets = list(cfg.db_targets or [])
    except Exception:
        db_type = (os.getenv("DB_TYPE") or "mongodb").strip().lower()
        database_url = os.getenv("DATABASE_URL") or ""
        tenancy_mode = os.getenv("TENANCY_MODE", "shared")
        db_routing = os.getenv("DB_ROUTING", "global")
        targets = [t.strip() for t in (os.getenv("DB_TARGETS") or "").split(",") if t.strip()]

    status, latency_ms, entity_count = "unknown", None, 0
    try:
        insp = _mongo_inspector()
        ping = insp.ping()
        status = "ok" if ping.get("ok") else "error"
        latency_ms = ping.get("latency_ms")
        try:
            entity_count = len(insp.list_entities())
        except Exception:
            entity_count = 0
    except Exception:
        pass

    items = connection_catalog(
        db_type=db_type,
        database_url=database_url,
        extra_engines=targets,
        entity_count=entity_count,
        latency_ms=latency_ms,
        status=status,
    )
    for item in items:
        item["db_type"] = item["engine"]
        item["url"] = item.get("masked_url")
        item["tenancy_mode"] = tenancy_mode
        item["db_routing"] = db_routing
    _rec("admin.list_connections", request, current_user, row_counts={"returned": len(items)})
    return {"items": items, "tenancy_mode": tenancy_mode, "db_routing": db_routing}


def _mongo_inspector():
    """Return the configured read-only inspector (name kept for pilot compatibility)."""
    db_type = (os.getenv("DB_TYPE") or "mongodb").strip().lower()
    if db_type in {"postgres", "mysql", "postgresql"}:
        try:
            from ..database import engine
            if engine is not None:
                from .sql_inspector import SqlDatabaseInspector
                return SqlDatabaseInspector(engine, id="postgres" if db_type == "postgres" else "mysql")
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)
    if db_type == "prisma":
        provider = (os.getenv("PRISMA_PROVIDER") or "postgresql").strip().lower()
        try:
            from sqlalchemy import create_engine
            url = (os.getenv("DATABASE_URL") or "").strip()
            if url and not url.startswith(("mongodb://", "mongodb+srv://")):
                from .sql_inspector import SqlDatabaseInspector
                return SqlDatabaseInspector(create_engine(url, pool_pre_ping=True), id=f"prisma-{provider}")
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)
    from ..database.main_db import _db
    from .mongo_inspector import MongoDatabaseInspector
    return MongoDatabaseInspector(_db, id="mongodb")


def _relationship_name(value: str | None) -> str | None:
    return value


@router.get("/databases/{db_id}/relationships")
def list_relationships(db_id: str, request: Request, current_user=Depends(require_admin_console)):
    """Legacy flat view (entities + relationships) backed by the graph builder.

    Kept for older clients; ``/graph`` adds connection grouping, cardinality
    and embedded-document metadata on top of the same scan.
    """
    _enabled()
    insp = _mongo_inspector()
    graph = build_schema_graph(insp, db_id=db_id, engine=str(getattr(insp, "id", "") or "unknown"))
    out = {"entities": graph["entities"], "relationships": graph["relationships"]}
    _rec(
        "admin.list_relationships",
        request,
        current_user,
        db_id=db_id,
        database=db_id,
        row_counts={"entities": len(out["entities"]), "relationships": len(out["relationships"])},
    )
    return out


@router.get("/databases/{db_id}/entities")
def list_entities(db_id: str, request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    insp = _mongo_inspector()
    discovered = insp.list_entities()
    # static pilot allow-list plus discovered; still validated on browse/describe
    allow = {e["name"] for e in discovered} | {"users", "laundries", "memberships", "client_accounts"}
    items = [e for e in discovered if e["name"] in allow]
    _rec("admin.list_entities", request, current_user, db_id=db_id, database=db_id, row_counts={"returned": len(items)})
    return {"items": items}


@router.get("/databases/{db_id}/entities/{name}")
def describe_entity(db_id: str, name: str, request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    insp = _mongo_inspector()
    out = insp.describe_entity(name)
    _rec("admin.describe_entity", request, current_user, db_id=db_id, database=db_id, entity=name)
    return out


_GRAPH_CACHE: dict[str, tuple[float, dict]] = {}
_GRAPH_TTL_SECONDS = 30.0


@router.get("/databases/{db_id}/graph")
def schema_graph(
    db_id: str,
    request: Request,
    refresh: bool = False,
    budget_ms: int = 20000,
    current_user=Depends(require_admin_console),
):
    """Render-ready UML graph: connections, entities, fields and typed edges.

    Engine agnostic - relational engines use declared foreign keys, document
    engines use index/naming references plus embedded-document composition.
    Cached briefly so view toggles stay instant; ``?refresh=true`` re-scans.
    """
    _enabled()
    import time

    import hashlib

    target = os.getenv("DATABASE_URL") or os.getenv("MONGODB_MAIN_URI") or ""
    key = f"{db_id}:{os.getenv('DB_TYPE', 'mongodb')}:{hashlib.sha1(target.encode('utf-8')).hexdigest()[:12]}"
    now = time.monotonic()
    cached = _GRAPH_CACHE.get(key)
    if cached and not refresh and (now - cached[0]) < _GRAPH_TTL_SECONDS:
        _rec("admin.schema_graph", request, current_user, db_id=db_id, database=db_id, cached=True)
        return {**cached[1], "cached": True}

    started = time.perf_counter()
    insp = _mongo_inspector()
    engine = str(getattr(insp, "id", "") or os.getenv("DB_TYPE") or "unknown")
    graph = build_schema_graph(insp, db_id=db_id, engine=engine, budget_ms=max(2000, min(budget_ms, 60000)))
    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    graph["duration_ms"] = duration_ms
    graph["cached"] = False

    ping = {"ok": False, "latency_ms": None}
    try:
        ping = insp.ping()
    except Exception:
        pass
    try:
        targets = [t.strip() for t in (os.getenv("DB_TARGETS") or "").split(",") if t.strip()]
    except Exception:
        targets = []
    graph["connections"] = connection_catalog(
        db_type=engine,
        database_url=os.getenv("DATABASE_URL"),
        extra_engines=targets,
        entity_count=len(graph["entities"]),
        latency_ms=ping.get("latency_ms"),
        status="ok" if ping.get("ok") else "error",
    )
    graph["generated_at"] = datetime.now(timezone.utc).isoformat()
    graph["note"] = "Metadata only. Values are never read; sensitive field names are masked in the UI."

    _GRAPH_CACHE[key] = (now, graph)
    if len(_GRAPH_CACHE) > 8:
        oldest = sorted(_GRAPH_CACHE.items(), key=lambda kv: kv[1][0])[:2]
        for stale_key, _ in oldest:
            _GRAPH_CACHE.pop(stale_key, None)

    _rec(
        "admin.schema_graph",
        request,
        current_user,
        db_id=db_id,
        database=db_id,
        row_counts={"entities": len(graph["entities"]), "relationships": len(graph["relationships"])},
        duration_ms=duration_ms,
    )
    return graph


@router.get("/databases/{db_id}/entities/{name}/counts-by-tenant")
def counts_by_tenant(db_id: str, name: str, request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    insp = _mongo_inspector()
    out = insp.count_by_tenant(name)
    _rec("admin.count_by_tenant", request, current_user, db_id=db_id, database=db_id, entity=name, row_counts={"returned": len(out)})
    return {"items": out}


@router.get("/databases/{db_id}/entities/{name}/rows")
def browse_rows(db_id: str, name: str, request: Request, tenant_id: str | None = None, limit: int = 50, cursor: str | None = None, sort: str | None = None, current_user=Depends(require_admin_console)):
    _enabled()
    limit = max(1, min(limit, 100))
    insp = _mongo_inspector()
    filters = {k: v for k, v in request.query_params.items() if k not in {"tenant_id", "limit", "cursor", "sort"}}
    out = insp.browse(name, tenant_id=tenant_id, filters=filters, sort=sort, cursor=cursor, limit=limit)
    _rec("admin.browse_rows", request, current_user, db_id=db_id, database=db_id, entity=name, tenant_id=tenant_id, limit=limit, row_counts={"returned": len(out.get("items", []))}, filters={k: "***" for k in filters})
    return out


@router.get("/audit")
def get_audit(request: Request, limit: int = 200, current_user=Depends(require_admin_console)):
    _enabled()
    _rec("admin.list_audit", request, current_user, limit=limit)
    return {"items": list_audit(limit=max(1, min(limit, 500)))}


@router.get("/events")
async def live_events(request: Request, current_user=Depends(require_admin_console)):
    """SSE live feed (admin-only, audited, redacted)."""
    _enabled()
    _rec("admin.live_events", request, current_user)

    async def gen():
        idx = 0
        # send initial hello
        yield f"data: {json.dumps({'type':'hello','message':'admin event stream connected'})}\n\n"
        while True:
            if await request.is_disconnected():
                break
            items, idx2 = list_events(idx)
            for item in items:
                yield f"data: {json.dumps({'type':'audit','item':item})}\n\n"
            idx = idx2
            await asyncio.sleep(2)

    return StreamingResponse(gen(), media_type="text/event-stream")


class MfaVerifyPayload(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class MfaSetupPayload(BaseModel):
    secret: str = Field(min_length=16, max_length=256)  # base32 TOTP secret; never returned
    code: str = Field(min_length=6, max_length=12)


@router.post("/mfa/setup")
def mfa_setup(request: Request, payload: MfaSetupPayload, current_user=Depends(require_platform_admin)):
    """Enroll MFA with verification-before-activation. Secret is inbound only; never returned/logged."""
    _enabled()
    from .mfa import provision_admin_totp_verified
    from .security import check_admin_session, check_ip_allowlist, check_rate_limit

    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    check_admin_session(current_user)

    admin_id = _admin_id(current_user) or ""

    # Require existing MFA for secret rotation; allow first-time enrollment.
    from .mfa import has_admin_totp
    from .security import check_mfa, mfa_required
    if mfa_required() and has_admin_totp(admin_id):
        check_mfa(current_user)

    ok = provision_admin_totp_verified(admin_id, payload.secret, payload.code)
    if not ok:
        _rec("admin.mfa_setup_failed", request, current_user, write=True)
        raise HTTPException(status_code=403, detail="MFA setup verification failed")

    _rec("admin.mfa_setup", request, current_user, write=True)
    return {"ok": True, "mfa_verified_required": True}


@router.post("/mfa/verify")
def mfa_verify(request: Request, payload: MfaVerifyPayload, current_user=Depends(require_platform_admin)):
    _enabled()
    from ..auth_helper import create_access_token
    from .mfa import verify_admin_totp
    from .security import admin_session_minutes, check_admin_session, check_ip_allowlist, check_rate_limit

    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    check_admin_session(current_user)

    admin_id = _admin_id(current_user) or ""
    ok = verify_admin_totp(admin_id, payload.code)
    if not ok:
        _rec("admin.mfa_verify_failed", request, current_user, write=True)
        raise HTTPException(status_code=403, detail="MFA verification failed")

    token_data = {k: v for k, v in current_user.items() if k not in {"exp", "iat", "mfa_verified"}}
    token_data["mfa_verified"] = True
    token = create_access_token(token_data, expires_in_hours=admin_session_minutes() / 60)
    _rec("admin.mfa_verify", request, current_user, write=False)
    return {"access_token": token, "token_type": "bearer", "expires_minutes": admin_session_minutes()}


@router.post("/mfa/setup/verify")
def mfa_setup_verify(request: Request, payload: MfaVerifyPayload, current_user=Depends(require_platform_admin)):
    """Alias: verify enrolled MFA + issue short-lived mfa_verified session."""
    return mfa_verify(request, payload, current_user)


@router.get("/mfa/status")
def mfa_status(request: Request, current_user=Depends(require_platform_admin)):
    _enabled()
    from .mfa import has_admin_totp
    from .security import check_ip_allowlist, check_rate_limit, mfa_required

    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    admin_id = _admin_id(current_user) or ""
    from .mfa import recovery_codes_expiry
    recovery = recovery_codes_expiry(admin_id)
    out = {
        "enrolled": has_admin_totp(admin_id),
        "mfa_verified": bool(current_user.get("mfa_verified")),
        "mfa_required": mfa_required(),
        **recovery,
    }
    _rec("admin.mfa_status", request, current_user, filters=None)
    if recovery.get("recovery_codes_expired") or recovery.get("recovery_codes_expiring_soon"):
        _rec(
            "admin.mfa_recovery_codes_expiry_warning",
            request,
            current_user,
            reveal_reason="expired" if recovery.get("recovery_codes_expired") else "expiring_soon",
            filters=None,
        )
    return out


@router.post("/mfa/disable")
def mfa_disable(request: Request, payload: MfaVerifyPayload, current_user=Depends(require_platform_admin)):
    _enabled()
    from .mfa import disable_admin_totp
    from .security import check_admin_session, check_ip_allowlist, check_mfa, check_rate_limit

    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    check_admin_session(current_user)
    check_mfa(current_user)

    admin_id = _admin_id(current_user) or ""
    ok = disable_admin_totp(admin_id, payload.code)
    if not ok:
        _rec("admin.mfa_disable_failed", request, current_user, write=True)
        raise HTTPException(status_code=403, detail="MFA disable verification failed")

    from .mfa import clear_admin_recovery_codes
    clear_admin_recovery_codes(admin_id)
    _rec("admin.mfa_disable", request, current_user, write=True)
    return {"ok": True, "enrolled": False}


class MfaRecoverPayload(BaseModel):
    recovery_token: str | None = Field(default=None, max_length=512)
    recovery_code: str | None = Field(default=None, max_length=128)


@router.post("/mfa/recover")
def mfa_recover(request: Request, payload: MfaRecoverPayload, current_user=Depends(require_platform_admin)):
    """Lost-device recovery: out-of-band recovery token clears MFA; re-enrollment required."""
    _enabled()
    import hmac
    import os
    from .mfa import reset_admin_totp
    from .security import check_admin_session, check_ip_allowlist, check_rate_limit

    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    check_admin_session(current_user)

    admin_id = _admin_id(current_user) or ""
    provided_token = (payload.recovery_token or "").strip()
    provided_code = (payload.recovery_code or "").strip()

    expected = os.getenv("ADMIN_MFA_RECOVERY_TOKEN", "").strip()
    recovered_by_token = bool(expected and provided_token and hmac.compare_digest(expected, provided_token))

    recovered_by_code = False
    if provided_code:
        from .mfa import consume_admin_recovery_code
        recovered_by_code = consume_admin_recovery_code(admin_id, provided_code)

    if not (recovered_by_token or recovered_by_code):
        if provided_token and not expected:
            _rec("admin.mfa_recover_unavailable", request, current_user, write=True)
            raise HTTPException(status_code=404, detail="Not found")
        _rec("admin.mfa_recover_failed", request, current_user, write=True, reveal_reason=None)
        raise HTTPException(status_code=403, detail="Recovery verification failed")

    reset_admin_totp(admin_id)
    from .mfa import clear_admin_recovery_codes
    clear_admin_recovery_codes(admin_id)  # revoke unused recovery codes; require re-provision
    _rec("admin.mfa_recover", request, current_user, write=True, reveal_reason="lost_device" if recovered_by_code else "out_of_band_token")
    return {"ok": True, "enrolled": False, "reenroll_required": True}


# ── Tenants / sync / migrations (read-only pilot views) ─────────────────────

def _safe_text(value: Any, max_len: int = 300) -> str | None:
    if value is None:
        return None
    text = str(value)
    # Redact connection strings + common credential patterns in error text.
    import re
    text = re.sub(r"(mongodb(?:\+srv)?|mysql|postgres(?:ql)?|prisma)://\S+", "[connection-string-redacted]", text, flags=re.I)
    text = re.sub(r"(password|passwd|pwd|token|secret|api[_-]?key|key)=\S+", r"\1=[redacted]", text, flags=re.I)
    text = re.sub(r"Bearer\s+\S+", "Bearer [redacted]", text, flags=re.I)
    return text[:max_len]


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    try:
        if isinstance(value, datetime):
            return value.isoformat()
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)
    try:
        from datetime import datetime as _dt
        if isinstance(value, _dt):
            return value.isoformat()
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)
    return str(value)


def _count(col, filt: dict | None = None) -> int:
    try:
        return int(col.count_documents(filt or {}))
    except Exception:
        return 0


def _find(col, filt: dict | None = None, *, limit: int = 20, sort=None) -> list[dict]:
    try:
        cur = col.find(filt or {})
        if sort:
            cur = cur.sort(sort)
        return list(cur.limit(limit))
    except Exception:
        return []


def _tenant_per_entity_counts(max_entities: int = 50) -> tuple[list[dict], list[dict]]:
    per_entity: list[dict] = []
    per_tenant: dict[str, int] = {}
    try:
        insp = _mongo_inspector()
        discovered = insp.list_entities()
    except Exception:
        discovered = []
    tenant_owned = [e for e in discovered if e.get("tenant_owned") and e.get("name")]
    for e in tenant_owned[:max_entities]:
        name = str(e.get("name"))
        try:
            rows = insp.count_by_tenant(name)
        except Exception:
            rows = []
        total = 0
        for r in rows:
            tid = str(r.get("tenant_id") or "").strip().lower()
            if not tid:
                continue
            c = int(r.get("count") or 0)
            total += c
            per_tenant[tid] = per_tenant.get(tid, 0) + c
        per_entity.append({"entity": name, "count": sum(int(r.get("count") or 0) for r in rows), "by_tenant_count": len(rows)})
    return per_entity, [{"tenant_id": k, "count": v} for k, v in sorted(per_tenant.items())]


@router.get("/tenants")
def list_tenants(request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    from ..database.main_db import _db
    laundries = _db.get_collection("laundries")
    rows = _find(laundries, {}, limit=500, sort=[("created_at", -1)])
    per_entity, totals_by_tenant = _tenant_per_entity_counts()
    totals = {t["tenant_id"]: t["count"] for t in totals_by_tenant}
    tenants = []
    for doc in rows:
        tid = str(doc.get("laundry_id") or doc.get("tenant_id") or doc.get("_id") or "").strip().lower()
        placement = doc.get("placement") or {}
        provisioning = doc.get("provisioning") or {}
        migration_version = (
            doc.get("migration_version")
            or placement.get("migration_version")
            or provisioning.get("migration_version")
            or "not tracked"
        )
        primary_engine = (
            placement.get("primary_engine")
            or doc.get("primary_engine")
            or doc.get("db_engine")
            or os.getenv("DB_TYPE")
            or "mongodb"
        )
        secondary = placement.get("secondary_engines") or doc.get("secondary_engines") or []
        secondary_safe = []
        if isinstance(secondary, list):
            for item in secondary[:20]:
                if isinstance(item, dict):
                    secondary_safe.append({k: item.get(k) for k in ("engine", "role", "status") if item.get(k) is not None})
                else:
                    secondary_safe.append({"engine": str(item)})
        tenants.append({
            "tenant_id": tid,
            "laundry_id": tid,
            "name": doc.get("name"),
            "status": doc.get("status") or "unknown",
            "created_at": _iso(doc.get("created_at")),
            "updated_at": _iso(doc.get("updated_at")),
            "placement": {
                "primary_engine": str(primary_engine).lower(),
                "secondary_engines": secondary_safe,
                "isolation_tier": placement.get("isolation_tier") or doc.get("isolation_tier") or ("database" if os.getenv("TENANCY_MODE") == "database_per_tenant" else "row"),
                "status": placement.get("status") or provisioning.get("status") or "not_provisioned",
                # raw URLs/credentials intentionally omitted
            },
            "migration_version": str(migration_version),
            "per_entity_counts_total": totals.get(tid, 0),
            "provisioning": {"status": provisioning.get("status") or "not tracked"},
        })
    _rec("admin.list_tenants", request, current_user, row_counts={"returned": len(tenants), "per_entity": len(per_entity)})
    return {
        "items": tenants,
        "per_entity": per_entity,
        "per_tenant": totals_by_tenant,
        "tenancy_mode": os.getenv("TENANCY_MODE", "shared"),
        "db_routing": os.getenv("DB_ROUTING", "global"),
        "note": "Read-only registry/placement; raw URLs and credentials are never returned.",
    }


@router.get("/sync")
def sync_status(request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    from ..database.main_db import _db
    queue = _db.get_collection("sync_queue")
    status = _db.get_collection("sync_status")
    logs = _db.get_collection("sync_logs")
    outbox = _db.get_collection("platform_admin_outbox")

    pending = _count(queue, {"status": "PENDING"})
    failed = _count(queue, {"status": "FAILED"})
    in_progress = _count(queue, {"status": {"$in": ["IN_PROGRESS", "PROCESSING", "RUNNING"]}})
    retrying = _count(queue, {"status": "RETRYING"})
    dead_letter = _count(queue, {"status": {"$in": ["DEAD_LETTER", "DLQ"]}})
    outbox_pending = _count(outbox, {"status": {"$in": ["PENDING", "FAILED"]}}) + _count(outbox, {"processed": False})

    failed_docs = _find(queue, {"status": {"$in": ["FAILED", "DEAD_LETTER"]}}, limit=20, sort=[("updated_at", -1)])
    failed_events = [
        {
            "entity": d.get("entity") or d.get("entity_type"),
            "entity_id": str(d.get("record_id") or d.get("entity_id") or ""),
            "tenant_id": d.get("laundry_id") or d.get("tenant_id"),
            "op": d.get("operation") or d.get("op"),
            "version": d.get("version"),
            "attempts": int(d.get("attempts") or 0),
            "status": d.get("status"),
            "next_attempt_at": _iso(d.get("next_attempt_at")),
            "error_summary": _safe_text(d.get("last_error") or d.get("error"), 240),
        }
        for d in failed_docs
    ]

    pending_docs = _find(queue, {"status": {"$in": ["PENDING", "FAILED", "RETRYING", "IN_PROGRESS"]}}, limit=1, sort=[("created_at", 1)])
    oldest_age_seconds = None
    if pending_docs:
        created = pending_docs[0].get("created_at")
        try:
            if isinstance(created, datetime):
                c = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
                oldest_age_seconds = max(0.0, (datetime.now(timezone.utc) - c).total_seconds())
        except Exception:
            oldest_age_seconds = None

    mismatch_docs = _find(logs, {"mismatch": True}, limit=20, sort=[("started_at", -1)])
    shadow_mismatches = [
        {
            "entity": d.get("entity"),
            "entity_id": str(d.get("record_id") or d.get("entity_id") or ""),
            "tenant_id": d.get("laundry_id") or d.get("tenant_id"),
            "reason": _safe_text(d.get("mismatch_reason") or d.get("reason") or d.get("error"), 240),
            "ts": _iso(d.get("started_at") or d.get("ts") or d.get("checked_at")),
        }
        for d in mismatch_docs
    ]

    status_counts = {}
    for d in _find(status, {}, limit=500):
        key = str(d.get("status") or "unknown")
        status_counts[key] = status_counts.get(key, 0) + 1

    targets = [t.strip() for t in (os.getenv("DB_TARGETS") or "").split(",") if t.strip()]
    result = {
        "mode": os.getenv("DB_SYNC_MODE", "async_outbox"),
        "sync_enabled": (os.getenv("SYNC_ENABLED", "true").lower() in {"1", "true", "yes"}),
        "multi_db": len(targets) > 1,
        "targets": targets,
        "primary": os.getenv("DB_PRIMARY") or os.getenv("DB_TYPE") or "mongodb",
        "outbox": {
            "pending": pending,
            "failed": failed,
            "in_progress": in_progress,
            "retrying": retrying,
            "dead_letter": dead_letter,
            "other_outbox_pending": outbox_pending,
            "oldest_pending_age_seconds": oldest_age_seconds,
        },
        "lag_seconds": oldest_age_seconds,
        "queue_depth": pending + failed + in_progress + retrying + outbox_pending,
        "failed_events": failed_events,
        "status_counts": status_counts,
        "shadow_read_mismatches": shadow_mismatches,
        "shadow_reads": {"enabled": False, "note": "no shadow-read sampling in pilot"},
        "last_shadow_read_mismatches": shadow_mismatches,
        "note": "Existing user-service sync_queue/status/logs; full multi-DB outbox/shadow reads not configured." if not targets else "Multi-DB env configured; verify worker cursors separately.",
    }
    _rec("admin.list_sync", request, current_user, row_counts={"failed_events": len(failed_events), "mismatches": len(shadow_mismatches), "queue_depth": result["queue_depth"]})
    return result


@router.get("/migrations")
def list_migrations(request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    from ..database.main_db import _db
    known = set(_db.list_collection_names())
    migration_collections = [
        "migrations", "schema_migrations", "_prisma_migrations", "schema_versions",
        "migration_versions", "migration_version", "alembic_version", "database_migrations",
    ]
    per_database: list[dict] = []
    for name in migration_collections:
        if name not in known:
            continue
        col = _db.get_collection(name)
        total = _count(col)
        latest = _find(col, {}, limit=1, sort=[("applied_at", -1)])
        if not latest:
            latest = _find(col, {}, limit=1, sort=[("finished_at", -1)])
        if not latest:
            latest = _find(col, {}, limit=1, sort=[("started_at", -1)])
        doc = latest[0] if latest else {}
        version = (
            doc.get("version")
            or doc.get("version_num")
            or doc.get("migration_name")
            or doc.get("name")
            or doc.get("id")
            or ("not tracked" if not total else "applied")
        )
        per_database.append({
            "database": os.getenv("DB_TYPE") or "mongodb",
            "database_id": "main",
            "source": name,
            "version": str(version),
            "applied_count": total,
            "applied_at": _iso(doc.get("applied_at") or doc.get("finished_at") or doc.get("started_at")),
        })
    if not per_database:
        per_database.append({
            "database": os.getenv("DB_TYPE") or "mongodb",
            "database_id": "main",
            "source": None,
            "version": "not tracked",
            "applied_count": 0,
            "applied_at": None,
        })

    per_tenant = []
    laundries = _find(_db.get_collection("laundries"), {}, limit=500)
    for doc in laundries:
        tid = str(doc.get("laundry_id") or doc.get("tenant_id") or doc.get("_id") or "").strip().lower()
        placement = doc.get("placement") or {}
        provisioning = doc.get("provisioning") or {}
        per_tenant.append({
            "tenant_id": tid,
            "migration_version": str(doc.get("migration_version") or placement.get("migration_version") or provisioning.get("migration_version") or "not tracked"),
            "status": placement.get("status") or provisioning.get("status") or "not tracked",
        })

    _rec("admin.list_migrations", request, current_user, row_counts={"databases": len(per_database), "tenants": len(per_tenant)})
    return {"per_database": per_database, "per_tenant": per_tenant, "items": per_database}
