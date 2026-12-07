"""Platform admin console API (Phase 9, pilot).

SECURITY:
- disabled unless ADMIN_CONSOLE_ENABLED=true
- platform_admin only + separate /platform-admin prefix
- read-only by default; writes require ADMIN_ALLOW_WRITES=true (not implemented for mutations here)
- secrets masked; all access audited (append-only)
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from fastapi.responses import StreamingResponse

from ..auth_helper import require_platform_admin
from ..db_config import load_db_config
from .audit import list_audit, list_events, mask_secret, record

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
    _enabled()
    cfg = load_db_config()
    item = {
        "db_type": cfg.db_type,
        "role": "primary",
        "url": mask_secret(cfg.database_url),
        "status": "unknown",
        "tenancy_mode": cfg.tenancy_mode,
        "db_routing": cfg.db_routing,
    }
    _rec("admin.list_connections", request, current_user)
    return {"items": [item]}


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
            pass
    if db_type == "prisma":
        provider = (os.getenv("PRISMA_PROVIDER") or "postgresql").strip().lower()
        try:
            from sqlalchemy import create_engine
            url = (os.getenv("DATABASE_URL") or "").strip()
            if url and not url.startswith(("mongodb://", "mongodb+srv://")):
                from .sql_inspector import SqlDatabaseInspector
                return SqlDatabaseInspector(create_engine(url, pool_pre_ping=True), id=f"prisma-{provider}")
        except Exception:
            pass
    from ..database.main_db import _db
    from .mongo_inspector import MongoDatabaseInspector
    return MongoDatabaseInspector(_db, id="mongodb")


def _relationship_name(value: str | None) -> str | None:
    return value


def _mongo_target_for_field(field: str, known: set[str]) -> str | None:
    """Conservative Mongo reference inference. Never returns a query instruction."""
    f = (field or "").strip()
    if not f:
        return None

    # Project + common explicit field names
    if f in {"laundry_id", "tenant_id", "associated_laundry_id", "laundry_slug"}:
        for cand in ("laundries", "tenants", "tenant_registry"):
            if cand in known:
                return cand
    if f in {"user_id", "member_id"}:
        for cand in ("users", "user", "memberships"):
            if cand in known:
                return cand
    if f == "auth_id":
        for cand in ("users", "user"):
            if cand in known:
                return cand
    if f == "hotel_id":
        for cand in ("hotels", "hotel"):
            if cand in known:
                return cand
    if f == "shop_id":
        for cand in ("shops", "shop"):
            if cand in known:
                return cand
    if f == "hotel_code" and "hotels" in known:
        return "hotels"
    if f == "shop_code" and "shops" in known:
        return "shops"
    if f == "client_id":
        for cand in ("client_accounts", "users"):
            if cand in known:
                return cand

    aliases = {
        "quotation_id": ("quotations", "quotation"),
        "gatepass_id": ("gatepasses", "gatepass", "gate_passes"),
        "delivery_id": ("deliveries", "delivery"),
        "bill_id": ("bills", "bill"),
        "order_id": ("orders", "order", "shop_bills", "bills"),
        "entity_id": ("entities", "entity"),
        "item_id": ("items", "item"),
        "customer_id": ("customers", "customer"),
        "employee_id": ("employees", "employee"),
    }
    if f in aliases:
        for cand in aliases[f]:
            if cand in known:
                return cand

    if not f.endswith("_id") or f == "_id":
        return None
    base = f[:-3]
    candidates = [base, base + "s", base + "es"]
    if base.endswith("y"):
        candidates.append(base[:-1] + "ies")
    if base.endswith("s"):
        candidates.append(base + "es")
    candidates.extend([base + "_records", base + "_collection"])
    for cand in candidates:
        if cand in known:
            return cand
    return None


def _mongo_target_fields(field: str, target: str) -> list[str]:
    """Best-known target key for conservative Mongo inferences."""
    f = (field or "").strip()
    if f in {"laundry_id", "tenant_id", "associated_laundry_id", "laundry_slug"} and target == "laundries":
        return ["laundry_id"]
    if f == "auth_id":
        return ["auth_id"]
    if f == "hotel_id" and target == "hotels":
        return ["hotel_id"]
    if f == "hotel_code" and target == "hotels":
        return ["hotel_id"]
    if f == "shop_id" and target == "shops":
        return ["shop_id"]
    if f == "shop_code" and target == "shops":
        return ["shop_id"]
    return ["_id"]


def _collect_schema_with_relationships(insp) -> dict:
    entity_summaries = insp.list_entities()
    known = {e.get("name") for e in entity_summaries if e.get("name")}
    known_str = {str(x) for x in known if x}
    entities: list[dict] = []
    relationships: list[dict] = []

    for summary in entity_summaries:
        name = summary.get("name")
        if not name:
            continue
        name = str(name)
        desc = insp.describe_entity(name)
        fields = desc.get("fields") or []
        # normalize safe metadata only; no values
        norm_fields = []
        for f in fields:
            fname = str(f.get("name") or "")
            norm_fields.append({
                "name": fname,
                "type": str(f.get("type") or "unknown"),
                "nullability": bool(f.get("nullability", True)),
                "sensitive": bool(f.get("sensitive") or fname.lower().find("password") >= 0 or fname.lower().find("token") >= 0 or fname.lower().find("secret") >= 0 or fname.lower().find("key") >= 0),
                "primary_key": bool(f.get("primary_key")) or fname in {"_id", "id"},
            })
        entities.append({
            **summary,
            "name": name,
            "fields": norm_fields,
            "indexes": desc.get("indexes") or [],
            "constraints": desc.get("constraints") or [],
            "tenant_owned": bool(desc.get("tenant_owned") or summary.get("tenant_owned")),
            "control_plane": bool(desc.get("control_plane") or summary.get("control_plane")),
        })

        # Declared SQL foreign keys from inspector
        for fk in (desc.get("foreign_keys") or []):
            target = fk.get("target_entity") or fk.get("referred_table") or fk.get("target")
            source_fields = fk.get("source_fields") or fk.get("constrained_columns") or []
            target_fields = fk.get("target_fields") or fk.get("referred_columns") or ["id"]
            if target:
                relationships.append({
                    "source_entity": name,
                    "source_fields": source_fields,
                    "target_entity": str(target),
                    "target_fields": target_fields,
                    "name": fk.get("name") or f"{name}_{'_'.join(source_fields)}_fk",
                    "kind": "foreign_key",
                })

        # Existing inspector-emitted FK indexes (fallback), only if no explicit FK.
        if not (desc.get("foreign_keys") or []):
            for idx in (desc.get("indexes") or []):
                if not idx.get("foreign_key"):
                    continue
                keys = idx.get("keys") or []
                source_fields = [k[0] for k in keys if isinstance(k, (list, tuple)) and k]
                if not source_fields:
                    continue
                target = _mongo_target_for_field(source_fields[0], known_str)
                if target:
                    relationships.append({
                        "source_entity": name,
                        "source_fields": source_fields,
                        "target_entity": target,
                        "target_fields": _mongo_target_fields(source_fields[0], target),
                        "name": idx.get("name") or "inferred_fk",
                        "kind": "inferred",
                    })

        # Conservative field-name inference for Mongo/source docs. Skip control fields.
        is_mongo = type(insp).__name__ == "MongoDatabaseInspector"
        if is_mongo:
            declared_sources = {(r["source_entity"], tuple(r.get("source_fields") or [])) for r in relationships if r.get("source_entity") == name}
            for f in norm_fields:
                fname = f["name"]
                target = _mongo_target_for_field(fname, known_str)
                if not target or target == name:
                    continue
                if (name, (fname,)) in declared_sources:
                    continue
                relationships.append({
                    "source_entity": name,
                    "source_fields": [fname],
                    "target_entity": target,
                    "target_fields": _mongo_target_fields(fname, target),
                    "name": f"{name}_{fname}_inferred",
                    "kind": "inferred",
                })

    return {"entities": entities, "relationships": relationships}


@router.get("/databases/{db_id}/relationships")
def list_relationships(db_id: str, request: Request, current_user=Depends(require_admin_console)):
    _enabled()
    insp = _mongo_inspector()
    out = _collect_schema_with_relationships(insp)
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
