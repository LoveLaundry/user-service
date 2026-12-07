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
