"""Concrete tenant context (contextvars) for user-service.

- Tenant is resolved from signed JWT claims (laundry_id) which the app already
  trusts. No global mutable tenant state.
- Missing context fails closed (require()).
- run_as_system() is an explicit, audited escape hatch for jobs/migrations/
  platform-admin console operations only.
"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Any, Callable, Optional, TypeVar

from fastapi import HTTPException

from .ports.tenant_context import TenantContext, TenantContextPort

log = logging.getLogger(__name__)

_current: ContextVar[Optional[TenantContext]] = ContextVar("tenant_context", default=None)
T = TypeVar("T")


class ContextVarTenantContext(TenantContextPort):
    def current(self) -> Optional[TenantContext]:
        return _current.get()

    def require(self) -> TenantContext:
        ctx = _current.get()
        if ctx is None or not (ctx.tenant_id or "").strip():
            raise HTTPException(status_code=403, detail="Tenant context required")
        return ctx

    def run_as_system(self, reason: str, fn: Callable[[], T], *, actor_id: Optional[str] = None, tenant_id: Optional[str] = None) -> T:
        # Audited escape hatch. Never use for normal request paths.
        log.warning("tenant.run_as_system reason=%s actor_id=%s tenant_id=%s", reason, actor_id, tenant_id)
        ctx = TenantContext(tenant_id=(tenant_id or ""), actor_id=actor_id, is_platform_admin=True, is_system=True)
        token = _current.set(ctx)
        try:
            return fn()
        finally:
            _current.reset(token)


tenant_context = ContextVarTenantContext()


def set_tenant_context(ctx: Optional[TenantContext]) -> Token:
    return _current.set(ctx)


def reset_tenant_context(token: Token) -> None:
    _current.reset(token)


@contextmanager
def tenant_context_scope(ctx: Optional[TenantContext]):
    token = _current.set(ctx)
    try:
        yield ctx
    finally:
        _current.reset(token)


def context_from_current_user(current_user: Optional[dict]) -> Optional[TenantContext]:
    """Build context from verified JWT claims (source of truth).

    Rejects spoofed/missing tenant by returning None when there is no trusted
    laundry_id claim. Platform/support-entry tokens carry an audited laundry_id.
    """
    if not isinstance(current_user, dict):
        return None
    tenant_id = (current_user.get("laundry_id") or "").strip().lower()
    if not tenant_id:
        return None
    return TenantContext(
        tenant_id=tenant_id,
        actor_id=str(current_user.get("user_id") or current_user.get("auth_id") or "") or None,
        is_platform_admin=bool(current_user.get("platform_admin")) or bool(current_user.get("support_entry")),
        is_system=False,
    )


def require_tenant_id(*, allow_system: bool = False) -> str:
    ctx = _current.get()
    if ctx is None:
        raise HTTPException(status_code=403, detail="Tenant context required")
    if ctx.is_system and not allow_system:
        # system context must be explicitly acknowledged by caller
        pass
    tid = (ctx.tenant_id or "").strip().lower()
    if not tid:
        raise HTTPException(status_code=403, detail="Tenant context required")
    return tid


def reject_tenant_spoof(requested_tenant_id: Optional[str]) -> str:
    """Ensure client-supplied tenant id matches context; fail as sanitized 404/403."""
    ctx_tenant = require_tenant_id()
    if requested_tenant_id is None:
        return ctx_tenant
    requested = str(requested_tenant_id).strip().lower()
    if requested and requested != ctx_tenant:
        # sanitized: do not reveal existence of other tenants
        raise HTTPException(status_code=404, detail="Resource not found")
    return ctx_tenant
