"""BaseTenantRepository (Phase 2).

Enforces tenant isolation at the repository boundary:
- requires a tenant context (fail closed) unless running as explicit system context
- injects tenant_id into every read/write/update/delete/count/aggregate filter
- rejects caller-supplied tenant_id that differs from context (sanitized 404)

Concrete adapters inherit this to get scoping helpers. This does NOT replace
adapter-specific query logic; it centralizes the invariant.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import HTTPException

from .tenancy_context import require_tenant_id, tenant_context


class BaseTenantRepository:
    tenant_field = "laundry_id"  # tenant == laundry

    def _tenant_id(self, *, allow_system: bool = False) -> str:
        ctx = tenant_context.current()
        if ctx and ctx.is_system and allow_system:
            # system context must still be scoped to a tenant when acting on tenant data
            tid = (ctx.tenant_id or "").strip().lower()
            if not tid:
                raise HTTPException(status_code=403, detail="Tenant context required")
            return tid
        return require_tenant_id()

    def _assert_tenant_match(self, supplied: Optional[str], *, allow_system: bool = False) -> str:
        ctx_tid = self._tenant_id(allow_system=allow_system)
        if supplied is None:
            return ctx_tid
        supplied_norm = str(supplied).strip().lower()
        if supplied_norm and supplied_norm != ctx_tid:
            # sanitized: never confirm other-tenant existence
            raise HTTPException(status_code=404, detail="Resource not found")
        return ctx_tid

    def scope_filter(self, filters: Optional[Dict[str, Any]] = None, *, tenant_id: Optional[str] = None, allow_system: bool = False) -> Dict[str, Any]:
        tid = self._assert_tenant_match(tenant_id, allow_system=allow_system)
        scoped = dict(filters or {})
        # prevent caller from widening scope
        if self.tenant_field in scoped:
            self._assert_tenant_match(str(scoped.get(self.tenant_field)), allow_system=allow_system)
        scoped[self.tenant_field] = tid
        return scoped

    def scope_payload(self, data: Dict[str, Any], *, tenant_id: Optional[str] = None, allow_system: bool = False) -> Dict[str, Any]:
        tid = self._assert_tenant_match(tenant_id, allow_system=allow_system)
        payload = dict(data)
        if self.tenant_field in payload:
            self._assert_tenant_match(str(payload.get(self.tenant_field)), allow_system=allow_system)
        payload[self.tenant_field] = tid
        return payload

    def scope_owned_filter(self, entity_id: Any, *, id_field: str = "_id", tenant_id: Optional[str] = None, allow_system: bool = False) -> Dict[str, Any]:
        filt = {id_field: entity_id}
        return self.scope_filter(filt, tenant_id=tenant_id, allow_system=allow_system)
