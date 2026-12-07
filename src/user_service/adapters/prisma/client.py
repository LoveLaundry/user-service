"""Prisma adapter (prisma-client-py) for user-service.

Phase 3c:
- separate schema per provider: prisma/postgresql/schema.prisma, prisma/mysql/schema.prisma
- separate migrations folders (never shared)
- PRISMA_PROVIDER selects schema/client; DATABASE_URL points to tenant DB
- client extension injects tenantId (laundry_id) into every operation

Note: run `prisma generate --schema=prisma/<provider>/schema.prisma` before use.
"""
from __future__ import annotations

import os
from typing import Any, Optional

from ...tenancy_context import require_tenant_id, tenant_context

TENANT_FIELD = "laundry_id"


def get_prisma_provider() -> str:
    provider = (os.getenv("PRISMA_PROVIDER") or "").strip().lower()
    if provider not in {"postgresql", "mysql"}:
        raise RuntimeError("PRISMA_PROVIDER must be 'postgresql' or 'mysql' when DB_TYPE=prisma")
    return provider


def prisma_schema_path(provider: Optional[str] = None) -> str:
    p = provider or get_prisma_provider()
    return f"prisma/{p}/schema.prisma"


def _inject_tenant(where: dict[str, Any] | None, *, allow_system: bool = False) -> dict[str, Any]:
    ctx = tenant_context.current()
    if ctx and ctx.is_system and allow_system:
        tid = (ctx.tenant_id or "").strip().lower()
    else:
        tid = require_tenant_id()
    scoped = dict(where or {})
    if TENANT_FIELD in scoped and str(scoped[TENANT_FIELD]).strip().lower() != tid:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Resource not found")
    scoped[TENANT_FIELD] = tid
    return scoped


def tenant_scoped_prisma(client):
    """Wrap a Prisma client so tenant_id is injected into every operation.

    Uses a lightweight proxy (works even without prisma extension hooks).
    """
    class _TenantModel:
        def __init__(self, model):
            self._m = model

        async def find_unique(self, where=None, **kw):
            return await self._m.find_first(where=_inject_tenant(where), **kw)

        async def find_first(self, where=None, **kw):
            return await self._m.find_first(where=_inject_tenant(where), **kw)

        async def find_many(self, where=None, **kw):
            return await self._m.find_many(where=_inject_tenant(where), **kw)

        async def count(self, where=None, **kw):
            return await self._m.count(where=_inject_tenant(where), **kw)

        async def create(self, data=None, **kw):
            payload = dict(data or {})
            payload.update(_inject_tenant({}))
            return await self._m.create(data=payload, **kw)

        async def update(self, where=None, data=None, **kw):
            payload = dict(data or {})
            payload.pop(TENANT_FIELD, None)
            return await self._m.update(where=_inject_tenant(where), data=payload, **kw)

        async def delete(self, where=None, **kw):
            return await self._m.delete(where=_inject_tenant(where), **kw)

    class _ScopedClient:
        def __init__(self, base):
            self._base = base

        @property
        def user(self):
            return _TenantModel(self._base.user)

    return _ScopedClient(client)
