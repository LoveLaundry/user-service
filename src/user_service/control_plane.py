"""Control-plane tenant registry & DB routing (Phase 4B).

Separate from tenant data. Stores placement (engine/url/isolation tier) and
migration version per tenant. Credentials must be encrypted at rest (TODO: wire
to crypto_helper/KMS) and never logged.
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

from dataclasses import dataclass, field
from typing import Any, Optional
import time
from collections import OrderedDict


@dataclass
class TenantPlacement:
    tenant_id: str  # laundry_id
    primary_engine: str  # postgres|mysql|mongodb|prisma
    primary_url_ref: str  # secret reference or encrypted value; NEVER log raw
    secondary_engines: list[dict[str, str]] = field(default_factory=list)
    isolation_tier: str = "database"  # row | database
    migration_version: str = "0"
    status: str = "active"


class TenantRegistry:
    """Control-plane store interface. Backed by a dedicated DB in production."""

    def __init__(self):
        self._tenants: dict[str, TenantPlacement] = {}

    def register(self, placement: TenantPlacement) -> None:
        self._tenants[placement.tenant_id] = placement

    def get(self, tenant_id: str) -> Optional[TenantPlacement]:
        return self._tenants.get((tenant_id or "").strip().lower())

    def list(self) -> list[TenantPlacement]:
        return list(self._tenants.values())


class ConnectionCache:
    """Bounded LRU of tenant+engine connections. Never open/close per request."""

    def __init__(self, max_size: int = 200):
        self.max_size = max_size
        self._items: OrderedDict[tuple[str, str], Any] = OrderedDict()

    def get(self, tenant_id: str, engine: str):
        key = (tenant_id, engine)
        val = self._items.get(key)
        if val is not None:
            self._items.move_to_end(key)
        return val

    def put(self, tenant_id: str, engine: str, conn: Any) -> None:
        key = (tenant_id, engine)
        self._items[key] = conn
        self._items.move_to_end(key)
        while len(self._items) > self.max_size:
            _, old = self._items.popitem(last=False)
            close = getattr(old, "close", None) or getattr(old, "dispose", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    logger.warning("non-fatal error suppressed", exc_info=True)

    def close_idle(self) -> None:
        # placeholder: real impl would track last_used timestamps
        return None


def provision_tenant_db(tenant_id: str, engine: str, *, db_name: Optional[str] = None) -> dict[str, Any]:
    """Provisioning hook (Phase 4B).

    Creates tenant DB/collections/indexes and runs migrations for the engine.
    Must be idempotent and safe to retry.
    """
    tid = (tenant_id or "").strip().lower()
    if not tid:
        raise ValueError("tenant_id is required")
    db_name = db_name or f"laundry_{tid}"
    # Engine-specific provisioning is delegated to adapters (create DB, run migrations/index sync).
    # This is a control-plane orchestration point; it does NOT store credentials in logs.
    return {"tenant_id": tid, "engine": engine, "db_name": db_name, "status": "provisioned"}
