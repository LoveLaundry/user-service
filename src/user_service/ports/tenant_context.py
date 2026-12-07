"""Tenant context port (Phase 2 will enforce fail-closed).

No global mutable tenant state. Adapters resolve tenant from a contextvar/
AsyncLocalStorage equivalent set by middleware. Services may only use this
port; repositories must reject missing context (enforced in Phase 2).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True, slots=True)
class TenantContext:
    tenant_id: str
    actor_id: Optional[str] = None
    is_platform_admin: bool = False
    is_system: bool = False  # explicit, audited escape hatch


class TenantContextPort(ABC):
    @abstractmethod
    def current(self) -> Optional[TenantContext]: ...

    @abstractmethod
    def require(self) -> TenantContext:
        """Return current context or raise (fail closed)."""
        ...

    @abstractmethod
    def run_as_system(self, reason: str, fn):  # audited escape hatch
        ...
