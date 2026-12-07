"""DatabaseInspector port (Phase 9).

One implementation per adapter (SQL, MongoDB, Prisma). Read-only by default.
Never returns secrets (passwords/tokens/full connection strings).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional


class DatabaseInspector(ABC):
    @abstractmethod
    def ping(self) -> dict[str, Any]: ...

    @abstractmethod
    def server_info(self) -> dict[str, Any]: ...

    @abstractmethod
    def pool_stats(self) -> dict[str, Any]: ...

    @abstractmethod
    def list_entities(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def describe_entity(self, name: str) -> dict[str, Any]: ...

    @abstractmethod
    def browse(self, name: str, *, tenant_id: Optional[str] = None, filters=None, sort=None, cursor=None, limit: int = 50) -> dict[str, Any]: ...

    @abstractmethod
    def count_by_tenant(self, name: str) -> list[dict[str, Any]]: ...
