"""UnitOfWork port.

Transactions are only accessed through this interface. Adapters implement it
(e.g. Mongo session transaction, SQL transaction). Services never start
transactions directly against a driver/ORM.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable, TypeVar

T = TypeVar("T")


class UnitOfWork(ABC):
    @abstractmethod
    def run(self, fn: Callable[["UnitOfWork"], T]) -> T:
        """Execute fn atomically. fn receives the UoW for repository access."""
        raise NotImplementedError

    # Repositories exposed by the UoW (wired by adapters/factory):
    users: Any
    tenants: Any
    memberships: Any
    refresh_sessions: Any
    client_accounts: Any

    @abstractmethod
    def commit(self) -> None: ...

    @abstractmethod
    def rollback(self) -> None: ...
