"""MongoDB UnitOfWork (pymongo).

Requires a MongoDB replica set for multi-document transactions.
In database_per_tenant mode, the client/database is already tenant-specific.
"""
from __future__ import annotations

from typing import Callable, TypeVar

from ...ports.unit_of_work import UnitOfWork

T = TypeVar("T")


class MongoUnitOfWork(UnitOfWork):
    def __init__(self, client, db):
        self._client = client
        self._db = db
        self._session = None
        self.users = None
        self.tenants = None
        self.memberships = None
        self.refresh_sessions = None
        self.client_accounts = None

    def run(self, fn: Callable[["UnitOfWork"], T]) -> T:
        with self._client.start_session() as session:
            self._session = session
            def _txn():
                return fn(self)
            return session.with_transaction(_txn)

    def commit(self) -> None:
        # handled by with_transaction
        return None

    def rollback(self) -> None:
        # handled by with_transaction
        return None
