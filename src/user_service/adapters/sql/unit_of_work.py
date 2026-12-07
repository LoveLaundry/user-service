"""SQLAlchemy UnitOfWork (Postgres/MySQL).

- run(fn) executes in a transaction.
- For Postgres, sets `SET LOCAL app.tenant_id` (RLS defense-in-depth) when a
  tenant context exists. MySQL has no RLS; isolation is enforced in code.
"""
from __future__ import annotations

from typing import Callable, TypeVar

from sqlalchemy import text
from sqlalchemy.orm import Session

from ...ports.unit_of_work import UnitOfWork
from ...tenancy_context import tenant_context
from .user_repository import SqlUserRepository

T = TypeVar("T")


class SqlUnitOfWork(UnitOfWork):
    def __init__(self, session_factory):
        self._session_factory = session_factory
        self._session: Session | None = None
        self.users = None
        self.tenants = None
        self.memberships = None
        self.refresh_sessions = None
        self.client_accounts = None

    def __enter__(self):
        self._session = self._session_factory()
        self._apply_tenant_rls(self._session)
        self.users = SqlUserRepository(self._session)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type:
                self.rollback()
            else:
                self.commit()
        finally:
            if self._session is not None:
                self._session.close()
                self._session = None

    def _apply_tenant_rls(self, session: Session) -> None:
        ctx = tenant_context.current()
        if not ctx or not (ctx.tenant_id or "").strip():
            return
        bind = session.get_bind()
        dialect = (bind.dialect.name or "").lower() if bind is not None else ""
        if dialect == "postgresql":
            # SET LOCAL is transaction-scoped; binds tenant for RLS policies.
            session.execute(text("SET LOCAL app.tenant_id = :tid"), {"tid": ctx.tenant_id})

    def run(self, fn: Callable[["UnitOfWork"], T]) -> T:
        with self:
            result = fn(self)
            return result

    def commit(self) -> None:
        if self._session is not None:
            self._session.commit()

    def rollback(self) -> None:
        if self._session is not None:
            self._session.rollback()
