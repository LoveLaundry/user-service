"""Repository ports (interfaces) for user-service.

Services/controllers depend only on these interfaces. No ORM/driver types.
All tenant-owned access must be scoped by tenant_id (enforced by adapters;
Phase 2 adds the fail-closed context guard).

Phase 1 note: user-service's existing UserRepository is the active port for
users today (kept signature-compatible). These ports define the target
shape for the full multi-tenant/multi-engine rollout.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Generic, Optional, TypeVar

T = TypeVar("T")


@dataclass(slots=True)
class Page(Generic[T]):
    items: list[T]
    next_cursor: Optional[str] = None
    total: Optional[int] = None


@dataclass(slots=True)
class Query:
    filters: dict[str, Any]
    sort: list[tuple[str, str]]  # (field, "asc"|"desc")
    limit: int = 50
    cursor: Optional[str] = None
    tenant_id: Optional[str] = None  # required for tenant-owned entities


class RepositoryPort(ABC, Generic[T]):
    @abstractmethod
    def create(self, entity: Any) -> Any: ...

    @abstractmethod
    def get_by_id(self, entity_id: str, *, tenant_id: Optional[str] = None) -> Optional[Any]: ...

    @abstractmethod
    def find_many(self, query: Query) -> Page[T]: ...

    @abstractmethod
    def update(self, entity_id: str, patch: dict[str, Any], *, tenant_id: Optional[str] = None, expected_version: Optional[int] = None) -> Optional[Any]: ...

    @abstractmethod
    def soft_delete(self, entity_id: str, *, tenant_id: Optional[str] = None, expected_version: Optional[int] = None) -> bool: ...

    @abstractmethod
    def count(self, filters: Optional[dict[str, Any]] = None, *, tenant_id: Optional[str] = None) -> int: ...


class UserRepositoryPort(RepositoryPort[Any]):
    """Target user port (full shape)."""

    @abstractmethod
    def get_all(self) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_by_auth_id(self, auth_id: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def get_by_email(self, email: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def get_by_mobile_number(self, mobile_number: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def get_by_employee_id(self, employee_id: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def exists_by_auth_id(self, auth_id: str) -> bool: ...

    @abstractmethod
    def exists_by_email(self, email: str) -> bool: ...

    @abstractmethod
    def exists_by_employee_id(self, employee_id: str) -> bool: ...

    @abstractmethod
    def update_password(self, user_id: str, password: str) -> bool: ...

    @abstractmethod
    def update_status(self, user_id: str, status: str) -> bool: ...


class TenantRepositoryPort(RepositoryPort[Any]):
    @abstractmethod
    def get_by_slug(self, slug: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def list_active(self) -> list[dict[str, Any]]: ...


class MembershipRepositoryPort(RepositoryPort[Any]):
    @abstractmethod
    def get_active_for_user(self, auth_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def get_for_user_and_tenant(self, auth_id: str, tenant_id: str) -> Optional[dict[str, Any]]: ...


class RefreshSessionRepositoryPort(RepositoryPort[Any]):
    @abstractmethod
    def get_by_token_hash(self, token_hash: str) -> Optional[dict[str, Any]]: ...

    @abstractmethod
    def revoke(self, session_id: str) -> bool: ...

    @abstractmethod
    def revoke_all_for_user(self, user_id: str) -> int: ...


class ClientAccountRepositoryPort(RepositoryPort[Any]):
    @abstractmethod
    def get_by_login(self, tenant_id: str, account_type: str, login_id: str) -> Optional[dict[str, Any]]: ...
