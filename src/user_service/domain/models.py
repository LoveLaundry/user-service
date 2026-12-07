"""Plain domain types for the user-service (control-plane pilot).

No ORM, no driver, no Pydantic DB types. These are the shapes services/ports
use. String IDs are ULIDs generated in the app (see domain.ids.new_ulid()).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class Tenant:
    """A laundry/tenant (control-plane record)."""
    id: str  # ULID
    slug: str  # immutable laundry_id slug (e.g. "lovelaundry")
    name: str
    status: str = "ACTIVE"  # ACTIVE | SUSPENDED | ARCHIVED
    owner_user_id: Optional[str] = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    version: int = 1


@dataclass(slots=True)
class Membership:
    """User membership in a tenant/laundry."""
    id: str  # ULID
    tenant_id: str
    auth_id: str
    role: str  # ADMIN | MANAGER | STAFF
    status: str = "active"  # active | suspended
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    version: int = 1


@dataclass(slots=True)
class User:
    id: str  # ULID (new) or legacy string id during migration
    user_name: str
    auth_id: str
    role_id: str
    password_hash: str = ""
    email: Optional[str] = None
    mobile_number: Optional[str] = None
    employee_id: Optional[str] = None
    bio_data: Optional[str] = None
    user_dp: Optional[str] = None
    status: str = "unset"
    tenant: Optional[str] = None
    public_key: Optional[str] = None
    key_version: int = 1
    permissions: Optional[str] = None
    platform_admin: bool = False
    laundries: list[dict[str, Any]] = field(default_factory=list)
    hotels: list[dict[str, Any]] = field(default_factory=list)
    shops: list[dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    version: int = 1
    deleted_at: Optional[datetime] = None  # soft delete marker


@dataclass(slots=True)
class RefreshSession:
    id: str  # ULID
    user_id: str
    token_hash: str
    expires_at: datetime
    revoked_at: Optional[datetime] = None
    created_at: datetime = field(default_factory=utcnow)
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None


@dataclass(slots=True)
class ClientAccount:
    """Hotel/shop client account (entity-scoped login)."""
    id: str  # ULID
    tenant_id: str  # laundry_id
    account_type: str  # hotel | shop
    entity_id: str
    display_name: str
    login_id: str
    password_hash: str = ""
    role: str = ""
    status: str = "active"
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    version: int = 1
    deleted_at: Optional[datetime] = None
