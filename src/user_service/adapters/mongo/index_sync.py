"""MongoDB index sync (Phase 3b).

Creates compound indexes starting with tenantId (laundry_id) for tenant-owned
collections. Run per tenant DB in database_per_tenant mode.

Replica set requirement: MongoDB multi-document transactions (UnitOfWork) only
work on a replica set / mongos. Standalone mongod will fail transactions.
"""
from __future__ import annotations

from pymongo.collection import Collection

TENANT = "laundry_id"


def sync_user_indexes(users: Collection) -> None:
    # Compound indexes start with tenantId.
    users.create_index([(TENANT, 1), ("auth_id", 1)], unique=True, name="ux_tenant_auth_id")
    users.create_index([(TENANT, 1), ("email_search", 1)], unique=True, sparse=True, name="ux_tenant_email_search")
    users.create_index([(TENANT, 1), ("mobile_number_search", 1)], sparse=True, name="ix_tenant_mobile_search")
    users.create_index([(TENANT, 1), ("employee_id", 1)], sparse=True, name="ix_tenant_employee_id")
    users.create_index([(TENANT, 1), ("created_at", -1)], name="ix_tenant_created_at")
    users.create_index([(TENANT, 1), ("status", 1)], name="ix_tenant_status")


def sync_all(db) -> dict[str, str]:
    sync_user_indexes(db["users"])
    return {"users": "ok"}
