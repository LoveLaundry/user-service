"""Tenant-scoped Mongo collection wrapper.

Prevents accidental unscoped queries by injecting tenant_id (laundry_id) into
filters/documents. Fail-closed when tenant context is missing.

Phase 3b: compound indexes starting with tenantId are created by index_sync.py.
MongoDB transactions require a replica set (documented).
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from ...base_tenant_repository import BaseTenantRepository


class ScopedCollection(BaseTenantRepository):
    def __init__(self, collection, *, tenant_field: str = "laundry_id"):
        self._col = collection
        self.tenant_field = tenant_field

    def _id_filter(self, entity_id: Any) -> Dict[str, Any]:
        # Support both ObjectId and string IDs during migration.
        from bson import ObjectId
        if isinstance(entity_id, str) and ObjectId.is_valid(entity_id):
            return {"_id": ObjectId(entity_id)}
        return {"_id": entity_id}

    def find_one(self, filt: Optional[Dict[str, Any]] = None, *args, **kwargs):
        return self._col.find_one(self.scope_filter(filt), *args, **kwargs)

    def find(self, filt: Optional[Dict[str, Any]] = None, *args, **kwargs):
        return self._col.find(self.scope_filter(filt), *args, **kwargs)

    def count_documents(self, filt: Optional[Dict[str, Any]] = None, *args, **kwargs):
        return self._col.count_documents(self.scope_filter(filt), *args, **kwargs)

    def insert_one(self, doc: Dict[str, Any], *args, **kwargs):
        return self._col.insert_one(self.scope_payload(doc), *args, **kwargs)

    def update_one(self, filt: Dict[str, Any], update: Dict[str, Any], *args, **kwargs):
        scoped = self.scope_filter(filt)
        # prevent tenant reassignment
        if "$set" in update and isinstance(update["$set"], dict):
            update = dict(update)
            setp = dict(update["$set"])
            if self.tenant_field in setp:
                self._assert_tenant_match(setp.get(self.tenant_field))
                setp.pop(self.tenant_field, None)
            update["$set"] = setp
        return self._col.update_one(scoped, update, *args, **kwargs)

    def find_one_and_update(self, filt: Dict[str, Any], update: Dict[str, Any], *args, **kwargs):
        scoped = self.scope_filter(filt)
        if "$set" in update and isinstance(update["$set"], dict):
            update = dict(update)
            setp = dict(update["$set"])
            if self.tenant_field in setp:
                self._assert_tenant_match(setp.get(self.tenant_field))
                setp.pop(self.tenant_field, None)
            update["$set"] = setp
        return self._col.find_one_and_update(scoped, update, *args, **kwargs)

    def delete_one(self, filt: Dict[str, Any], *args, **kwargs):
        return self._col.delete_one(self.scope_filter(filt), *args, **kwargs)

    def aggregate(self, pipeline: list[dict[str, Any]], *args, **kwargs):
        # Enforce tenant scope as first $match.
        from ...tenancy_context import require_tenant_id
        tid = require_tenant_id()
        scoped = [{"$match": {self.tenant_field: tid}}] + list(pipeline or [])
        return self._col.aggregate(scoped, *args, **kwargs)
