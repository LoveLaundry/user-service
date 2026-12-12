import logging
from .app_time import UTC
from datetime import datetime
from typing import List, Optional, Dict, Any
import bcrypt

from bson import ObjectId

from .repository import UserRepository
from .base_tenant_repository import BaseTenantRepository
from .tenancy_context import tenant_context

def _audit_change(action: str, entity: str, entity_id: str | None, tenant_id: str | None, meta: dict | None = None):
    try:
        from .admin_console.audit import record
        ctx = tenant_context.current()
        record(action, admin_id=(ctx.actor_id if ctx else None), ip=None, entity=entity, entity_id=entity_id, tenant_id=tenant_id, meta=meta or {})
    except Exception:
        logger.exception("audit change hook failed")
from .crypto_helper import encrypt_dict, decrypt_dict, get_search_token
from .database.main_db import users_collection
from .repositories.main_repository import bump_version, enqueue_delete, enqueue_sync
from .services.verification_service import attach_verification_to

logger = logging.getLogger(__name__)

USERS_COLLECTION = "users"
SENSITIVE_FIELDS = ["mobile_number", "email", "bio_data", "user_dp"]


class MongoDBUserRepository(BaseTenantRepository, UserRepository):
    def __init__(self):
        self.collection = users_collection

        self.collection.create_index("user_name")
        self.collection.create_index("auth_id", unique=True)
        self.collection.create_index("email_search", unique=True, sparse=True)
        self.collection.create_index("mobile_number_search", sparse=True)
        self.collection.create_index("employee_id", sparse=True)
        self.collection.create_index("created_at")

    def _serialize_document(self, doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not doc:
            return None

        try:
            doc = decrypt_dict(doc, SENSITIVE_FIELDS)
        except Exception as e:
            raise ValueError(f"Failed to decrypt user: {str(e)}")

        doc["id"] = str(doc["_id"])
        del doc["_id"]
        return doc

    def _ctx_tenant(self):
        ctx = tenant_context.current()
        if ctx and (ctx.tenant_id or "").strip():
            return ctx.tenant_id.strip().lower()
        return None

    def _tenant_filter(self, base: Dict[str, Any] | None = None) -> Dict[str, Any]:
        filt = dict(base or {})
        tid = self._ctx_tenant()
        if tid:
            # fail closed: when context exists, force tenant
            if "laundry_id" in filt and str(filt["laundry_id"]).strip().lower() != tid:
                from fastapi import HTTPException
                raise HTTPException(status_code=404, detail="Resource not found")
            filt["laundry_id"] = tid
        return filt

    def get_all(self) -> List[Dict[str, Any]]:
        # Tenant-scoped when context exists; platform/global context returns all.
        filt = self._tenant_filter({}) if self._ctx_tenant() else {}
        documents = self.collection.find(filt).sort("created_at", -1)
        results = []
        for doc in documents:
            try:
                serialized = self._serialize_document(doc)
                results.append(attach_verification_to("user", doc["_id"], serialized))
            except ValueError:
                logger.debug("skipping unserializable user document", exc_info=True)
        return results

    def get_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        try:
            filt = self._tenant_filter({"_id": ObjectId(user_id)}) if self._ctx_tenant() else {"_id": ObjectId(user_id)}
            doc = self.collection.find_one(filt)
            if not doc:
                return None
            serialized = self._serialize_document(doc)
            return attach_verification_to("user", doc["_id"], serialized)
        except Exception:
            return None

    def get_by_auth_id(self, auth_id: str) -> Optional[Dict[str, Any]]:
        doc = self.collection.find_one({"auth_id": auth_id})
        if not doc:
            return None
        serialized = self._serialize_document(doc)
        return attach_verification_to("user", doc["_id"], serialized)

    def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        doc = self.collection.find_one({"email_search": get_search_token(email)})
        if not doc:
            return None
        serialized = self._serialize_document(doc)
        return attach_verification_to("user", doc["_id"], serialized)

    def get_by_mobile_number(self, mobile_number: str) -> Optional[Dict[str, Any]]:
        doc = self.collection.find_one(
            {"mobile_number_search": get_search_token(mobile_number)}
        )
        if not doc:
            return None
        serialized = self._serialize_document(doc)
        return attach_verification_to("user", doc["_id"], serialized)

    def get_by_employee_id(self, employee_id: str) -> Optional[Dict[str, Any]]:
        doc = self.collection.find_one({"employee_id": employee_id})
        if not doc:
            return None
        serialized = self._serialize_document(doc)
        return attach_verification_to("user", doc["_id"], serialized)

    def create(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        now = datetime.now(UTC)

        raw_password = user_data.get("password", "")
        hashed_password = ""
        if raw_password:
            hashed_password = bcrypt.hashpw(
                raw_password.encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")

        document = {
            "user_name": user_data["user_name"],
            "bio_data": user_data.get("bio_data"),
            "user_dp": user_data.get("user_dp"),
            "mobile_number": user_data.get("mobile_number"),
            "email": user_data.get("email"),
            "role_id": user_data["role_id"],
            "employee_id": user_data.get("employee_id"),
            "auth_id": user_data["auth_id"],
            "password": hashed_password,
            "status": user_data.get("status", "unset"),
            "platform_admin": bool(user_data.get("platform_admin", False)),
            "laundries": user_data.get("laundries") or [],
            "hotels": user_data.get("hotels") or [],
            "shops": user_data.get("shops") or [],
            "public_key": user_data.get("public_key"),
            "key_version": user_data.get("key_version", 1),
            "permissions": user_data.get("permissions"),
            "created_at": now,
            "updated_at": now,
        }

        # Tenant slug decides which database this account belongs to; it is
        # set once at creation and never editable through the API.
        document["tenant"] = (user_data.get("tenant") or "").strip().lower() or None
        # Phase 2/4: stamp laundry_id from trusted tenant context when present.
        ctx_tid = self._ctx_tenant()
        if ctx_tid:
            requested = (user_data.get("laundry_id") or user_data.get("tenant") or "").strip().lower() or None
            if requested and requested != ctx_tid:
                from fastapi import HTTPException
                raise HTTPException(status_code=404, detail="Resource not found")
            document["laundry_id"] = ctx_tid
        elif user_data.get("laundry_id"):
            document["laundry_id"] = str(user_data.get("laundry_id")).strip().lower()

        encrypted_document = encrypt_dict(document, SENSITIVE_FIELDS)

        result = self.collection.insert_one(encrypted_document)
        encrypted_document["_id"] = result.inserted_id

        # Main DB write succeeded -> bump version and enqueue replication
        new_version = bump_version("user", result.inserted_id)
        enqueue_sync("user", result.inserted_id, new_version)

        serialized = self._serialize_document(encrypted_document)
        _audit_change("user.create", "user", str(result.inserted_id), document.get("laundry_id") or document.get("tenant"))
        return attach_verification_to("user", result.inserted_id, serialized)

    def update(
        self, user_id: str, update_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        update_data["updated_at"] = datetime.now(UTC)

        if "password" in update_data and update_data["password"]:
            raw_password = update_data["password"]
            update_data["password"] = bcrypt.hashpw(
                raw_password.encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")

        lookup = self._tenant_filter({"_id": ObjectId(user_id)}) if self._ctx_tenant() else {"_id": ObjectId(user_id)}
        original = self.collection.find_one(lookup)
        if not original:
            return None

        decrypted_original = self.decrypt_document_full(original)
        decrypted_original.update(update_data)
        # ``_id`` is immutable: decrypt_dict keeps it, so it would end up inside
        # the ``$set`` payload and MongoDB rejects the whole update. Dropping it
        # (plus created_at, which is set once) is what lets a user edit work.
        decrypted_original.pop("_id", None)
        decrypted_original.pop("created_at", None)
        decrypted_original["updated_at"] = datetime.now(UTC)

        encrypted_new = encrypt_dict(decrypted_original, SENSITIVE_FIELDS)

        owned = self._tenant_filter({"_id": ObjectId(user_id)}) if self._ctx_tenant() else {"_id": ObjectId(user_id)}
        result = self.collection.find_one_and_update(
            owned,
            {"$set": encrypted_new},
            return_document=True,
        )

        if not result:
            return None

        # Main DB write succeeded -> bump version and enqueue replication
        new_version = bump_version("user", ObjectId(user_id))
        enqueue_sync("user", ObjectId(user_id), new_version)

        serialized = self._serialize_document(result)
        _audit_change("user.update", "user", str(user_id), self._ctx_tenant(), {"fields": list(update_data.keys())})
        return attach_verification_to("user", ObjectId(user_id), serialized)

    def decrypt_document_full(self, doc: dict) -> dict:
        meta = doc.get("encryption_metadata")
        if not meta:
            return doc
        return decrypt_dict(doc, SENSITIVE_FIELDS)

    def update_password(self, user_id: str, password: str) -> bool:
        try:
            hashed_password = bcrypt.hashpw(
                password.encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")
            owned = self._tenant_filter({"_id": ObjectId(user_id)}) if self._ctx_tenant() else {"_id": ObjectId(user_id)}
            result = self.collection.update_one(
                owned,
                {
                    "$set": {
                        "password": hashed_password,
                        "updated_at": datetime.now(UTC),
                    }
                },
            )
            if result.modified_count > 0:
                new_version = bump_version("user", ObjectId(user_id))
                enqueue_sync("user", ObjectId(user_id), new_version)
                _audit_change("user.password_update", "user", str(user_id), self._ctx_tenant())
            return result.modified_count > 0
        except Exception:
            return False

    def update_status(self, user_id: str, status: str) -> bool:
        try:
            owned = self._tenant_filter({"_id": ObjectId(user_id)}) if self._ctx_tenant() else {"_id": ObjectId(user_id)}
            result = self.collection.update_one(
                owned,
                {
                    "$set": {
                        "status": status,
                        "updated_at": datetime.now(UTC),
                    }
                },
            )
            if result.modified_count > 0:
                new_version = bump_version("user", ObjectId(user_id))
                enqueue_sync("user", ObjectId(user_id), new_version)
                _audit_change("user.status_update", "user", str(user_id), self._ctx_tenant(), {"status": status})
            return result.modified_count > 0
        except Exception:
            return False

    def delete(self, user_id: str) -> bool:
        try:
            oid = ObjectId(user_id)
            # Bump the version while the document still exists, then remove it
            # and enqueue a DELETE so the SECONDARY replica drops the record.
            try:
                new_version = bump_version("user", oid)
            except KeyError:
                return False
            owned = self._tenant_filter({"_id": oid}) if self._ctx_tenant() else {"_id": oid}
            result = self.collection.delete_one(owned)
            if result.deleted_count == 0:
                return False
            enqueue_delete("user", oid, new_version)
            _audit_change("user.delete", "user", str(user_id), self._ctx_tenant())
            return True
        except Exception:
            return False

    def exists_by_auth_id(self, auth_id: str) -> bool:
        return self.collection.count_documents({"auth_id": auth_id}, limit=1) > 0

    def exists_by_email(self, email: str) -> bool:
        token = get_search_token(email)
        return self.collection.count_documents({"email_search": token}, limit=1) > 0

    def exists_by_employee_id(self, employee_id: str) -> bool:
        return self.collection.count_documents({"employee_id": employee_id}, limit=1) > 0

    def count(self) -> int:
        filt = self._tenant_filter({}) if self._ctx_tenant() else {}
        return self.collection.count_documents(filt)

    def close(self):
        pass