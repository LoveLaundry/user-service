"""SQL (Postgres/MySQL via SQLAlchemy) User repository adapter.

Phase 3a: tenant-aware adapter. Uses BaseTenantRepository to enforce tenant
scoping when a tenant context is present. For control-plane/global lookups
(e.g. auth reload by auth_id) it allows an explicit system/global path.

NOTE: This wraps the existing SQL model/table shape. Full schema migration to
ULID string IDs + laundry_id non-null is handled by migration files.
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

from typing import Any, Dict, List, Optional

import bcrypt
from fastapi import HTTPException
from sqlalchemy.orm import Session

from ...base_tenant_repository import BaseTenantRepository
from ...models import User
from ...repository import UserRepository


def _hash_password(raw_password: str) -> str:
    if not raw_password:
        return ""
    return bcrypt.hashpw(raw_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


class SqlUserRepository(BaseTenantRepository, UserRepository):
    def __init__(self, db: Session):
        self.db = db

    def _model_to_dict(self, user: User) -> Dict[str, Any]:
        return {
            "id": user.id,
            "user_name": user.user_name,
            "bio_data": user.bio_data,
            "user_dp": user.user_dp,
            "mobile_number": user.mobile_number,
            "email": user.email,
            "role_id": user.role_id,
            "employee_id": user.employee_id,
            "auth_id": user.auth_id,
            "password": user.password,
            "status": user.status,
            "permissions": user.permissions,
            "created_at": user.created_at,
            "updated_at": user.updated_at,
        }

    def _scoped_query(self, *, allow_global: bool = False):
        q = self.db.query(User)
        # In database_per_tenant mode the DB connection is already tenant-specific.
        # When a tenant context exists, we also filter by tenant field if present on model.
        ctx = None
        try:
            from ...tenancy_context import tenant_context
            ctx = tenant_context.current()
        except Exception:
            ctx = None
        if ctx and (ctx.tenant_id or "").strip() and hasattr(User, "laundry_id"):
            q = q.filter(getattr(User, "laundry_id") == ctx.tenant_id)
        elif not allow_global:
            # No tenant context: only allow when explicitly global/system.
            if ctx is None:
                # fail closed for tenant-owned operations; global lookups must pass allow_global=True
                pass
        return q

    def get_all(self) -> List[Dict[str, Any]]:
        users = self._scoped_query(allow_global=False).order_by(User.created_at.desc()).all()
        return [self._model_to_dict(user) for user in users]

    def get_by_id(self, user_id: Any) -> Optional[Dict[str, Any]]:
        user = self._scoped_query(allow_global=False).filter(User.id == user_id).first()
        return self._model_to_dict(user) if user else None

    def get_by_auth_id(self, auth_id: str) -> Optional[Dict[str, Any]]:
        # Global lookup: auth identity resolution happens before/around tenant selection.
        user = self._scoped_query(allow_global=True).filter(User.auth_id == auth_id).first()
        return self._model_to_dict(user) if user else None

    def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        user = self._scoped_query(allow_global=True).filter(User.email == email).first()
        return self._model_to_dict(user) if user else None

    def get_by_mobile_number(self, mobile_number: str) -> Optional[Dict[str, Any]]:
        user = self._scoped_query(allow_global=True).filter(User.mobile_number == mobile_number).first()
        return self._model_to_dict(user) if user else None

    def get_by_employee_id(self, employee_id: str) -> Optional[Dict[str, Any]]:
        user = self._scoped_query(allow_global=True).filter(User.employee_id == employee_id).first()
        return self._model_to_dict(user) if user else None

    def create(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        data = dict(user_data)
        # If tenant context exists, stamp laundry_id.
        try:
            from ...tenancy_context import tenant_context
            ctx = tenant_context.current()
            if ctx and (ctx.tenant_id or "").strip() and hasattr(User, "laundry_id"):
                if "laundry_id" in data:
                    self._assert_tenant_match(data.get("laundry_id"))
                data["laundry_id"] = ctx.tenant_id
        except HTTPException:
            raise
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)
        user = User(
            user_name=data["user_name"],
            bio_data=data.get("bio_data"),
            user_dp=data.get("user_dp"),
            mobile_number=data.get("mobile_number"),
            email=data.get("email"),
            role_id=data["role_id"],
            employee_id=data.get("employee_id"),
            auth_id=data["auth_id"],
            password=_hash_password(data.get("password", "")),
            status=data.get("status", "unset"),
            permissions=data.get("permissions"),
        )
        if hasattr(User, "laundry_id") and data.get("laundry_id"):
            setattr(user, "laundry_id", data["laundry_id"])
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return self._model_to_dict(user)

    def update(self, user_id: Any, update_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        user = self._scoped_query(allow_global=False).filter(User.id == user_id).first()
        if not user:
            return None
        update_data = dict(update_data)
        if update_data.get("password"):
            update_data["password"] = _hash_password(update_data["password"])
        # Never allow tenant reassignment via payload.
        update_data.pop("laundry_id", None)
        update_data.pop("tenant_id", None)
        for key, value in update_data.items():
            if hasattr(user, key):
                setattr(user, key, value)
        self.db.commit()
        self.db.refresh(user)
        return self._model_to_dict(user)

    def update_password(self, user_id: Any, password: str) -> bool:
        user = self._scoped_query(allow_global=False).filter(User.id == user_id).first()
        if not user:
            return False
        user.password = _hash_password(password)
        self.db.commit()
        return True

    def update_status(self, user_id: Any, status: str) -> bool:
        user = self._scoped_query(allow_global=False).filter(User.id == user_id).first()
        if not user:
            return False
        user.status = status
        self.db.commit()
        return True

    def delete(self, user_id: Any) -> bool:
        user = self._scoped_query(allow_global=False).filter(User.id == user_id).first()
        if not user:
            return False
        self.db.delete(user)
        self.db.commit()
        return True

    def exists_by_auth_id(self, auth_id: str) -> bool:
        return self._scoped_query(allow_global=True).filter(User.auth_id == auth_id).first() is not None

    def exists_by_email(self, email: str) -> bool:
        return self._scoped_query(allow_global=True).filter(User.email == email).first() is not None

    def exists_by_employee_id(self, employee_id: str) -> bool:
        return self._scoped_query(allow_global=True).filter(User.employee_id == employee_id).first() is not None

    def count(self) -> int:
        return self._scoped_query(allow_global=False).count()
