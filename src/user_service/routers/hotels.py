"""Hotel entity registry — platform-managed hotel entities.

Each hotel is one operational entity that can have its own administrators.
This router owns its lifecycle (register, edit, suspend, archive), its membership
roster, and the support-entry hand-off that lets a platform administrator open
a hotel session.

Access is restricted to platform administrators. Hotel administrators can only
manage their own hotel's operations, not other hotels.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator

from ..auth_helper import create_access_token, get_current_user
from ..client_accounts import (
    assign_login_to_entity,
    set_entity_login_status,
    unassign_login_from_entity,
)
from ..database.main_db import (
    client_accounts_collection,
    hotels_collection,
    laundries_collection,
    users_collection,
)
from ..entity_memberships import normalize_entity_role
from ..memberships import ACTIVE, VALID_STATUSES, historical_laundry_id, normalize_laundry_id
from ..tenancy import is_platform_context, resolve_laundry_id

router = APIRouter(tags=["hotels"])

MAX_SEARCH_LENGTH = 100
# Linen tag IDs embed the hotel code (2 item letters + 1-5 owner chars +
# series + sequence + checksum), so anything longer cannot be printed.
HOTEL_CODE_PATTERN = re.compile(r"^[A-Za-z0-9]{1,5}$")


def _clean_hotel_code(value: Optional[str]) -> Optional[str]:
    """Normalise a hotel code, rejecting values the tag format cannot carry."""
    if value is None:
        return None
    code = str(value).strip().upper()
    if not code:
        return None
    if not HOTEL_CODE_PATTERN.match(code):
        raise ValueError("hotel_code must be 1-5 letters or digits")
    return code


EDITABLE_FIELDS = (
    "name",
    "hotel_code",
    "location",
    "address",
    "contact_number",
    "email",
    "logo_url",
    "icon",
    "description",
    "subscription_plan",
    "plan_limits",
)


def _slug(value: str) -> str:
    """Validate a hotel id, mapping bad input to 400 instead of a 500."""
    slug = str(value or "").strip().lower()
    if not re.match(r"^[a-z0-9][a-z0-9_-]{0,31}$", slug):
        raise HTTPException(
            status_code=400,
            detail="Invalid hotel id — use 1-32 lowercase letters, digits, '-' or '_'",
        )
    return slug


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _escape(term: str) -> str:
    """Literal, bounded substring search — never an operator or a ReDoS vector."""
    return re.escape(term.strip()[:MAX_SEARCH_LENGTH])


def _serialize(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(doc)
    out["id"] = str(out.pop("_id"))
    return out


def require_platform_admin(current_user: dict = Depends(get_current_user)) -> dict:
    """Gate for the platform surface: users and hotels.

    A platform administrator is an explicitly designated account — the
    ``platform_admin`` flag, or the ``PLATFORM_ADMIN`` role. Being ``ADMIN`` is
    not enough: that role runs one laundry's operations, and must never be able
    to register or enter other businesses.
    """
    role = str(current_user.get("role") or "").upper()
    if current_user.get("platform_admin") or role == "PLATFORM_ADMIN":
        return current_user
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Platform administrator access required",
    )


def _get_hotel(hotel_id: str) -> Dict[str, Any]:
    slug = _slug(hotel_id)
    doc = hotels_collection.find_one({"hotel_id": slug})
    if not doc:
        raise HTTPException(status_code=404, detail="Hotel not found")
    return doc


class HotelCreate(BaseModel):
    hotel_id: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=120)
    hotel_code: Optional[str] = Field(default=None, max_length=64)
    location: Optional[str] = Field(default=None, max_length=120)
    address: Optional[str] = Field(default=None, max_length=255)
    contact_number: Optional[str] = Field(default=None, max_length=40)
    email: Optional[str] = Field(default=None, max_length=120)
    logo_url: Optional[str] = Field(default=None, max_length=500)
    icon: Optional[str] = Field(default=None, max_length=16)
    description: Optional[str] = Field(default=None, max_length=500)
    subscription_plan: Optional[str] = Field(default=None, max_length=40)
    plan_limits: Optional[str] = Field(default=None, max_length=255)
    associated_laundry_id: str = Field(min_length=1, max_length=32)
    # Optional initial administrator
    admin_auth_id: Optional[str] = Field(default=None, max_length=64)
    admin_user_name: Optional[str] = Field(default=None, max_length=120)
    admin_password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    admin_email: Optional[str] = Field(default=None, max_length=120)

    @field_validator("hotel_code")
    @classmethod
    def _validate_hotel_code(cls, value: Optional[str]) -> Optional[str]:
        return _clean_hotel_code(value)


class HotelUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    hotel_code: Optional[str] = Field(default=None, max_length=64)
    location: Optional[str] = Field(default=None, max_length=120)
    address: Optional[str] = Field(default=None, max_length=255)
    contact_number: Optional[str] = Field(default=None, max_length=40)
    email: Optional[str] = Field(default=None, max_length=120)
    logo_url: Optional[str] = Field(default=None, max_length=500)
    icon: Optional[str] = Field(default=None, max_length=16)
    description: Optional[str] = Field(default=None, max_length=500)
    subscription_plan: Optional[str] = Field(default=None, max_length=40)
    plan_limits: Optional[str] = Field(default=None, max_length=255)

    @field_validator("hotel_code")
    @classmethod
    def _validate_hotel_code(cls, value: Optional[str]) -> Optional[str]:
        return _clean_hotel_code(value)


class StatusPayload(BaseModel):
    status: str


class MemberPayload(BaseModel):
    auth_id: str = Field(min_length=1, max_length=64)
    role: Optional[str] = Field(default=None, max_length=32)
    user_name: Optional[str] = Field(default=None, max_length=120)
    # Required only when the portal login does not exist yet.
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    email: Optional[str] = Field(default=None, max_length=120)


def _user_response(user: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in user.items() if k not in ("password", "_id", "_encrypted")}
    out["id"] = str(user.get("id") or user.get("_id"))
    out["role_id"] = str(user.get("role_id") or "").upper()
    return out


# ── registry ──────────────────────────────────────────────────────────────────

@router.get("/hotels")
def list_hotels(
    search: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    laundry_id: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: dict = Depends(require_platform_admin),
):
    query: Dict[str, Any] = {}
    if search:
        pattern = _escape(search)
        query["$or"] = [
            {"hotel_id": {"$regex": pattern, "$options": "i"}},
            {"name": {"$regex": pattern, "$options": "i"}},
            {"location": {"$regex": pattern, "$options": "i"}},
        ]
    if status_filter:
        wanted = status_filter.strip().upper()
        if wanted not in VALID_STATUSES:
            raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")
        query["status"] = wanted
    if laundry_id:
        query["associated_laundry_id"] = normalize_laundry_id(laundry_id)

    total = hotels_collection.count_documents(query)
    cursor = (
        hotels_collection.find(query)
        .sort([("created_at", -1), ("_id", -1)])
        .skip(offset)
        .limit(limit)
    )
    # The paged envelope is part of the platform-admin contract. Echoing the
    # controls keeps the response self-describing without changing filtering.
    return {
        "items": [_serialize(d) for d in cursor],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/hotels/available")
def list_available_hotels(
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    """List selectable hotels for the active laundry without exposing the registry."""
    query: Dict[str, Any] = {"status": "ACTIVE"}
    if not is_platform_context(current_user):
        query["associated_laundry_id"] = resolve_laundry_id(current_user)
    if search:
        pattern = _escape(search)
        query["$or"] = [
            {"hotel_id": {"$regex": pattern, "$options": "i"}},
            {"name": {"$regex": pattern, "$options": "i"}},
            {"location": {"$regex": pattern, "$options": "i"}},
        ]

    total = hotels_collection.count_documents(query)
    cursor = (
        hotels_collection.find(query)
        .sort([("name", 1), ("hotel_id", 1)])
        .skip(offset)
        .limit(limit)
    )
    return {
        "items": [_serialize(d) for d in cursor],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/hotels/{hotel_id}")
def get_hotel(hotel_id: str, _admin: dict = Depends(require_platform_admin)):
    return _serialize(_get_hotel(hotel_id))


@router.post("/hotels", status_code=201)
def create_hotel(payload: HotelCreate, admin: dict = Depends(require_platform_admin)):
    slug = _slug(payload.hotel_id)
    if hotels_collection.find_one({"hotel_id": slug}):
        raise HTTPException(status_code=409, detail="That hotel id is already registered")

    # Validate that the associated laundry exists
    laundry_slug = normalize_laundry_id(payload.associated_laundry_id)
    laundry = laundries_collection.find_one({"laundry_id": laundry_slug})
    if not laundry:
        raise HTTPException(status_code=400, detail="Associated laundry does not exist")
    if laundry.get("status") != ACTIVE:
        raise HTTPException(status_code=400, detail="Associated laundry is not active")

    now = _now()
    document: Dict[str, Any] = {
        "hotel_id": slug,
        "name": payload.name.strip(),
        "associated_laundry_id": laundry_slug,
        "status": ACTIVE,
        "created_by": admin.get("auth_id"),
        "created_at": now,
        "updated_at": now,
    }
    for field in EDITABLE_FIELDS[1:]:
        value = getattr(payload, field, None)
        if value is not None:
            document[field] = value.strip() if isinstance(value, str) else value

    result = hotels_collection.insert_one(document)
    document["_id"] = result.inserted_id

    if payload.admin_auth_id and payload.admin_password:
        import bcrypt
        from ..crypto_helper import encrypt_dict, get_search_token
        from ..mongodb_repository import SENSITIVE_FIELDS
        auth_id_clean = payload.admin_auth_id.strip()
        user_name_clean = (payload.admin_user_name or auth_id_clean).strip()
        hotel_membership = {
            "id": slug,
            "name": payload.name.strip(),
            "role": "HOTEL_ADMIN",
            "status": ACTIVE,
        }
        existing = users_collection.find_one({"auth_id": auth_id_clean})
        if existing:
            hotels_list = existing.get("hotels") or []
            updated_hotels = [h for h in hotels_list if h.get("id") != slug] + [hotel_membership]
            users_collection.update_one({"_id": existing["_id"]}, {"$set": {"hotels": updated_hotels, "updated_at": now}})
        else:
            hashed_pw = bcrypt.hashpw(payload.admin_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            user_doc = {
                "auth_id": auth_id_clean,
                "user_name": user_name_clean,
                "password": hashed_pw,
                "role_id": "HOTEL_ADMIN",
                "status": "active",
                "hotels": [hotel_membership],
                "created_at": now,
                "updated_at": now,
            }
            if payload.admin_email:
                user_doc["email"] = payload.admin_email.strip()
                user_doc["email_search"] = get_search_token(payload.admin_email.strip())
            users_collection.insert_one(encrypt_dict(user_doc, SENSITIVE_FIELDS))

        # The standalone hotel portal authenticates against client_accounts,
        # not the staff users table. Provision the matching login so the first
        # administrator can actually sign in after registration.
        assign_login_to_entity(
            auth_id=auth_id_clean,
            client_type="HOTEL",
            laundry_id=laundry_slug,
            entity_id=slug,
            client_name=payload.name.strip(),
            user_name=user_name_clean,
            email=payload.admin_email,
            password=payload.admin_password,
            role="HOTEL_ADMIN",
        )

    return _serialize(document)


@router.put("/hotels/{hotel_id}")
def update_hotel(
    hotel_id: str,
    payload: HotelUpdate,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_hotel(hotel_id)
    updates: Dict[str, Any] = {}
    for field in EDITABLE_FIELDS:
        value = getattr(payload, field, None)
        if value is not None:
            updates[field] = value.strip() if isinstance(value, str) else value
    if not updates:
        return _serialize(doc)

    updates["updated_at"] = _now()
    hotels_collection.update_one({"_id": doc["_id"]}, {"$set": updates})
    doc.update(updates)
    return _serialize(doc)


@router.post("/hotels/{hotel_id}/status")
def set_status(
    hotel_id: str,
    payload: StatusPayload,
    _admin: dict = Depends(require_platform_admin),
):
    wanted = (payload.status or "").strip().upper()
    if wanted not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    doc = _get_hotel(hotel_id)
    slug = doc["hotel_id"]
    now = _now()
    hotels_collection.update_one(
        {"_id": doc["_id"]}, {"$set": {"status": wanted, "updated_at": now}}
    )

    # Membership status must also be suspended
    for member in users_collection.find({"hotels.id": slug}):
        entries = [
            {**entry, "status": wanted} if entry.get("id") == slug else entry
            for entry in (member.get("hotels") or [])
        ]
        users_collection.update_one(
            {"_id": member["_id"]},
            {"$set": {"hotels": entries, "updated_at": now}},
        )

    # Portal logins live in a separate collection. They must follow the same
    # entity status or a suspended hotel would still be readable in its app.
    set_entity_login_status(client_type="HOTEL", entity_id=slug, status=wanted)

    doc["status"] = wanted
    doc["updated_at"] = now
    return _serialize(doc)


# ── membership roster ─────────────────────────────────────────────────────────

@router.get("/hotels/{hotel_id}/members")
def list_members(hotel_id: str, _admin: dict = Depends(require_platform_admin)):
    doc = _get_hotel(hotel_id)
    slug = doc["hotel_id"]
    members: List[Dict[str, Any]] = []
    by_login: set[str] = set()

    # The portal reads client_accounts, so that is the authoritative roster.
    for account in client_accounts_collection.find({"hotel_id": slug}):
        login = str(account.get("auth_id") or "").strip()
        if not login:
            continue
        by_login.add(login)
        members.append(
            {
                "id": str(account.get("_id")),
                "auth_id": login,
                "user_name": account.get("user_name") or account.get("client_name"),
                "hotel_id": slug,
                "role": account.get("role_id"),
                "status": account.get("status"),
                "source": "client",
                "created_at": account.get("created_at"),
            }
        )

    # Keep the legacy staff roster visible, but never let it overrule a portal
    # login's role or status. A generic STAFF alias is not portal access.
    for user in users_collection.find({"hotels.id": slug}):
        login = str(user.get("auth_id") or "").strip()
        if login in by_login:
            continue
        for entry in (user.get("hotels") or []):
            if entry.get("id") != slug:
                continue
            by_login.add(login)
            members.append(
                {
                    "id": str(user["_id"]),
                    "auth_id": login,
                    "user_name": user.get("user_name"),
                    "hotel_id": slug,
                    "role": entry.get("role") or str(user.get("role_id") or "").upper(),
                    "status": entry.get("status"),
                    "source": "staff",
                    "created_at": user.get("created_at"),
                }
            )
            break

    return sorted(members, key=lambda row: str(row.get("auth_id") or "").lower())


@router.post("/hotels/{hotel_id}/members", status_code=201)
def add_member(
    hotel_id: str,
    payload: MemberPayload,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_hotel(hotel_id)
    slug = doc["hotel_id"]
    login = payload.auth_id.strip()
    # Portal roles are entity-specific. Accepting ADMIN/MANAGER/STAFF here used
    # to create a staff alias that looked assigned in this dialog but could
    # never sign in to the standalone hotel app.
    role = normalize_entity_role(payload.role or "HOTEL_MANAGER", "hotels")

    # Staff membership is kept for compatibility, but a portal login is no
    # longer required to exist in the users table first.
    user = users_collection.find_one({"auth_id": login})
    if user:
        existing_hotels = user.get("hotels") or []
        updated = [
            {**entry, "role": role, "status": ACTIVE} if entry.get("id") == slug else entry
            for entry in existing_hotels
        ]
        if not any(entry.get("id") == slug for entry in updated):
            updated.append({
                "id": slug,
                "name": doc.get("name"),
                "role": role,
                "status": ACTIVE,
            })
        users_collection.update_one({"_id": user["_id"]}, {"$set": {"hotels": updated}})

    account = assign_login_to_entity(
        auth_id=login,
        client_type="HOTEL",
        laundry_id=doc.get("associated_laundry_id") or historical_laundry_id(),
        entity_id=slug,
        client_name=doc.get("name") or slug,
        role=role,
        user_name=payload.user_name or (user or {}).get("user_name"),
        email=payload.email or (user or {}).get("email"),
        password=payload.password,
    )
    return {
        "id": str(user["_id"]) if user else str(account.get("id") or ""),
        "auth_id": login,
        "user_name": payload.user_name or (user or {}).get("user_name") or account.get("user_name"),
        "hotel_id": slug,
        "role": role,
        "status": ACTIVE,
        "source": "client",
    }


@router.delete("/hotels/{hotel_id}/members/{auth_id}")
def remove_member(
    hotel_id: str,
    auth_id: str,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_hotel(hotel_id)
    slug = doc["hotel_id"]
    user = users_collection.find_one({"auth_id": auth_id})
    if user:
        entries = [entry for entry in (user.get("hotels") or []) if entry.get("id") != slug]
        users_collection.update_one({"_id": user["_id"]}, {"$set": {"hotels": entries}})

    removed_portal_access = unassign_login_from_entity(
        auth_id=auth_id,
        client_type="HOTEL",
        laundry_id=doc.get("associated_laundry_id") or historical_laundry_id(),
        entity_id=slug,
    )
    if not user and not removed_portal_access:
        raise HTTPException(status_code=404, detail="Member not found")
    return {"message": "Membership revoked", "auth_id": auth_id, "hotel_id": slug}


class AdminUserCreate(BaseModel):
    auth_id: str = Field(min_length=1, max_length=64)
    user_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    email: Optional[str] = Field(default=None, max_length=120)
    role: Optional[str] = Field(default="HOTEL_ADMIN", max_length=32)


@router.post("/hotels/{hotel_id}/admins", status_code=201)
def create_hotel_admin(
    hotel_id: str,
    payload: AdminUserCreate,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_hotel(hotel_id)
    slug = doc["hotel_id"]
    auth_id_clean = payload.auth_id.strip()
    user_name_clean = payload.user_name.strip()
    role_clean = normalize_entity_role(payload.role or "HOTEL_ADMIN", "hotels")

    existing = users_collection.find_one({"auth_id": auth_id_clean})
    if existing:
        raise HTTPException(status_code=400, detail="Auth ID already exists")

    import bcrypt
    from ..crypto_helper import encrypt_dict, get_search_token
    from ..mongodb_repository import SENSITIVE_FIELDS
    hashed_pw = bcrypt.hashpw(payload.password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    now = _now()
    hotel_membership = {
        "id": slug,
        "name": doc.get("name"),
        "role": role_clean,
        "status": ACTIVE,
    }
    user_doc = {
        "auth_id": auth_id_clean,
        "user_name": user_name_clean,
        "password": hashed_pw,
        "role_id": role_clean,
        "status": "active",
        "hotels": [hotel_membership],
        "created_at": now,
        "updated_at": now,
    }
    if payload.email:
        user_doc["email"] = payload.email.strip()
        user_doc["email_search"] = get_search_token(payload.email.strip())

    result = users_collection.insert_one(encrypt_dict(user_doc, SENSITIVE_FIELDS))
    assign_login_to_entity(
        auth_id=auth_id_clean,
        client_type="HOTEL",
        laundry_id=doc.get("associated_laundry_id") or historical_laundry_id(),
        entity_id=slug,
        client_name=doc.get("name") or slug,
        user_name=user_name_clean,
        email=payload.email,
        password=payload.password,
        role=role_clean,
    )
    return {
        "id": str(result.inserted_id),
        "auth_id": auth_id_clean,
        "user_name": user_name_clean,
        "hotel_id": slug,
        "role": role_clean,
        "status": ACTIVE,
    }


# ── session hand-off ──────────────────────────────────────────────────────────

@router.post("/hotels/{hotel_id}/enter")
def enter_hotel(hotel_id: str, admin: dict = Depends(require_platform_admin)):
    """Issue a short-lived, audited support session inside one hotel."""
    doc = _get_hotel(hotel_id)
    if doc.get("status") != ACTIVE:
        raise HTTPException(status_code=403, detail="This hotel is not active")

    token_data = {
        "user_id": admin.get("user_id"),
        "auth_id": admin.get("auth_id"),
        "user_name": admin.get("user_name"),
        "role": str(admin.get("role") or "").upper(),
        "status": admin.get("status"),
        "platform_admin": True,
        "support_entry": True,
        "hotel_id": doc["hotel_id"],
        "hotels": [
            {
                "id": doc["hotel_id"],
                "name": doc.get("name") or doc["hotel_id"],
                "role": "SUPPORT",
                "status": ACTIVE,
            }
        ],
    }
    user = users_collection.find_one({"_id": admin.get("user_id")})
    return {
        "access_token": create_access_token(token_data, expires_in_hours=1),
        "token_type": "bearer",
        "user": _user_response(user) if user else {
            "auth_id": admin.get("auth_id"),
            "user_name": admin.get("user_name"),
            "role_id": str(admin.get("role") or "").upper(),
            "platform_admin": True,
            "hotels": token_data["hotels"],
        },
    }
