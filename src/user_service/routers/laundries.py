"""Laundry registry (tenants) — the platform's view of independent businesses.

Each laundry is one isolated operational environment. This router owns its
lifecycle (register, edit, suspend, archive), its membership roster, and the
support-entry hand-off that lets a platform administrator open a tenant session.

Access is restricted to platform administrators. That flag is deliberately
separate from ``role_id``: the owner of a laundry is an ``ADMIN`` inside their
own tenant and must not be able to create or enter other tenants.
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ..auth_helper import create_access_token, get_current_user
from ..database.main_db import (
    _db,
    client_accounts_collection,
    hotels_collection,
    laundries_collection,
    shops_collection,
    users_collection,
)
from ..tenancy import _legacy_unstamped_allowed
from ..memberships import (
    ACTIVE,
    VALID_STATUSES,
    build_claims,
    effective_memberships,
    grant,
    normalize_laundry_id,
    revoke,
)

router = APIRouter(tags=["laundries"])

# Quotations live in their own service database on the same cluster. The tree
# reader needs that name, so keep it configurable instead of hard-coding it in
# the endpoint body (the local default matches quotation-service/.env).
QUOTATIONS_DB_NAME = (os.getenv("QUOTATIONS_DB_NAME") or "quotations_db").strip()
QUOTATIONS_COLLECTION = (os.getenv("QUOTATIONS_COLLECTION") or "quotations").strip()
QUOTATION_HOTEL_LINKS_COLLECTION = (
    os.getenv("QUOTATION_HOTEL_LINKS_COLLECTION") or "quotation_hotel_links"
).strip()

MAX_SEARCH_LENGTH = 100
EDITABLE_FIELDS = (
    "name",
    "br_number",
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
    """Validate a laundry id, mapping bad input to 400 instead of a 500."""
    try:
        return normalize_laundry_id(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _entity_key(value: Any) -> str:
    return str(value or "").strip().lower()


def _same_entity(left: Any, right: Any) -> bool:
    """Compare registry ids case-insensitively, never matching two blanks."""
    a, b = _entity_key(left), _entity_key(right)
    return bool(a) and a == b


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
    """Gate for the platform surface: users and laundries.

    A platform administrator is an explicitly designated account — the
    ``platform_admin`` flag, or the ``PLATFORM_ADMIN`` role. Being ``ADMIN`` is
    not enough: that role runs one laundry's operations, and must never be able
    to register or enter another business.
    """
    role = str(current_user.get("role") or "").upper()
    if current_user.get("platform_admin") or role == "PLATFORM_ADMIN":
        return current_user
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Platform administrator access required",
    )


def _get_laundry(laundry_id: str) -> Dict[str, Any]:
    slug = _slug(laundry_id)
    doc = laundries_collection.find_one({"laundry_id": slug})
    if not doc:
        raise HTTPException(status_code=404, detail="Laundry not found")
    return doc


class LaundryCreate(BaseModel):
    laundry_id: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=120)
    br_number: Optional[str] = Field(default=None, max_length=64)
    location: Optional[str] = Field(default=None, max_length=120)
    address: Optional[str] = Field(default=None, max_length=255)
    contact_number: Optional[str] = Field(default=None, max_length=40)
    email: Optional[str] = Field(default=None, max_length=120)
    logo_url: Optional[str] = Field(default=None, max_length=500)
    icon: Optional[str] = Field(default=None, max_length=16)
    description: Optional[str] = Field(default=None, max_length=500)
    subscription_plan: Optional[str] = Field(default=None, max_length=40)
    plan_limits: Optional[str] = Field(default=None, max_length=255)


class LaundryUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    br_number: Optional[str] = Field(default=None, max_length=64)
    location: Optional[str] = Field(default=None, max_length=120)
    address: Optional[str] = Field(default=None, max_length=255)
    contact_number: Optional[str] = Field(default=None, max_length=40)
    email: Optional[str] = Field(default=None, max_length=120)
    logo_url: Optional[str] = Field(default=None, max_length=500)
    icon: Optional[str] = Field(default=None, max_length=16)
    description: Optional[str] = Field(default=None, max_length=500)
    subscription_plan: Optional[str] = Field(default=None, max_length=40)
    plan_limits: Optional[str] = Field(default=None, max_length=255)


class StatusPayload(BaseModel):
    status: str


class MemberPayload(BaseModel):
    auth_id: str = Field(min_length=1, max_length=64)
    role: Optional[str] = Field(default=None, max_length=32)


class SwitchPayload(BaseModel):
    laundry_id: str = Field(min_length=1, max_length=32)


def _user_response(user: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in user.items() if k not in ("password", "_id", "_encrypted")}
    out["id"] = str(user.get("id") or user.get("_id"))
    out["role_id"] = str(user.get("role_id") or "").upper()
    out["laundries"] = effective_memberships(user)
    return out


# ── registry ──────────────────────────────────────────────────────────────────

@router.get("/laundries")
def list_laundries(
    search: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: dict = Depends(require_platform_admin),
):
    query: Dict[str, Any] = {}
    if search:
        pattern = _escape(search)
        query["$or"] = [
            {"laundry_id": {"$regex": pattern, "$options": "i"}},
            {"name": {"$regex": pattern, "$options": "i"}},
            {"location": {"$regex": pattern, "$options": "i"}},
        ]
    if status_filter:
        wanted = status_filter.strip().upper()
        if wanted not in VALID_STATUSES:
            raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")
        query["status"] = wanted

    total = laundries_collection.count_documents(query)
    cursor = (
        laundries_collection.find(query)
        .sort([("created_at", -1), ("_id", -1)])
        .skip(offset)
        .limit(limit)
    )
    return {"items": [_serialize(d) for d in cursor], "total": total}


@router.get("/laundries/{laundry_id}")
def get_laundry(laundry_id: str, _admin: dict = Depends(require_platform_admin)):
    return _serialize(_get_laundry(laundry_id))


@router.post("/laundries", status_code=201)
def create_laundry(payload: LaundryCreate, admin: dict = Depends(require_platform_admin)):
    slug = _slug(payload.laundry_id)
    if laundries_collection.find_one({"laundry_id": slug}):
        raise HTTPException(status_code=409, detail="That laundry id is already registered")

    now = _now()
    document: Dict[str, Any] = {
        "laundry_id": slug,
        "name": payload.name.strip(),
        "status": ACTIVE,
        "created_by": admin.get("auth_id"),
        "created_at": now,
        "updated_at": now,
    }
    for field in EDITABLE_FIELDS[1:]:
        value = getattr(payload, field, None)
        if value is not None:
            document[field] = value.strip() if isinstance(value, str) else value

    result = laundries_collection.insert_one(document)
    document["_id"] = result.inserted_id

    # Provision tenant database/placement (database_per_tenant). Best-effort:
    # registry row is source of truth; provisioning is idempotent and can be retried.
    try:
        from ..control_plane import provision_tenant_db, TenantRegistry, TenantPlacement
        from ..db_config import load_db_config
        cfg = load_db_config()
        prov = provision_tenant_db(slug, cfg.db_type)
        document["provisioning"] = prov
        laundries_collection.update_one({"_id": result.inserted_id}, {"$set": {"provisioning": prov, "updated_at": now}})
    except Exception:
        # Do not block laundry registration on provisioning failures; ops can retry.
        document["provisioning"] = {"status": "pending"}

    # The creator gets an ACTIVE membership, otherwise they could register a
    # laundry they are unable to enter or hand over.
    if admin.get("user_id"):
        try:
            user = users_collection.find_one({"_id": _as_object_id(admin.get("user_id"))})
            if user:
                entries = grant(user, slug, name=document["name"], role="ADMIN", status=ACTIVE)
                users_collection.update_one({"_id": user["_id"]}, {"$set": {"laundries": entries}})
        except Exception:
            # Membership is a convenience here; the registry row must still stand.
            pass

    return _serialize(document)


@router.put("/laundries/{laundry_id}")
def update_laundry(
    laundry_id: str,
    payload: LaundryUpdate,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_laundry(laundry_id)
    updates: Dict[str, Any] = {}
    for field in EDITABLE_FIELDS:
        value = getattr(payload, field, None)
        if value is not None:
            updates[field] = value.strip() if isinstance(value, str) else value
    if not updates:
        return _serialize(doc)

    updates["updated_at"] = _now()
    laundries_collection.update_one({"_id": doc["_id"]}, {"$set": updates})
    doc.update(updates)
    return _serialize(doc)


@router.post("/laundries/{laundry_id}/status")
def set_status(
    laundry_id: str,
    payload: StatusPayload,
    _admin: dict = Depends(require_platform_admin),
):
    wanted = (payload.status or "").strip().upper()
    if wanted not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    doc = _get_laundry(laundry_id)
    slug = doc["laundry_id"]
    now = _now()
    laundries_collection.update_one(
        {"_id": doc["_id"]}, {"$set": {"status": wanted, "updated_at": now}}
    )

    # Membership status is what resource services actually check, so a suspended
    # laundry must also suspend every member's entry — otherwise an existing
    # session keeps working until its token expires.
    for member in users_collection.find({"laundries.id": slug}):
        entries = [
            {**entry, "status": wanted} if entry.get("id") == slug else entry
            for entry in (member.get("laundries") or [])
        ]
        users_collection.update_one(
            {"_id": member["_id"]},
            {"$set": {"laundries": entries, "updated_at": now}},
        )

    doc["status"] = wanted
    doc["updated_at"] = now
    return _serialize(doc)


# ── membership roster ─────────────────────────────────────────────────────────

@router.get("/laundries/{laundry_id}/members")
def list_members(laundry_id: str, _admin: dict = Depends(require_platform_admin)):
    doc = _get_laundry(laundry_id)
    slug = doc["laundry_id"]
    members: List[Dict[str, Any]] = []
    for user in users_collection.find({"laundries.id": slug}):
        for entry in effective_memberships(user):
            if entry["id"] != slug:
                continue
            members.append(
                {
                    "id": str(user["_id"]),
                    "auth_id": user.get("auth_id"),
                    "user_name": user.get("user_name"),
                    "laundry_id": slug,
                    "role": entry.get("role") or str(user.get("role_id") or "").upper(),
                    "status": entry.get("status"),
                    "created_at": user.get("created_at"),
                }
            )
    return members


@router.post("/laundries/{laundry_id}/members", status_code=201)
def add_member(
    laundry_id: str,
    payload: MemberPayload,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_laundry(laundry_id)
    slug = doc["laundry_id"]
    user = users_collection.find_one({"auth_id": payload.auth_id.strip()})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    entries = grant(user, slug, name=doc.get("name"), role=payload.role, status=ACTIVE)
    users_collection.update_one({"_id": user["_id"]}, {"$set": {"laundries": entries}})
    return {
        "id": str(user["_id"]),
        "auth_id": user.get("auth_id"),
        "user_name": user.get("user_name"),
        "laundry_id": slug,
        "role": payload.role or str(user.get("role_id") or "").upper(),
        "status": ACTIVE,
    }


@router.delete("/laundries/{laundry_id}/members/{auth_id}")
def remove_member(
    laundry_id: str,
    auth_id: str,
    _admin: dict = Depends(require_platform_admin),
):
    doc = _get_laundry(laundry_id)
    slug = doc["laundry_id"]
    user = users_collection.find_one({"auth_id": auth_id})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    entries = revoke(user, slug)
    users_collection.update_one({"_id": user["_id"]}, {"$set": {"laundries": entries}})
    return {"message": "Membership revoked", "auth_id": auth_id, "laundry_id": slug}


# ── session hand-off ──────────────────────────────────────────────────────────

@router.post("/laundries/{laundry_id}/enter")
def enter_laundry(laundry_id: str, admin: dict = Depends(require_platform_admin)):
    """Issue a short-lived, audited support session inside one tenant."""
    doc = _get_laundry(laundry_id)
    if doc.get("status") != ACTIVE:
        raise HTTPException(status_code=403, detail="This laundry is not active")

    token_data = {
        "user_id": admin.get("user_id"),
        "auth_id": admin.get("auth_id"),
        "user_name": admin.get("user_name"),
        "role": str(admin.get("role") or "").upper(),
        "status": admin.get("status"),
        "platform_admin": True,
        "support_entry": True,
        "laundry_id": doc["laundry_id"],
        "laundries": [
            {
                "id": doc["laundry_id"],
                "name": doc.get("name") or doc["laundry_id"],
                "role": "SUPPORT",
                "status": ACTIVE,
            }
        ],
    }
    user = users_collection.find_one({"_id": _as_object_id(admin.get("user_id"))})
    return {
        "access_token": create_access_token(token_data, expires_in_hours=1),
        "token_type": "bearer",
        "user": _user_response(user) if user else {
            "auth_id": admin.get("auth_id"),
            "user_name": admin.get("user_name"),
            "role_id": str(admin.get("role") or "").upper(),
            "platform_admin": True,
            "laundries": token_data["laundries"],
        },
    }


@router.post("/auth/laundry")
def switch_laundry(
    payload: SwitchPayload,
    current_user: dict = Depends(get_current_user),
):
    """Re-issue this session's token for another laundry the user belongs to."""
    slug = _slug(payload.laundry_id)
    doc = laundries_collection.find_one({"laundry_id": slug})
    if not doc or doc.get("status") != ACTIVE:
        raise HTTPException(status_code=403, detail="This laundry is not active")

    user = users_collection.find_one({"_id": _as_object_id(current_user.get("user_id"))})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    claims = build_claims(user, slug)
    token_data = {
        "user_id": user.get("id") or str(user["_id"]),
        "auth_id": user.get("auth_id"),
        "user_name": user.get("user_name"),
        "role": str(user.get("role_id") or "").upper(),
        "status": user.get("status"),
    }
    token_data.update(claims)
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer",
        "user": _user_response(user),
    }


@router.get("/platform/hierarchy")
def get_platform_hierarchy(
    current_user: dict = Depends(require_platform_admin),
):
    legacy_unstamped = _legacy_unstamped_allowed()
    """Retrieve full platform hierarchy: Platform Admin -> Laundries -> Hotels, Shops, Users, Quotations."""
    laundries_docs = list(laundries_collection.find())
    hotels_docs = list(hotels_collection.find())
    shops_docs = list(shops_collection.find())
    users_docs = list(users_collection.find())
    client_accounts_docs = list(client_accounts_collection.find())

    # Also fetch quotations and their side-car hotel links across known DB names
    quotations_list = []
    link_docs = []
    seen_qids = set()
    seen_link_ids: set[str] = set()
    db_candidates = [
        QUOTATIONS_DB_NAME,
        "quotations_db",
        "quotations",
        "laundry_db",
        _db.name,
    ]
    # Preserve the configured name first, then drop repeats.
    seen_db_names: set[str] = set()
    for db_name in db_candidates:
        if not db_name or db_name in seen_db_names:
            continue
        seen_db_names.add(db_name)
        try:
            database = _db.client[db_name]
        except Exception:
            continue

        # Links are the authoritative contract association. They live beside
        # quotations in the quotation-service database and never rewrite the
        # quotation document.
        try:
            for link in database[QUOTATION_HOTEL_LINKS_COLLECTION].find():
                link_id = str(link.get("_id") or link.get("link_id") or "")
                if link_id and link_id not in seen_link_ids:
                    seen_link_ids.add(link_id)
                    link_docs.append(link)
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)

        try:
            coll = database[QUOTATIONS_COLLECTION]
            for q in coll.find():
                qid = str(q.get("_id"))
                if qid in seen_qids:
                    continue
                seen_qids.add(qid)
                client_name = q.get("client_name")
                quotation_title = q.get("quotation_title")
                if isinstance(client_name, dict) and "ciphertext" in client_name:
                    try:
                        from ..crypto_helper import decrypt_dict
                        dec = decrypt_dict(q, ["client_name", "quotation_title"])
                        client_name = dec.get("client_name")
                        quotation_title = dec.get("quotation_title")
                    except Exception:
                        client_name = "Quotation"
                line_items = q.get("line_items") or []
                quotations_list.append({
                    "id": qid,
                    "client_name": client_name or "Walk In",
                    "quotation_title": quotation_title,
                    "status": q.get("status", "draft"),
                    "tag": q.get("tag", "shop"),
                    "hotel_id": q.get("hotel_id"),
                    "shop_id": q.get("shop_id"),
                    "laundry_id": q.get("laundry_id") or ("lovelaundry" if legacy_unstamped else ""),
                    "items_count": len(line_items) if isinstance(line_items, list) else 0,
                    "created_at": str(q.get("created_at") or ""),
                    "updated_at": str(q.get("updated_at") or ""),
                })
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)

    # Apply link state to the read model. An explicit unlink hides the legacy
    # field even though the stored quotation is never modified.
    link_states: dict[tuple[str, str], str | None] = {}
    for link in link_docs:
        key = (
            str(link.get("laundry_id") or ("lovelaundry" if legacy_unstamped else "")),
            str(link.get("quotation_id") or ""),
        )
        if not key[1]:
            continue
        if str(link.get("status") or "ACTIVE").upper() == "ACTIVE" and link.get("hotel_id"):
            link_states[key] = str(link.get("hotel_id"))
        else:
            link_states.setdefault(key, None)
    for quotation in quotations_list:
        key = (str(quotation.get("laundry_id") or ("lovelaundry" if legacy_unstamped else "")), str(quotation.get("id")))
        if key in link_states:
            quotation["hotel_id"] = link_states[key]

    # Fallback default laundry if collection is empty
    if not laundries_docs:
        laundries_docs = [{
            "_id": "lovelaundry",
            "laundry_id": "lovelaundry",
            "name": "LoveLaundry (Head Office)",
            "status": "ACTIVE",
            "location": "Main Facility",
        }]

    laundries_res = []
    for l_doc in laundries_docs:
        lid = l_doc.get("laundry_id") or ("lovelaundry" if legacy_unstamped else "")

        # Hotels under this laundry
        laundry_hotels = []
        for h in hotels_docs:
            assoc = h.get("associated_laundry_id") or ("lovelaundry" if legacy_unstamped else "")
            if assoc == lid or (legacy_unstamped and lid == "lovelaundry" and not h.get("associated_laundry_id")):
                hid = h.get("hotel_id")
                h_users = [
                    {
                        "auth_id": ca.get("auth_id"),
                        "user_name": ca.get("user_name") or ca.get("client_name"),
                        "role": ca.get("role_id") or ca.get("role") or "HOTEL_MANAGER",
                        "status": ca.get("status", "ACTIVE"),
                    }
                    for ca in client_accounts_docs
                    if _same_entity(ca.get("hotel_id"), hid)
                ]
                h_quotations = [
                    q for q in quotations_list if _same_entity(q.get("hotel_id"), hid)
                ]
                laundry_hotels.append({
                    "id": str(h.get("_id", hid)),
                    "hotel_id": hid,
                    "name": h.get("name"),
                    "hotel_code": h.get("hotel_code"),
                    "status": h.get("status", "ACTIVE"),
                    "location": h.get("location"),
                    "address": h.get("address"),
                    "contact_number": h.get("contact_number"),
                    "email": h.get("email"),
                    "icon": h.get("icon") or "🏨",
                    "subscription_plan": h.get("subscription_plan"),
                    "assigned_users": h_users,
                    "linked_quotations": h_quotations,
                    "stats": {
                        "quotations_count": len(h_quotations),
                        "users_count": len(h_users),
                    },
                })

        # Shops under this laundry
        laundry_shops = []
        for s in shops_docs:
            assoc = s.get("associated_laundry_id") or ("lovelaundry" if legacy_unstamped else "")
            if assoc == lid or (legacy_unstamped and lid == "lovelaundry" and not s.get("associated_laundry_id")):
                sid = s.get("shop_id")
                s_users = [
                    {
                        "auth_id": ca.get("auth_id"),
                        "user_name": ca.get("user_name") or ca.get("client_name"),
                        "role": ca.get("role_id") or ca.get("role") or "SHOP_STAFF",
                        "status": ca.get("status", "ACTIVE"),
                    }
                    for ca in client_accounts_docs
                    if _same_entity(ca.get("shop_id"), sid)
                ]
                laundry_shops.append({
                    "id": str(s.get("_id", sid)),
                    "shop_id": sid,
                    "name": s.get("name"),
                    "shop_code": s.get("shop_code"),
                    "status": s.get("status", "ACTIVE"),
                    "location": s.get("location"),
                    "address": s.get("address"),
                    "contact_number": s.get("contact_number"),
                    "email": s.get("email"),
                    "icon": s.get("icon") or "🏪",
                    "assigned_users": s_users,
                    "stats": {
                        "users_count": len(s_users),
                    },
                })

        # Assigned internal users under this laundry
        laundry_users = []
        for u in users_docs:
            mems = effective_memberships(u)
            belongs = any(m.get("id") == lid for m in mems) if mems else (legacy_unstamped and lid == "lovelaundry")
            if belongs:
                laundry_users.append({
                    "id": str(u.get("_id")),
                    "auth_id": u.get("auth_id"),
                    "user_name": u.get("user_name"),
                    "email": u.get("email") if isinstance(u.get("email"), str) else u.get("auth_id"),
                    "role_id": str(u.get("role_id") or "").upper(),
                    "status": u.get("status", "ACTIVE"),
                    "designation": u.get("designation"),
                })

        # Quotations under this laundry
        laundry_quotations = [
            q for q in quotations_list if q.get("laundry_id") == lid or (legacy_unstamped and lid == "lovelaundry" and not q.get("laundry_id"))
        ]
        linked_q = [q for q in laundry_quotations if q.get("hotel_id")]
        unlinked_q = [q for q in laundry_quotations if not q.get("hotel_id")]

        laundries_res.append({
            "id": str(l_doc.get("_id", lid)),
            "laundry_id": lid,
            "name": l_doc.get("name"),
            "br_number": l_doc.get("br_number"),
            "location": l_doc.get("location"),
            "address": l_doc.get("address"),
            "contact_number": l_doc.get("contact_number"),
            "email": l_doc.get("email"),
            "status": l_doc.get("status", "ACTIVE"),
            "icon": l_doc.get("icon") or "🏭",
            "logo_url": l_doc.get("logo_url"),
            "subscription_plan": l_doc.get("subscription_plan"),
            "plan_limits": l_doc.get("plan_limits"),
            "hotels": laundry_hotels,
            "shops": laundry_shops,
            "assigned_users": laundry_users,
            "quotations": laundry_quotations,
            "stats": {
                "hotels_count": len(laundry_hotels),
                "shops_count": len(laundry_shops),
                "users_count": len(laundry_users),
                "quotations_count": len(laundry_quotations),
                "linked_quotations_count": len(linked_q),
                "unlinked_quotations_count": len(unlinked_q),
            },
        })

    all_unlinked = [q for q in quotations_list if not q.get("hotel_id")]
    total_hotels = sum(len(l["hotels"]) for l in laundries_res)
    total_shops = sum(len(l["shops"]) for l in laundries_res)
    total_laundry_users = sum(len(l["assigned_users"]) for l in laundries_res)
    total_quotes = len(quotations_list)
    linked_quotes = len([q for q in quotations_list if q.get("hotel_id")])

    return {
        "platform_admin": {
            "auth_id": current_user.get("auth_id"),
            "user_name": current_user.get("user_name") or current_user.get("sub"),
            "role": "PLATFORM_ADMIN",
            "status": "ACTIVE",
        },
        "stats": {
            "total_laundries": len(laundries_res),
            "active_laundries": len([l for l in laundries_res if l["status"] == "ACTIVE"]),
            "total_hotels": total_hotels,
            "total_shops": total_shops,
            "total_users": total_laundry_users,
            "total_quotations": total_quotes,
            "linked_quotations": linked_quotes,
            "unlinked_quotations": len(all_unlinked),
        },
        "laundries": laundries_res,
        "unlinked_quotations": all_unlinked,
    }


def _as_object_id(value: Union[str, None]):
    from bson import ObjectId

    try:
        return ObjectId(str(value))
    except Exception:
        return value
