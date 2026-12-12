"""user accounts.py.

Split from `main.py`; shares router(s) from
`account_common`.
"""
import base64
from ..auth_helper import DISABLED_STATUSES, create_access_token, get_current_user, is_platform_admin, require_role
from ..config import DB_TYPE, DatabaseType
from ..entity_memberships import build_entity_claims, grant_entity_membership, normalize_entity_id, normalize_entity_role, revoke_entity_membership
from ..memberships import ACTIVE, VALID_STATUSES, build_claims, effective_memberships, grant, normalize_laundry_id, revoke, stored_memberships
from ..repository import UserRepository
from ..repository_factory import get_repository
from ..schemas import UserCreate, UserPasswordUpdate, UserResponse, UserStatusUpdate, UserUpdate
from ..tenancy import resolve_laundry_id
from fastapi import Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from typing import Union
from .account_common import _assert_own_scope_targets, _check_admin_target, _coerce_user_id, _load_user, _membership_admin_scope, _persist_entity_memberships, _persist_memberships, _require_membership_scope, _require_user_scope, _scoped_user_directory
from fastapi import APIRouter

router = APIRouter()
import logging
logger = logging.getLogger(__name__)

@router.get("/users", response_model=list[UserResponse], dependencies=[Depends(require_role(["ADMIN"]))])
def get_all_users(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    return _scoped_user_directory(current_user, repo)

@router.get("/users/count", dependencies=[Depends(require_role(["ADMIN"]))])
def count_users(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    return {"count": len(_scoped_user_directory(current_user, repo))}

@router.get("/users/auth/{auth_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
def get_user_by_auth_id(
    auth_id: str,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    user = repo.get_by_auth_id(auth_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _require_user_scope(current_user, user)
    return user

@router.get("/users/email/{email}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
def get_user_by_email(
    email: str,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    user = repo.get_by_email(email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _require_user_scope(current_user, user)
    return user

@router.get("/users/employee/{employee_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
def get_user_by_employee_id(
    employee_id: str,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    user = repo.get_by_employee_id(employee_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _require_user_scope(current_user, user)
    return user

@router.get("/users/{user_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
def get_user(
    user_id: Union[int, str],
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    if DB_TYPE == DatabaseType.MONGODB:
        user = repo.get_by_id(str(user_id))
    else:
        user = repo.get_by_id(int(user_id))

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _require_user_scope(current_user, user)
    return user

@router.post("/users", response_model=UserResponse, status_code=201, dependencies=[Depends(require_role(["ADMIN"]))])
def create_user(
    payload: UserCreate,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    role = str(payload.role_id or "").strip().upper()
    if role in {"ADMIN", "LAUNDRY_ADMIN", "PLATFORM_ADMIN", "HOTEL_ADMIN", "SHOP_ADMIN"}:
        if not is_platform_admin(current_user):
            if role == "HOTEL_ADMIN":
                msg = "Only platform administrators can create hotel administrators"
            elif role == "SHOP_ADMIN":
                msg = "Only platform administrators can create shop administrators"
            else:
                msg = "Only platform administrators can create laundry administrators"
            raise HTTPException(
                status_code=403,
                detail=msg,
            )

    # The caller's tenant comes from the verified, freshly rebuilt claims —
    # never from the request body. Without this check a tenant admin could
    # create staff in another tenant by supplying its laundry/hotel/shop id.
    _assert_own_scope_targets(current_user, payload)

    if repo.exists_by_auth_id(payload.auth_id):
        raise HTTPException(status_code=400, detail="Auth ID already exists")

    if payload.email and repo.exists_by_email(payload.email):
        raise HTTPException(status_code=400, detail="Email already exists")

    if payload.employee_id and repo.exists_by_employee_id(payload.employee_id):
        raise HTTPException(status_code=400, detail="Employee ID already exists")

    user_dict = payload.model_dump()
    if role == "PLATFORM_ADMIN":
        user_dict["platform_admin"] = True

    created = repo.create(user_dict)

    # If laundry_id is specified or caller has an active laundry, grant membership
    laundry_target = payload.laundry_id
    if not laundry_target and not is_platform_admin(current_user):
        try:
            laundry_target = resolve_laundry_id(current_user)
        except Exception:
            logger.warning("non-fatal error suppressed", exc_info=True)

    if laundry_target and role != "PLATFORM_ADMIN":
        slug = normalize_laundry_id(laundry_target)
        try:
            from ..database.main_db import laundries_collection
            found = laundries_collection.find_one({"laundry_id": slug})
            l_name = (found or {}).get("name") or slug
        except Exception:
            l_name = slug
        entries = grant(
            created,
            slug,
            name=l_name,
            role=role,
            status=ACTIVE,
        )
        repo.update(created["id"], {"laundries": entries})
        created["laundries"] = entries

    # If hotel_id is specified, grant hotel membership
    hotel_target = payload.hotel_id
    if hotel_target and role != "PLATFORM_ADMIN":
        h_slug = normalize_laundry_id(hotel_target)
        try:
            from ..database.main_db import hotels_collection
            found = hotels_collection.find_one({"hotel_id": h_slug})
            h_name = (found or {}).get("name") or h_slug
        except Exception:
            h_name = h_slug
        hotel_entry = {
            "id": h_slug,
            "name": h_name,
            "role": normalize_entity_role(role or "HOTEL_ADMIN", "hotels"),
            "status": ACTIVE,
        }
        existing_hotels = created.get("hotels") or []
        existing_hotels = [e for e in existing_hotels if e.get("id") != h_slug] + [hotel_entry]
        repo.update(created["id"], {"hotels": existing_hotels})
        created["hotels"] = existing_hotels

    # If shop_id is specified, grant shop membership
    shop_target = payload.shop_id
    if shop_target and role != "PLATFORM_ADMIN":
        s_slug = normalize_laundry_id(shop_target)
        try:
            from ..database.main_db import shops_collection
            found = shops_collection.find_one({"shop_id": s_slug})
            s_name = (found or {}).get("name") or s_slug
        except Exception:
            s_name = s_slug
        shop_entry = {
            "id": s_slug,
            "name": s_name,
            "role": normalize_entity_role(role or "SHOP_ADMIN", "shops"),
            "status": ACTIVE,
        }
        existing_shops = created.get("shops") or []
        existing_shops = [e for e in existing_shops if e.get("id") != s_slug] + [shop_entry]
        repo.update(created["id"], {"shops": existing_shops})
        created["shops"] = existing_shops

    return created

@router.put("/users/{user_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
def update_user(
    user_id: Union[int, str],
    payload: UserUpdate,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    resolved_user_id = _coerce_user_id(user_id)
    target_user = _check_admin_target(repo, resolved_user_id, current_user)
    _require_user_scope(current_user, target_user)

    if not is_platform_admin(current_user):
        if payload.role_id and str(payload.role_id).strip().upper() in {"ADMIN", "LAUNDRY_ADMIN", "PLATFORM_ADMIN", "HOTEL_ADMIN", "SHOP_ADMIN"}:
            raise HTTPException(
                status_code=403,
                detail="Only platform administrators can promote users to administrator",
            )

    update_dict = payload.model_dump(exclude_unset=True)
    if payload.role_id and str(payload.role_id).strip().upper() == "PLATFORM_ADMIN":
        update_dict["platform_admin"] = True

    user = repo.update(resolved_user_id, update_dict)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user

@router.patch("/users/{user_id}/profile", response_model=UserResponse)
async def update_profile(
    user_id: Union[int, str],
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
    user_name: str | None = Form(None),
    bio_data: str | None = Form(None),
    email: str | None = Form(None),
    mobile_number: str | None = Form(None),
    user_dp: str | None = Form(None),
    avatar: UploadFile | None = File(None),
):
    if DB_TYPE == DatabaseType.MONGODB:
        resolved_user_id = str(user_id)
    else:
        resolved_user_id = int(user_id)

    # Only the account owner or an administrator may update this profile.
    # Entity admins are included so their (hotel/shop) scope can be enforced
    # by _require_user_scope below instead of a blanket role check.
    token_uid = str(current_user.get("user_id"))
    is_owner = token_uid == str(user_id)
    caller_role = str(current_user.get("role") or "").strip().upper()
    is_admin_editor = is_platform_admin(current_user) or caller_role in {
        "ADMIN",
        "LAUNDRY_ADMIN",
        "HOTEL_ADMIN",
        "SHOP_ADMIN",
    }
    if not (is_owner or is_admin_editor):
        raise HTTPException(status_code=403, detail="Not authorized to update this profile")

    user = repo.get_by_id(resolved_user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not is_owner:
        # Only the account owner or an ADMIN may update this profile, and an
        # ADMIN may only reach accounts inside its own active tenant.
        _require_user_scope(current_user, user)

    update_data = {}

    if user_name is not None and user_name.strip():
        update_data["user_name"] = user_name.strip()
    if bio_data is not None:
        update_data["bio_data"] = bio_data
    if email is not None:
        email_value = email.strip() or None
        if email_value and email_value.lower() != (user.get("email") or "").lower():
            if repo.exists_by_email(email_value):
                raise HTTPException(status_code=400, detail="Email already exists")
        update_data["email"] = email_value
    if mobile_number is not None:
        update_data["mobile_number"] = mobile_number.strip() or None
    if user_dp is not None:
        update_data["user_dp"] = user_dp

    if avatar is not None and avatar.filename:
        content = await avatar.read()
        if len(content) > 5 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Image too large (max 5MB)")
        if not (avatar.content_type or "").startswith("image/"):
            raise HTTPException(status_code=400, detail="Please select an image file")
        avatar_b64 = base64.b64encode(content).decode("utf-8")
        update_data["user_dp"] = f"data:{avatar.content_type};base64,{avatar_b64}"

    if not update_data:
        raise HTTPException(status_code=400, detail="No profile fields to update")

    updated_user = repo.update(resolved_user_id, update_data)
    if not updated_user:
        raise HTTPException(status_code=404, detail="User not found")

    return updated_user

@router.patch("/users/{user_id}/password", dependencies=[Depends(require_role(["ADMIN"]))])
def update_password(
    user_id: Union[int, str],
    payload: UserPasswordUpdate,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    resolved_id = _coerce_user_id(user_id)
    target_user = _check_admin_target(repo, resolved_id, current_user, allow_self=True)
    _require_user_scope(current_user, target_user, allow_self=True)
    if not repo.update_password(resolved_id, payload.password):
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "Password updated successfully"}

@router.patch("/users/{user_id}/status", dependencies=[Depends(require_role(["ADMIN"]))])
def update_status(
    user_id: Union[int, str],
    payload: UserStatusUpdate,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    resolved_id = _coerce_user_id(user_id)
    target_user = _check_admin_target(repo, resolved_id, current_user)
    _require_user_scope(current_user, target_user)
    if not repo.update_status(resolved_id, payload.status):
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "Status updated successfully"}

@router.delete("/users/{user_id}", dependencies=[Depends(require_role(["ADMIN"]))])
def delete_user(
    user_id: Union[int, str],
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    resolved_id = _coerce_user_id(user_id)
    target_user = _check_admin_target(repo, resolved_id, current_user)
    _require_user_scope(current_user, target_user)
    if not repo.delete(resolved_id):
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "User deleted successfully"}

class LaundryGrantPayload(BaseModel):
    laundry_id: str = Field(min_length=1, max_length=32)
    name: str | None = Field(default=None, max_length=120)
    role: str | None = Field(default=None, max_length=32)
    status: str = ACTIVE

class LaundryStatusPayload(BaseModel):
    status: str

class SwitchLaundryPayload(BaseModel):
    laundry_id: str = Field(min_length=1, max_length=32)

class SwitchLaundryResponse(BaseModel):
    """Token plus the claims it carries — never a user document."""

    access_token: str
    token_type: str = "bearer"
    laundry_id: str
    laundries: list[dict]

@router.get("/users/{user_id}/laundries")
def list_memberships(
    user_id: Union[int, str],
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    scope = _membership_admin_scope(current_user)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = effective_memberships(user)
    visible_entries = entries if scope is None else [
        entry for entry in entries if entry["id"] == scope
    ]
    stored_ids = {entry["id"] for entry in stored_memberships(user)}
    return {
        "user_id": str(user.get("id")),
        "laundries": visible_entries,
        "stored": any(entry["id"] in stored_ids for entry in visible_entries),
    }

@router.post("/users/{user_id}/laundries", status_code=201)
def grant_membership(
    user_id: Union[int, str],
    payload: LaundryGrantPayload,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or ACTIVE).strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    grant_role = str(payload.role or "").strip().upper()
    if grant_role in {"ADMIN", "LAUNDRY_ADMIN", "PLATFORM_ADMIN"} and not is_platform_admin(current_user):
        raise HTTPException(
            status_code=403,
            detail="Only platform administrators can grant admin memberships",
        )

    slug = normalize_laundry_id(payload.laundry_id)
    _require_membership_scope(_membership_admin_scope(current_user), slug)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = grant(
        user,
        slug,
        name=payload.name,
        role=payload.role,
        status=status,
    )
    return {"laundries": _persist_memberships(repo, _coerce_user_id(user_id), entries)}

@router.patch("/users/{user_id}/laundries/{laundry_id}")
def set_membership_status(
    user_id: Union[int, str],
    laundry_id: str,
    payload: LaundryStatusPayload,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or "").strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")
    slug = normalize_laundry_id(laundry_id)
    _require_membership_scope(_membership_admin_scope(current_user), slug)
    user = _load_user(repo, _coerce_user_id(user_id))
    if not any(entry["id"] == slug for entry in effective_memberships(user)):
        raise HTTPException(status_code=404, detail="Membership not found")
    entries = grant(user, slug, status=status)
    return {"laundries": _persist_memberships(repo, _coerce_user_id(user_id), entries)}

@router.delete("/users/{user_id}/laundries/{laundry_id}")
def revoke_membership(
    user_id: Union[int, str],
    laundry_id: str,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    slug = normalize_laundry_id(laundry_id)
    _require_membership_scope(_membership_admin_scope(current_user), slug)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = revoke(user, slug)
    _persist_memberships(repo, _coerce_user_id(user_id), entries)
    return {"message": "Membership revoked", "laundries": entries}

# ── Hotel memberships ────────────────────────────────────────────────────────────

class HotelGrantPayload(BaseModel):
    hotel_id: str = Field(min_length=1, max_length=32)
    name: str | None = Field(default=None, max_length=120)
    role: str | None = Field(default=None, max_length=32)
    status: str = ACTIVE

class HotelStatusPayload(BaseModel):
    status: str

class SwitchHotelPayload(BaseModel):
    hotel_id: str = Field(min_length=1, max_length=32)

class SwitchHotelResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    hotel_id: str
    hotels: list[dict]

@router.get("/users/{user_id}/hotels")
def list_hotel_memberships(
    user_id: Union[int, str],
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    from ..entity_memberships import effective_entity_memberships, stored_entity_memberships
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = effective_entity_memberships(user, "hotels")
    stored_ids = {entry["id"] for entry in stored_entity_memberships(user, "hotels")}
    return {
        "user_id": str(user.get("id")),
        "hotels": entries,
        "stored": any(entry["id"] in stored_ids for entry in entries),
    }

@router.post("/users/{user_id}/hotels", status_code=201)
def grant_hotel_membership(
    user_id: Union[int, str],
    payload: HotelGrantPayload,
    current_user: dict = Depends(require_role(["ADMIN", "HOTEL_ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or ACTIVE).strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    caller_role = str(current_user.get("role") or "").upper()
    grant_role = normalize_entity_role(payload.role or "HOTEL_MANAGER", "hotels")

    # HOTEL_ADMIN can only grant non-admin roles within their own hotel
    if caller_role == "HOTEL_ADMIN":
        caller_hotels = {
            entry.get("id") for entry in (current_user.get("hotels") or [])
            if entry.get("status", "").upper() == "ACTIVE"
        }
        target_slug = str(payload.hotel_id or "").strip().lower()
        if target_slug not in caller_hotels:
            raise HTTPException(
                status_code=403,
                detail="Hotel admins can only manage their own hotel",
            )
        if grant_role in {"HOTEL_ADMIN"}:
            raise HTTPException(
                status_code=403,
                detail="Only platform administrators can grant hotel admin memberships",
            )
    elif grant_role in {"HOTEL_ADMIN"} and not is_platform_admin(current_user):
        raise HTTPException(
            status_code=403,
            detail="Only platform administrators can grant hotel admin memberships",
        )

    slug = normalize_entity_id(payload.hotel_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = grant_entity_membership(
        user, slug, "hotels", name=payload.name, role=grant_role, status=status
    )
    return {"hotels": _persist_entity_memberships(repo, _coerce_user_id(user_id), "hotels", entries)}

@router.patch("/users/{user_id}/hotels/{hotel_id}")
def set_hotel_membership_status(
    user_id: Union[int, str],
    hotel_id: str,
    payload: HotelStatusPayload,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or "").strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")
    slug = normalize_entity_id(hotel_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = grant_entity_membership(user, slug, "hotels", status=status)
    return {"hotels": _persist_entity_memberships(repo, _coerce_user_id(user_id), "hotels", entries)}

@router.delete("/users/{user_id}/hotels/{hotel_id}")
def revoke_hotel_membership(
    user_id: Union[int, str],
    hotel_id: str,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    slug = normalize_entity_id(hotel_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = revoke_entity_membership(user, slug, "hotels")
    _persist_entity_memberships(repo, _coerce_user_id(user_id), "hotels", entries)
    return {"message": "Hotel membership revoked", "hotels": entries}

@router.post("/auth/switch-hotel", response_model=SwitchHotelResponse)
def switch_hotel(
    payload: SwitchHotelPayload,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    """Re-issue this session's token for another hotel the user belongs to."""
    user = _load_user(repo, current_user.get("user_id"))
    if str(user.get("status") or "unset").strip().lower() in DISABLED_STATUSES:
        raise HTTPException(status_code=403, detail="This account is inactive")
    claims = build_entity_claims(user, "hotels", payload.hotel_id)
    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": str(user["role_id"]).upper(),
        "status": user.get("status"),
        **claims,
    }
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer",
        "hotel_id": claims["hotel_id"],
        "hotels": claims["hotels"],
    }

# ── Shop memberships ─────────────────────────────────────────────────────────────

class ShopGrantPayload(BaseModel):
    shop_id: str = Field(min_length=1, max_length=32)
    name: str | None = Field(default=None, max_length=120)
    role: str | None = Field(default=None, max_length=32)
    status: str = ACTIVE

class ShopStatusPayload(BaseModel):
    status: str

class SwitchShopPayload(BaseModel):
    shop_id: str = Field(min_length=1, max_length=32)

class SwitchShopResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    shop_id: str
    shops: list[dict]

@router.get("/users/{user_id}/shops")
def list_shop_memberships(
    user_id: Union[int, str],
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    from ..entity_memberships import effective_entity_memberships, stored_entity_memberships
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = effective_entity_memberships(user, "shops")
    stored_ids = {entry["id"] for entry in stored_entity_memberships(user, "shops")}
    return {
        "user_id": str(user.get("id")),
        "shops": entries,
        "stored": any(entry["id"] in stored_ids for entry in entries),
    }

@router.post("/users/{user_id}/shops", status_code=201)
def grant_shop_membership(
    user_id: Union[int, str],
    payload: ShopGrantPayload,
    current_user: dict = Depends(require_role(["ADMIN", "SHOP_ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or ACTIVE).strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    caller_role = str(current_user.get("role") or "").upper()
    grant_role = normalize_entity_role(payload.role or "SHOP_STAFF", "shops")

    # SHOP_ADMIN can only grant non-admin roles within their own shop
    if caller_role == "SHOP_ADMIN":
        caller_shops = {
            entry.get("id") for entry in (current_user.get("shops") or [])
            if entry.get("status", "").upper() == "ACTIVE"
        }
        target_slug = str(payload.shop_id or "").strip().lower()
        if target_slug not in caller_shops:
            raise HTTPException(
                status_code=403,
                detail="Shop admins can only manage their own shop",
            )
        if grant_role in {"SHOP_ADMIN"}:
            raise HTTPException(
                status_code=403,
                detail="Only platform administrators can grant shop admin memberships",
            )
    elif grant_role in {"SHOP_ADMIN"} and not is_platform_admin(current_user):
        raise HTTPException(
            status_code=403,
            detail="Only platform administrators can grant shop admin memberships",
        )

    slug = normalize_entity_id(payload.shop_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = grant_entity_membership(
        user, slug, "shops", name=payload.name, role=grant_role, status=status
    )
    return {"shops": _persist_entity_memberships(repo, _coerce_user_id(user_id), "shops", entries)}

@router.patch("/users/{user_id}/shops/{shop_id}")
def set_shop_membership_status(
    user_id: Union[int, str],
    shop_id: str,
    payload: ShopStatusPayload,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    status = str(payload.status or "").strip().upper()
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")
    slug = normalize_entity_id(shop_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = grant_entity_membership(user, slug, "shops", status=status)
    return {"shops": _persist_entity_memberships(repo, _coerce_user_id(user_id), "shops", entries)}

@router.delete("/users/{user_id}/shops/{shop_id}")
def revoke_shop_membership(
    user_id: Union[int, str],
    shop_id: str,
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    slug = normalize_entity_id(shop_id)
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = revoke_entity_membership(user, slug, "shops")
    _persist_entity_memberships(repo, _coerce_user_id(user_id), "shops", entries)
    return {"message": "Shop membership revoked", "shops": entries}

@router.post("/auth/switch-shop", response_model=SwitchShopResponse)
def switch_shop(
    payload: SwitchShopPayload,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    """Re-issue this session's token for another shop the user belongs to."""
    user = _load_user(repo, current_user.get("user_id"))
    if str(user.get("status") or "unset").strip().lower() in DISABLED_STATUSES:
        raise HTTPException(status_code=403, detail="This account is inactive")
    claims = build_entity_claims(user, "shops", payload.shop_id)
    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": str(user["role_id"]).upper(),
        "status": user.get("status"),
        **claims,
    }
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer",
        "shop_id": claims["shop_id"],
        "shops": claims["shops"],
    }

@router.post("/auth/switch-laundry", response_model=SwitchLaundryResponse)
def switch_laundry(
    payload: SwitchLaundryPayload,
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    """Re-issue this session's token for another laundry the user belongs to."""
    user = _load_user(repo, current_user.get("user_id"))
    if str(user.get("status") or "unset").strip().lower() in DISABLED_STATUSES:
        raise HTTPException(status_code=403, detail="This account is inactive")
    claims = build_claims(user, payload.laundry_id)
    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": str(user["role_id"]).upper(),
        "status": user.get("status"),
        **claims,
        **build_entity_claims(user, "hotels"),
        **build_entity_claims(user, "shops"),
    }
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer",
        "laundry_id": claims["laundry_id"],
        "laundries": claims["laundries"],
    }

