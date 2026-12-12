"""Shared helpers, constants and router(s) for `main`.

Split from `main.py`; feature modules import from here and
`main.py` re-exports attributes via ``__getattr__``.
"""
import bcrypt
from ..auth_helper import DISABLED_STATUSES, is_platform_admin
from ..config import DB_TYPE, DatabaseType
from ..entity_memberships import effective_entity_memberships
from ..memberships import ACTIVE, effective_memberships, normalize_laundry_id
from ..repository import UserRepository
from ..schemas import UserCreate
from ..tenancy import resolve_laundry_id
from fastapi import HTTPException
from typing import Union

# Sign-in status gate. The authoritative blocklist lives in auth_helper.py
# (DISABLED_STATUSES) and is enforced on every authenticated request; it is
# reused here so login and token verification cannot drift apart.

# A valid bcrypt hash of a random value. Verifying against it keeps the
# response time for an unknown username indistinguishable from a wrong
# password, so the endpoint cannot be used to enumerate accounts.
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(b"timing-equalizer", bcrypt.gensalt()).decode("utf-8")

def _is_blocked(user: dict) -> bool:
    return str(user.get("status") or "unset").strip().lower() in DISABLED_STATUSES

# ── User routes (admin only) ─────────────────────────────────────────────────────
# IMPORTANT: Static paths MUST come before wildcard {user_id} paths.

def _scoped_user_directory(current_user: dict, repo: UserRepository) -> list:
    """Every user the caller may see; platform admins see the whole directory."""
    users = repo.get_all()
    if is_platform_admin(current_user):
        return users
    field, scope = _caller_scope(current_user)
    return [user for user in users if _has_active_membership(user, field, scope)]

def _coerce_user_id(user_id: Union[int, str]) -> Union[int, str]:
    return str(user_id) if DB_TYPE == DatabaseType.MONGODB else int(user_id)

def _load_user(repo: UserRepository, user_id: Union[int, str]) -> dict:
    user = repo.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user

def _check_admin_target(repo: UserRepository, user_id: Union[int, str], current_user: dict, allow_self: bool = False) -> dict:
    resolved_id = _coerce_user_id(user_id)
    target_user = _load_user(repo, resolved_id)
    target_role = str(target_user.get("role_id") or "").upper()
    is_target_admin = (
        target_role in {"ADMIN", "LAUNDRY_ADMIN", "PLATFORM_ADMIN", "HOTEL_ADMIN", "SHOP_ADMIN"}
        or bool(target_user.get("platform_admin"))
    )
    if not is_platform_admin(current_user) and is_target_admin:
        if not (allow_self and str(current_user.get("user_id")) == str(resolved_id)):
            raise HTTPException(
                status_code=403,
                detail="Only platform administrators can modify administrator accounts",
            )
    return target_user

def _has_active_membership(user: dict, field: str, scope: str) -> bool:
    """True when ``user`` has an ACTIVE membership for ``scope`` in ``field``."""
    if not scope:
        return False
    if field == "laundries":
        # Legacy accounts have no stored membership; effective_memberships()
        # supplies the historical one, as it does at login.
        entries = effective_memberships(user)
    else:
        entries = effective_entity_memberships(user, field)
    return any(
        str(entry.get("id") or "").strip().lower() == str(scope).strip().lower()
        and str(entry.get("status") or "").strip().upper() == ACTIVE
        for entry in entries
        if isinstance(entry, dict)
    )

def _caller_scope(current_user: dict) -> tuple[str, str]:
    """Return the membership field and id the caller is operating in."""
    role = str(current_user.get("role") or "").strip().upper()
    for role_name, field, claim in (
        ("HOTEL_ADMIN", "hotels", "hotel_id"),
        ("SHOP_ADMIN", "shops", "shop_id"),
    ):
        entity_id = current_user.get(claim)
        if role == role_name and entity_id and _has_active_membership(current_user, field, entity_id):
            return field, entity_id
    # ADMIN (and any other staff role) is scoped to its active laundry. This
    # also validates that the caller's own membership is still ACTIVE.
    return "laundries", resolve_laundry_id(current_user)

def _require_user_scope(current_user: dict, target_user: dict, allow_self: bool = False) -> None:
    """Fail closed when a non-platform admin reaches outside its own tenant.

    Platform administrators (including audited support-entry sessions) may
    reach any account. Everyone else may touch only accounts holding an ACTIVE
    membership in the same laundry — or the same hotel/shop for entity admins —
    plus their own account where the caller explicitly allows it.
    """
    if is_platform_admin(current_user) or current_user.get("support_entry"):
        return
    if allow_self and str(current_user.get("user_id")) == str(target_user.get("id")):
        return
    field, scope = _caller_scope(current_user)
    if not _has_active_membership(target_user, field, scope):
        raise HTTPException(
            status_code=403,
            detail="You can only access users in your active tenant",
        )

def _assert_own_scope_targets(current_user: dict, payload: UserCreate) -> None:
    """Reject membership grants into a tenant the caller is not active in."""
    if is_platform_admin(current_user):
        return
    if payload.laundry_id and normalize_laundry_id(payload.laundry_id) != resolve_laundry_id(current_user):
        raise HTTPException(
            status_code=403,
            detail="You can only add users to your active laundry",
        )
    for field, claim, label in (
        ("hotels", "hotel_id", "hotel"),
        ("shops", "shop_id", "shop"),
    ):
        supplied = getattr(payload, claim)
        if not supplied:
            continue
        slug = normalize_laundry_id(supplied)
        allowed = {
            str(entry.get("id"))
            for entry in effective_entity_memberships(current_user, field)
            if str(entry.get("status") or "").upper() == ACTIVE
        }
        if slug not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"You can only add users to your active {label}",
            )

def _persist_memberships(repo: UserRepository, user_id: Union[int, str], entries: list) -> list:
    if repo.update(user_id, {"laundries": entries}) is None:
        raise HTTPException(status_code=404, detail="User not found")
    return entries

def _membership_admin_scope(current_user: dict) -> str | None:
    """Return the laundry scope for tenant admins and support-entry sessions."""
    if current_user.get("support_entry"):
        return resolve_laundry_id(current_user)
    role = str(current_user.get("role") or "").upper()
    if current_user.get("platform_admin") or role == "PLATFORM_ADMIN":
        return None
    return resolve_laundry_id(current_user)

def _require_membership_scope(scope: str | None, laundry_id: str) -> None:
    if scope is not None and laundry_id != scope:
        raise HTTPException(
            status_code=403,
            detail="You can only manage memberships in your active laundry",
        )

def _persist_entity_memberships(repo: UserRepository, user_id: Union[int, str], entity_type: str, entries: list) -> list:
    update_data = {entity_type: entries}
    if repo.update(user_id, update_data) is None:
        raise HTTPException(status_code=404, detail="User not found")
    return entries

