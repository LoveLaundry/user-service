"""account auth.py.

Split from `main.py`; shares router(s) from
`account_common`.
"""
import bcrypt
from ..auth_helper import DISABLED_STATUSES, apply_session_cookie, clear_session_cookie, create_access_token, get_current_user
from fastapi import Response
from ..entity_memberships import build_entity_claims, effective_entity_memberships
from ..memberships import build_claims, effective_memberships
from ..repository import UserRepository
from ..repository_factory import get_repository
from ..schemas import AuthResponse
from ..services import login_throttle
from fastapi import Depends, HTTPException, Request
from pydantic import AliasChoices, BaseModel, Field
from .account_common import _DUMMY_PASSWORD_HASH, _coerce_user_id, _is_blocked, _load_user
from fastapi import APIRouter

router = APIRouter()
import logging
logger = logging.getLogger(__name__)

# ── Auth routes (public) ────────────────────────────────────────────────────────

class LoginPayload(BaseModel):
    # The staff apps send `username`; older integrations send `user_name`.
    # Accept both without changing the canonical field name used downstream.
    username: str = Field(validation_alias=AliasChoices("username", "user_name"))
    password: str
    # Optional: sign straight into a laundry the user is an ACTIVE member of.
    # Omitted -> the single active membership, if there is exactly one.
    laundry_id: str | None = None

@router.post("/auth/login")
def login(payload: LoginPayload, repo: UserRepository = Depends(get_repository), request: Request = None, response: Response = None):
    client_ip = (request.client.host if request and request.client else "unknown")
    login_throttle.assert_login_allowed(payload.username, client_ip)
    user = repo.get_by_auth_id(payload.username)
    if not user:
        try:
            user = repo.get_by_email(payload.username)
        except Exception:
            user = None

    if not user or "password" not in user:
        # Still burn a bcrypt verification so timing does not reveal existence.
        try:
            bcrypt.checkpw(payload.password.encode("utf-8"), _DUMMY_PASSWORD_HASH.encode("utf-8"))
        except ValueError:
            logger.debug("non-fatal error suppressed", exc_info=True)
        login_throttle.record_login_failure(payload.username, client_ip)
        raise HTTPException(status_code=400, detail="Invalid username or password")

    pw_bytes = payload.password.encode("utf-8")
    hash_bytes = user["password"].encode("utf-8")

    try:
        if not bcrypt.checkpw(pw_bytes, hash_bytes):
            raise ValueError("Hash mismatch")
    except ValueError:
        login_throttle.record_login_failure(payload.username, client_ip)
        raise HTTPException(status_code=400, detail="Invalid username or password")

    if _is_blocked(user):
        raise HTTPException(
            status_code=403,
            detail="This account is inactive. Contact an administrator.",
        )

    role = str(user["role_id"]).upper()

    # An administrator can disable an account, but the flag was copied into the
    # token and never acted on — a disabled user kept full access until the
    # token expired. `unset` is the column default for accounts that were never
    # given a status, so only an explicit disabled value blocks a sign-in.
    status = str(user.get("status") or "unset").strip().lower()
    if status in DISABLED_STATUSES:
        raise HTTPException(
            status_code=403,
            detail="This account has been deactivated. Contact an administrator.",
        )

    # Platform administrator is an explicit privilege. Do not auto-promote
    # tenant ADMIN accounts; that breaks organisation boundaries.

    is_platform = bool(user.get("platform_admin")) or str(role).upper() == "PLATFORM_ADMIN"
    laundry_claims = build_claims(user, payload.laundry_id)
    hotel_claims = build_entity_claims(user, "hotels")
    shop_claims = build_entity_claims(user, "shops")

    # Workspace boundary: staff login issues a laundry/platform workspace session.
    # Accounts with no ACTIVE laundry membership (and not platform admins) must not
    # enter the laundry staff workspace, including hotel/shop organisation users.
    active_laundry_claims = [
        e for e in (laundry_claims.get("laundries") or [])
        if isinstance(e, dict) and str(e.get("status") or "").upper() == "ACTIVE"
    ]
    if not is_platform and not active_laundry_claims:
        raise HTTPException(
            status_code=403,
            detail="This account has no active laundry workspace assignment. Use the correct organisation workspace or contact an administrator.",
        )

    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": role,
        "status": user["status"],
        "platform_admin": is_platform,
        # Tenant claims every resource service trusts. Built in one place so
        # login, bootstrap and switching cannot drift.
        **laundry_claims,
        **hotel_claims,
        **shop_claims,
    }

    user_response = {k: v for k, v in user.items() if k != "password"}
    user_response["laundries"] = effective_memberships(user)
    user_response["hotels"] = effective_entity_memberships(user, "hotels")
    user_response["shops"] = effective_entity_memberships(user, "shops")
    user_response["role_id"] = role
    user_response["platform_admin"] = bool(user.get("platform_admin")) or str(
        role
    ).upper() == "PLATFORM_ADMIN"

    token = create_access_token(token_data)
    login_throttle.record_login_success(payload.username)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_response,
    }

class BootstrapPayload(BaseModel):
    auth_id: str = Field(min_length=3, max_length=64)
    user_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    email: str | None = None

@router.post("/auth/bootstrap", response_model=AuthResponse, status_code=201)
def bootstrap_first_admin(payload: BootstrapPayload, repo: UserRepository = Depends(get_repository), request: Request = None, response: Response = None):
    """Create the first ADMIN on a fresh database and sign them in.

    Fail-closed: once any user exists the endpoint refuses (403), so it can
    never be used to escalate afterwards. Without this, a fresh database is
    a deadlock — every user route requires ADMIN, so no account could ever
    be created and nobody could log in.
    """
    try:
        existing = repo.count()
    except Exception:
        raise HTTPException(status_code=503, detail="Database is unreachable — try again shortly")
    if existing > 0:
        raise HTTPException(status_code=403, detail="Bootstrap is disabled once users exist")
    if repo.exists_by_auth_id(payload.auth_id):
        raise HTTPException(status_code=400, detail="Auth ID already exists")
    if payload.email and repo.exists_by_email(payload.email):
        raise HTTPException(status_code=400, detail="Email already exists")

    try:
        user = repo.create(
            {
                "auth_id": payload.auth_id.strip(),
                "user_name": payload.user_name.strip(),
                "password": payload.password,
                "email": payload.email.strip() if payload.email else None,
                "role_id": "ADMIN",
                "status": "active",
                # The first account owns the platform: only a platform
                # administrator may register or enter other laundries.
                "platform_admin": True,
            }
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=403, detail="Bootstrap is disabled once users exist")

    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": "ADMIN",
        "status": user.get("status"),
        "platform_admin": True,
        **build_claims(user),
        **build_entity_claims(user, "hotels"),
        **build_entity_claims(user, "shops"),
    }
    user_response = {k: v for k, v in user.items() if k != "password"}
    user_response["role_id"] = "ADMIN"
    user_response["laundries"] = effective_memberships(user)
    user_response["hotels"] = effective_entity_memberships(user, "hotels")
    user_response["shops"] = effective_entity_memberships(user, "shops")
    user_response["platform_admin"] = True
    token = create_access_token(token_data)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_response,
    }

@router.post("/auth/logout")
def logout(response: Response = None):
    """Clear the httpOnly session cookie. Idempotent and unauthenticated —
    signing out must work even when the token already expired."""
    if response is not None:
        clear_session_cookie(response)
    return {"ok": True}


@router.get("/auth/status")
def auth_status(current_user: dict = Depends(get_current_user)):
    """Live staff session status.

    The flat claims are kept for the existing admin apps; ``user`` is the
    named envelope the operational clients read. Both point at the same
    authoritative claims, never a second copy.
    """
    return {**current_user, "user": current_user}

@router.post("/auth/refresh")
def refresh_token(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
    request: Request = None,
    response: Response = None,
):
    """Re-issue a session token without re-entering the password.

    Only the expiry moves. Every claim is rebuilt from the database, so a role
    change, a disabled account or a revoked membership takes effect on refresh
    instead of surviving inside a stale token until it expires.
    """
    user = _load_user(repo, _coerce_user_id(current_user.get("user_id")))
    if not user or _is_blocked(user):
        raise HTTPException(
            status_code=403,
            detail="This account is inactive. Contact an administrator.",
        )

    role = str(user["role_id"]).upper()
    token_data = {
        "user_id": user["id"],
        "auth_id": user["auth_id"],
        "user_name": user["user_name"],
        "role": role,
        "status": user["status"],
        "platform_admin": bool(user.get("platform_admin"))
        or role == "PLATFORM_ADMIN",
        **build_claims(user, current_user.get("laundry_id")),
        **build_entity_claims(user, "hotels", current_user.get("hotel_id")),
        **build_entity_claims(user, "shops", current_user.get("shop_id")),
    }
    token = create_access_token(token_data)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {"access_token": token, "token_type": "bearer"}

