from typing import Union

from fastapi import Depends, FastAPI, HTTPException, UploadFile, File, Form, Request
from fastapi.responses import JSONResponse
from pydantic import AliasChoices, BaseModel, Field
import bcrypt
import base64
from datetime import datetime, timezone

from .config import DB_TYPE, DatabaseType
from .repository import UserRepository
from .repository_factory import close_connections, get_repository
from .auth_helper import (
    DISABLED_STATUSES,
    create_access_token,
    get_current_user,
    is_platform_admin,
    require_platform_admin,
    require_role,
)
from .schemas import (
    AuthResponse,
    UserCreate,
    UserPasswordUpdate,
    UserResponse,
    UserStatusUpdate,
    UserUpdate,
)
from .memberships import (
    ACTIVE,
    VALID_STATUSES,
    build_claims,
    effective_memberships,
    grant,
    normalize_laundry_id,
    revoke,
    stored_memberships,
)
from .entity_memberships import (
    build_entity_claims,
    effective_entity_memberships,
    grant_entity_membership,
    revoke_entity_membership,
    normalize_entity_id,
    normalize_entity_role,
)
from .client_associations import (
    list_associations as list_client_associations,
    switch_to as switch_client_laundry,
)
from .client_accounts import (
    authenticate as authenticate_client,
    build_client_token,
    client_scope_of,
    create_client_account,
    get_client_session,
    list_for_laundry as list_client_accounts,
    normalize_client_type,
    normalize_role,
    public_view as client_public_view,
    set_status as set_client_status,
)
from .database.main_db import ensure_indexes
from .database.connection_manager import close_all
from .security import apply_security, insecure_flags
from .routers.admin_database import router as admin_database_router
from .routers.laundries import router as laundries_router
from .routers.hotels import router as hotels_router
from .routers.shops import router as shops_router
from .services import synchronization_service
from .tenancy import resolve_laundry_id


import logging
import os
import sentry_sdk

# Configure logging first
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Known production frontend origins. Used as a safe default so the API is never
# wide-open ("*") yet never fully locked down (which would break the live app if
# the ALLOWED_ORIGINS env var is not injected by the platform).
DEFAULT_ALLOWED_ORIGINS = [
    "https://lovelaundry-manager.vercel.app",
    "https://system-lovelaundry-lk.vercel.app",
    "https://lovelaundry-shop-app.vercel.app",
    "https://shop.lovelaundry.lk",
    "https://hotel.lovelaundry.lk",
    "https://linen.lovelaundry.lk",
    "https://hotels-manager-amber.vercel.app",
    "https://hotels-manager.vercel.app",
    "https://shops-manager.vercel.app",
    "http://localhost",
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:5174",
    "http://localhost:5175",
    "http://localhost:5176",
    "http://127.0.0.1:5173",
    "http://localhost:8101",
    "http://127.0.0.1:8101",
    "http://localhost:8820",
    "http://127.0.0.1:8820",

    "https://system-lovelaundry-lk.vercel.app",
    "http://localhost:5173",
    "http://localhost:3000",
    "https://lovelaundry-manager.vercel.app",
    "https://lovelaundry-shop-app.vercel.app",
    "https://shop.lovelaundry.lk",
    "https://hotel.lovelaundry.lk",
    "https://linen.lovelaundry.lk",
    "https://hotels-manager-amber.vercel.app",
    "https://hotels-manager.vercel.app",
    "https://shops-manager.vercel.app",
    "http://localhost",
    "http://localhost:5174",
    "http://localhost:5175",
    "http://localhost:5176",
    "http://127.0.0.1:5173",
    "http://localhost:8101",
    "http://127.0.0.1:8101",
    "http://localhost:8820",
    "http://127.0.0.1:8820",
]

# CORS configuration - prefer the platform-provided allowlist; otherwise use the
# known-good production origins. Never fall back to "*".
try:
    ALLOWED_ORIGINS_ENV = os.getenv("ALLOWED_ORIGINS", "")
    # Always keep the known-good production origins in the allowlist, and never
    # accept a literal "*" (Starlette refuses "*" when credentials are enabled).
    # This way a missing or misconfigured ALLOWED_ORIGINS env can never lock out
    # the live frontend.
    configured = [
        o.strip()
        for o in ALLOWED_ORIGINS_ENV.split(",")
        if o.strip() and o.strip() != "*"
    ]
    ALLOWED_ORIGINS = list(dict.fromkeys(configured + list(DEFAULT_ALLOWED_ORIGINS)))
    ALLOW_CREDENTIALS = True

    logger.info(f"CORS configured with origins: {ALLOWED_ORIGINS}, credentials: {ALLOW_CREDENTIALS}")
except Exception as e:
    logger.warning(f"CORS configuration failed, using safe default: {e}")
    ALLOWED_ORIGINS = list(DEFAULT_ALLOWED_ORIGINS)
    ALLOW_CREDENTIALS = True

ON_VERCEL = os.getenv("VERCEL") == "1"

SENTRY_DSN = os.getenv("SENTRY_DSN")
if SENTRY_DSN:
    sentry_sdk.init(
        dsn=SENTRY_DSN,
        traces_sample_rate=0.1,
    )

app = FastAPI(title="User Service", version="1.0.0")


@app.middleware("http")
async def _tenant_context_middleware(request, call_next):
    # Ensure tenant context never leaks across requests (contextvars are task-local,
    # but we reset defensively). Context is set by get_current_user() from JWT claims.
    from .tenancy_context import reset_tenant_context, set_tenant_context
    token = set_tenant_context(None)
    try:
        return await call_next(request)
    finally:
        reset_tenant_context(token)

apply_security(app, rate_limit=300)



@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception", exc_info=exc)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


from .routers.laundries import router as laundries_router  # noqa: E402
from .routers.hotels import router as hotels_router  # noqa: E402
from .routers.shops import router as shops_router  # noqa: E402
app.include_router(laundries_router)

# Platform admin console (Phase 9) - disabled unless ADMIN_CONSOLE_ENABLED=true
try:
    from .admin_console.router import router as admin_console_router
    app.include_router(admin_console_router)
except Exception:
    # Console is optional; never block core service startup.
    pass
app.include_router(hotels_router)
app.include_router(shops_router)
app.include_router(admin_database_router)


@app.on_event("startup")
def startup_event():
    try:
        if DB_TYPE in (DatabaseType.POSTGRESQL, DatabaseType.SQLITE):
            from .database import Base, engine
            if engine:
                Base.metadata.create_all(bind=engine)
        else:
            ensure_indexes()
    except Exception:
        logger.exception("Failed to initialize database schema on startup")

    if not ON_VERCEL:
        try:
            synchronization_service.start_worker()
        except Exception:
            logger.exception("Failed to start sync worker")


@app.on_event("shutdown")
def shutdown_event():
    try:
        synchronization_service.stop_worker()
    except Exception:
        pass
    try:
        close_connections()
    except Exception:
        pass
    try:
        close_all()
    except Exception:
        pass


@app.get("/")
def root():
    return {
        "message": "User Service API",
        "version": "1.0.0",
        "database": DB_TYPE.value,
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "security": {
            "headers": True,
            "rate_limiting": True,
            "insecure_defaults": insecure_flags(),
        },
    }


# ── Auth routes (public) ────────────────────────────────────────────────────────

class LoginPayload(BaseModel):
    # The staff apps send `username`; older integrations send `user_name`.
    # Accept both without changing the canonical field name used downstream.
    username: str = Field(validation_alias=AliasChoices("username", "user_name"))
    password: str
    # Optional: sign straight into a laundry the user is an ACTIVE member of.
    # Omitted -> the single active membership, if there is exactly one.
    laundry_id: str | None = None


# Sign-in status gate. The authoritative blocklist lives in auth_helper.py
# (DISABLED_STATUSES) and is enforced on every authenticated request; it is
# reused here so login and token verification cannot drift apart.

# A valid bcrypt hash of a random value. Verifying against it keeps the
# response time for an unknown username indistinguishable from a wrong
# password, so the endpoint cannot be used to enumerate accounts.
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(b"timing-equalizer", bcrypt.gensalt()).decode("utf-8")


def _is_blocked(user: dict) -> bool:
    return str(user.get("status") or "unset").strip().lower() in DISABLED_STATUSES


@app.post("/auth/login")
def login(payload: LoginPayload, repo: UserRepository = Depends(get_repository)):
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
            pass
        raise HTTPException(status_code=400, detail="Invalid username or password")

    pw_bytes = payload.password.encode("utf-8")
    hash_bytes = user["password"].encode("utf-8")

    try:
        if not bcrypt.checkpw(pw_bytes, hash_bytes):
            raise ValueError("Hash mismatch")
    except ValueError:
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

    entity_only_roles = {
        "HOTEL_ADMIN", "HOTEL_MANAGER", "HOTEL_STAFF",
        "SHOP_ADMIN", "SHOP_MANAGER", "SHOP_STAFF",
    }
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


@app.post("/auth/bootstrap", response_model=AuthResponse, status_code=201)
def bootstrap_first_admin(payload: BootstrapPayload, repo: UserRepository = Depends(get_repository)):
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
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer",
        "user": user_response,
    }


@app.get("/auth/status")
def auth_status(current_user: dict = Depends(get_current_user)):
    """Live staff session status.

    The flat claims are kept for the existing admin apps; ``user`` is the
    named envelope the operational clients read. Both point at the same
    authoritative claims, never a second copy.
    """
    return {**current_user, "user": current_user}


# ── User routes (admin only) ─────────────────────────────────────────────────────
# IMPORTANT: Static paths MUST come before wildcard {user_id} paths.

def _scoped_user_directory(current_user: dict, repo: UserRepository) -> list:
    """Every user the caller may see; platform admins see the whole directory."""
    users = repo.get_all()
    if is_platform_admin(current_user):
        return users
    field, scope = _caller_scope(current_user)
    return [user for user in users if _has_active_membership(user, field, scope)]


@app.get("/users", response_model=list[UserResponse], dependencies=[Depends(require_role(["ADMIN"]))])
def get_all_users(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    return _scoped_user_directory(current_user, repo)


@app.get("/users/count", dependencies=[Depends(require_role(["ADMIN"]))])
def count_users(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
):
    return {"count": len(_scoped_user_directory(current_user, repo))}


@app.get("/users/auth/{auth_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.get("/users/email/{email}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.get("/users/employee/{employee_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.get("/users/{user_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.post("/users", response_model=UserResponse, status_code=201, dependencies=[Depends(require_role(["ADMIN"]))])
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
            pass

    if laundry_target and role != "PLATFORM_ADMIN":
        slug = normalize_laundry_id(laundry_target)
        try:
            from .database.main_db import laundries_collection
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
            from .database.main_db import hotels_collection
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
            from .database.main_db import shops_collection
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


@app.put("/users/{user_id}", response_model=UserResponse, dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.patch("/users/{user_id}/profile", response_model=UserResponse)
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


@app.patch("/users/{user_id}/password", dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.patch("/users/{user_id}/status", dependencies=[Depends(require_role(["ADMIN"]))])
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


@app.delete("/users/{user_id}", dependencies=[Depends(require_role(["ADMIN"]))])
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
# ── Laundry memberships ────────────────────────────────────────────────────────
# Accounts predating multi-tenancy have no stored memberships; effective_memberships()
# synthesizes the historical one so they keep working. Only explicit grants persist.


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


# _coerce_user_id and _load_user defined above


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


@app.get("/users/{user_id}/laundries")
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


@app.post("/users/{user_id}/laundries", status_code=201)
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


@app.patch("/users/{user_id}/laundries/{laundry_id}")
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


@app.delete("/users/{user_id}/laundries/{laundry_id}")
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


def _persist_entity_memberships(repo: UserRepository, user_id: Union[int, str], entity_type: str, entries: list) -> list:
    update_data = {entity_type: entries}
    if repo.update(user_id, update_data) is None:
        raise HTTPException(status_code=404, detail="User not found")
    return entries


@app.get("/users/{user_id}/hotels")
def list_hotel_memberships(
    user_id: Union[int, str],
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    from .entity_memberships import effective_entity_memberships, stored_entity_memberships
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = effective_entity_memberships(user, "hotels")
    stored_ids = {entry["id"] for entry in stored_entity_memberships(user, "hotels")}
    return {
        "user_id": str(user.get("id")),
        "hotels": entries,
        "stored": any(entry["id"] in stored_ids for entry in entries),
    }


@app.post("/users/{user_id}/hotels", status_code=201)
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


@app.patch("/users/{user_id}/hotels/{hotel_id}")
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


@app.delete("/users/{user_id}/hotels/{hotel_id}")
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


@app.post("/auth/switch-hotel", response_model=SwitchHotelResponse)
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


@app.get("/users/{user_id}/shops")
def list_shop_memberships(
    user_id: Union[int, str],
    current_user: dict = Depends(require_role(["ADMIN"])),
    repo: UserRepository = Depends(get_repository),
):
    from .entity_memberships import effective_entity_memberships, stored_entity_memberships
    user = _load_user(repo, _coerce_user_id(user_id))
    entries = effective_entity_memberships(user, "shops")
    stored_ids = {entry["id"] for entry in stored_entity_memberships(user, "shops")}
    return {
        "user_id": str(user.get("id")),
        "shops": entries,
        "stored": any(entry["id"] in stored_ids for entry in entries),
    }


@app.post("/users/{user_id}/shops", status_code=201)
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


@app.patch("/users/{user_id}/shops/{shop_id}")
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


@app.delete("/users/{user_id}/shops/{shop_id}")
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


@app.post("/auth/switch-shop", response_model=SwitchShopResponse)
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


@app.post("/auth/switch-laundry", response_model=SwitchLaundryResponse)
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


# ── Hotel client portal auth ────────────────────────────────────────────────────
# A hotel is a customer of a laundry, not a member of its staff, so client
# sessions are issued by their own endpoints and never carry a laundry
# membership claim. See client_accounts.py for why that shape is the isolation
# mechanism: every staff endpoint keeps rejecting these tokens untouched.

class ClientLoginPayload(BaseModel):
    auth_id: str
    password: str
    # Only needed when the same login exists under more than one laundry, or
    # when one login is registered on both sides of the same laundry.
    laundry_id: str | None = None
    client_type: str | None = None


class ClientCreatePayload(BaseModel):
    client_name: str
    auth_id: str
    user_name: str
    password: str
    email: str | None = None
    role: str | None = None
    client_type: str | None = "HOTEL"
    # Entity association. Supply the hotel or shop this login belongs to; the
    # side must match client_type. Omitted, it is resolved from client_name
    # when that laundry has exactly one entity by that name.
    hotel_id: str | None = None
    shop_id: str | None = None
    # Platform admins must name the target laundry; tenant admins default to
    # their active one and cannot reach another tenant.
    laundry_id: str | None = None


class ClientStatusPayload(BaseModel):
    status: str


@app.post("/client/auth/login")
def client_login(payload: ClientLoginPayload):
    """Sign in a hotel user. Same generic error for unknown and wrong password."""
    doc = authenticate_client(
        payload.auth_id, payload.password, payload.laundry_id, payload.client_type
    )
    if not doc:
        raise HTTPException(status_code=400, detail="Invalid username or password")
    return {
        "access_token": build_client_token(doc),
        "token_type": "bearer",
        "client": client_public_view(doc),
    }


@app.get("/client/auth/status")
def client_status(session: dict = Depends(get_client_session)):
    """Live session check for the hotel app; never returns a password hash."""
    scope = client_scope_of(session)
    payload = {
        "auth_id": session.get("auth_id"),
        "user_name": session.get("user_name"),
        "role_id": session.get("role"),
        "status": session.get("status"),
        "laundry_id": scope["laundry_id"],
        "client_name": scope["client_name"],
        "client_type": scope["client_type"],
    }
    # Named envelope for the newer hotel/shop clients; flat fields stay for
    # the already-shipped apps. No identity is taken from the request body.
    return {**payload, "client": payload}


@app.get("/clients", dependencies=[Depends(require_role(["ADMIN"]))])
def list_clients(
    laundry_id: str | None = None,
    client_type: str | None = None,
    current_user: dict = Depends(get_current_user),
):
    scope = _membership_admin_scope(current_user)
    target = laundry_id or scope or resolve_laundry_id(current_user)
    slug = normalize_laundry_id(target)
    _require_membership_scope(scope, slug)
    return {"items": list_client_accounts(slug, client_type)}


@app.post("/clients", status_code=201, dependencies=[Depends(require_role(["ADMIN"]))])
def create_client(
    payload: ClientCreatePayload,
    current_user: dict = Depends(get_current_user),
):
    side = normalize_client_type(payload.client_type or "HOTEL")
    default_role = "HOTEL_MANAGER" if side == "HOTEL" else "SHOP_STAFF"
    target_role = normalize_role(payload.role or default_role, side)

    if target_role in {"HOTEL_ADMIN", "SHOP_ADMIN"}:
        if not is_platform_admin(current_user):
            admin_type = "hotel" if target_role == "HOTEL_ADMIN" else "shop"
            raise HTTPException(
                status_code=403,
                detail=f"Only platform administrators can create {admin_type} administrators",
            )

    scope = _membership_admin_scope(current_user)
    target = payload.laundry_id or scope or resolve_laundry_id(current_user)
    slug = normalize_laundry_id(target)
    _require_membership_scope(scope, slug)
    doc = create_client_account(
        laundry_id=slug,
        client_name=payload.client_name,
        auth_id=payload.auth_id,
        user_name=payload.user_name,
        password=payload.password,
        email=payload.email,
        role=target_role,
        client_type=side,
        hotel_id=payload.hotel_id,
        shop_id=payload.shop_id,
    )
    return client_public_view(doc)


@app.patch("/clients/{client_id}/status", dependencies=[Depends(require_role(["ADMIN"]))])
def update_client_status(
    client_id: str,
    payload: ClientStatusPayload,
    current_user: dict = Depends(get_current_user),
):
    scope = _membership_admin_scope(current_user)
    # Tenant admins may only touch their own clients; set_status is keyed on the
    # account id, so the ownership check happens here.
    if scope is not None:
        owned = [c["id"] for c in list_client_accounts(scope)]
        if client_id not in owned:
            raise HTTPException(status_code=404, detail="Client account not found")
    return set_client_status(client_id, payload.status)


class ClientSwitchPayload(BaseModel):
    laundry_id: str


@app.get("/client/auth/laundries")
def client_laundries(session: dict = Depends(get_client_session)):
    """Every laundry this login may enter on its own side of the business.

    A person registered as a shop under two laundries sees exactly those two.
    The same username registered as a hotel elsewhere is a different account and
    is never listed here.
    """
    scope = client_scope_of(session)
    items = list_client_associations(session.get("auth_id"), scope["client_type"])
    return {
        "current": scope["laundry_id"],
        "client_type": scope["client_type"],
        "count": len(items),
        "items": items,
    }


@app.post("/client/auth/switch")
def client_switch(payload: ClientSwitchPayload, session: dict = Depends(get_client_session)):
    """Re-issue this session for another laundry the same login belongs to.

    The token is replaced, not widened: it still carries exactly one scope, so
    switching can never make two laundries readable at once.
    """
    doc = switch_client_laundry(session, payload.laundry_id)
    return {
        "access_token": build_client_token(doc),
        "token_type": "bearer",
        "client": client_public_view(doc),
    }


@app.post("/auth/refresh")
def refresh_token(
    current_user: dict = Depends(get_current_user),
    repo: UserRepository = Depends(get_repository),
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
    return {"access_token": create_access_token(token_data), "token_type": "bearer"}


@app.post("/client/auth/refresh")
def client_refresh_token(session: dict = Depends(get_client_session)):
    """Re-issue a hotel or shop token, re-reading the account's live state.

    switch_to() already loads the stored account for the session's current
    laundry and refuses a suspended or missing one, so refreshing cannot
    resurrect an account an administrator has just switched off.
    """
    scope = client_scope_of(session)
    doc = switch_client_laundry(session, scope["laundry_id"])
    return {
        "access_token": build_client_token(doc),
        "token_type": "bearer",
        "client": client_public_view(doc),
    }


class ClientStaffCreatePayload(BaseModel):
    auth_id: str
    user_name: str
    password: str
    email: str | None = None
    role: str | None = None


@app.post("/client/staff", status_code=201)
def create_client_staff(
    payload: ClientStaffCreatePayload,
    session: dict = Depends(get_client_session),
):
    """A hotel or shop administrator adds a colleague to their own account.

    The new account is pinned to the administrator's laundry *and* customer
    name, both taken from the token rather than the request body — otherwise an
    administrator could enrol staff into somebody else's hotel. Only the staff
    role of the same side can be granted; creating another administrator is
    reserved for the laundry, so this endpoint cannot escalate privilege.
    """
    scope = client_scope_of(session)
    actor_role = str(session.get("role") or "").upper()
    if actor_role not in {"HOTEL_ADMIN", "SHOP_ADMIN"}:
        raise HTTPException(
            status_code=403,
            detail="Only an account administrator can add staff",
        )

    side = scope["client_type"]
    allowed = {"HOTEL_MANAGER"} if side == "HOTEL" else {"SHOP_STAFF"}
    default_role = "HOTEL_MANAGER" if side == "HOTEL" else "SHOP_STAFF"
    role = str(payload.role or default_role).upper()
    if role not in allowed:
        raise HTTPException(
            status_code=400,
            detail="A %s administrator can add %s accounts only"
            % (side.title(), ", ".join(sorted(allowed))),
        )

    doc = create_client_account(
        laundry_id=scope["laundry_id"],
        client_name=scope["client_name"],
        auth_id=payload.auth_id,
        user_name=payload.user_name,
        password=payload.password,
        email=payload.email,
        role=role,
        client_type=side,
        # Inherited from the administrator's own token, never the request
        # body: staff must land in the same hotel/shop as their admin.
        hotel_id=scope.get("hotel_id"),
        shop_id=scope.get("shop_id"),
    )
    return client_public_view(doc)


@app.get("/client/staff")
def list_client_staff(session: dict = Depends(get_client_session)):
    """Everyone enrolled under the caller's own customer account.

    Grouped by entity id when the caller has one, because two hotels in the same
    laundry may legitimately share a display name — grouping by name would show
    one hotel's staff to the other. Accounts predating entity association fall
    back to the name match.
    """
    scope = client_scope_of(session)
    entity_id = scope.get("hotel_id") or scope.get("shop_id")
    field = "hotel_id" if scope["client_type"] == "HOTEL" else "shop_id"

    items = []
    for account in list_client_accounts(scope["laundry_id"]):
        if str(account.get("client_type", "")).upper() != scope["client_type"]:
            continue
        if entity_id:
            if str(account.get(field) or "") == entity_id:
                items.append(account)
        elif str(account.get("client_name")) == scope["client_name"]:
            items.append(account)
    return {"items": items, "total": len(items), field: entity_id or None}


class RouteAccessUpdate(BaseModel):
    role: str = Field(..., min_length=1, max_length=64)
    disabled_routes: list[str] = Field(default_factory=list)


@app.get("/admin/route-access")
async def admin_get_route_access(current_user: dict = Depends(require_role(["ADMIN", "PLATFORM_ADMIN"]))):
    from .database.main_db import route_access_overrides_collection

    docs = list(route_access_overrides_collection.find({}, {"_id": 0}))
    out = {}
    for d in docs:
        role = str(d.get("role") or "").upper()
        if not role:
            continue
        out[role] = {"disabled_routes": d.get("disabled_routes") or []}
    return {"overrides": out}


@app.put("/admin/route-access")
async def admin_put_route_access(payload: RouteAccessUpdate, current_user: dict = Depends(require_role(["ADMIN", "PLATFORM_ADMIN"]))):
    from .database.main_db import route_access_overrides_collection

    role = str(payload.role or "").strip().upper()
    if not role:
        raise HTTPException(status_code=400, detail="role is required")
    disabled = []
    for p in (payload.disabled_routes or []):
        ps = str(p or "").strip()
        if ps.startswith("/"):
            disabled.append(ps)
    route_access_overrides_collection.update_one(
        {"role": role},
        {
            "$set": {
                "role": role,
                "disabled_routes": disabled,
                "updated_at": datetime.now(timezone.utc),
                "updated_by": current_user.get("user_id"),
            }
        },
        upsert=True,
    )
    return {"role": role, "disabled_routes": disabled}
