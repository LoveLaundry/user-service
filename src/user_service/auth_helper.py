"""JWT auth helpers for User Service.

The shared token core (secret loading, ``verify_token``, bearer scheme) lives
in ``ll_common.auth``; this module keeps the user-service-specific account
reload, tenant-claim refresh, and role dependencies.
"""
import os

from fastapi import HTTPException, Request, Security, status

from .ll_common import auth as _impl

JWT_SECRET = _impl.JWT_SECRET
JWT_ALGORITHM = _impl.JWT_ALGORITHM
security = _impl.security
verify_token = _impl.verify_token
token_from_request = _impl.token_from_request
token_from_source = _impl.token_from_source
apply_session_cookie = _impl.apply_session_cookie
clear_session_cookie = _impl.clear_session_cookie

# Access tokens are intentionally short-lived. Refresh sessions are opaque,
# server-tracked credentials issued by auth_sessions.py.
ACCESS_TOKEN_TTL_HOURS = float(os.getenv("ACCESS_TOKEN_TTL_HOURS", "0.25"))

# Statuses that block an account. `unset` is the column default and `active` is
# the only enabled value, so this is a blocklist rather than an allowlist: an
# account that was never given a status must keep working.
DISABLED_STATUSES = {"inactive", "disabled", "suspended", "blocked", "deleted"}


def __getattr__(name: str):
    return getattr(_impl, name)


def create_access_token(data: dict, expires_in_hours: float | None = None) -> str:
    """Create a signed JWT token containing user info.

    Callers that need a different lifetime (client sessions, support-entry
    sessions) pass ``expires_in_hours`` explicitly; everyone else gets the
    configured ``ACCESS_TOKEN_TTL_HOURS`` default.
    """
    ttl_hours = ACCESS_TOKEN_TTL_HOURS if expires_in_hours is None else float(expires_in_hours)
    return _impl.create_access_token(data, ttl_hours)


def _fresh_user(auth_id: str):
    """Reload the user row from the authoritative store for revocation checks."""
    if not auth_id:
        return None
    from .repository_factory import get_repository

    gen = get_repository()
    repo = next(gen)
    try:
        return repo.get_by_auth_id(auth_id)
    finally:
        try:
            next(gen)  # let the generator's finally blocks (e.g. DB close) run
        except StopIteration:
            pass


def get_current_user(request: Request) -> dict:
    """FastAPI dependency to validate the session token.

    The token is verified cryptographically, then the account is reloaded from
    the database so a disabled/deleted user loses access immediately — a token
    that was valid at login must not keep working until it expires.

    The credential may arrive as an ``Authorization: Bearer`` header or in the
    httpOnly ``ll_session`` cookie the login endpoints set; the header wins
    when both are present.
    """
    token = token_from_source(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    payload = verify_token(token)

    auth_id = payload.get("auth_id")
    if auth_id:
        fresh = _fresh_user(auth_id)
        if fresh is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account no longer exists.",
            )
        if str(fresh.get("status") or "unset").strip().lower() in DISABLED_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This account has been deactivated. Contact an administrator.",
            )
        # Surface the live role/status so a demoted admin loses permissions at
        # the next request instead of riding out a 24-hour token.
        fresh_role = str(fresh.get("role_id") or "").upper()
        if fresh_role:
            payload["role"] = fresh_role
        payload["status"] = fresh.get("status")
        payload["user_name"] = fresh.get("user_name") or payload.get("user_name")
        # The tenant registry is gated on this flag, so it must come from the
        # database rather than the token snapshot: revoking it takes effect on
        # the next request instead of when the token expires.
        # The role is authoritative; the flag is an additional grant. Without
        # this, an account holding PLATFORM_ADMIN but not the flag reported
        # platform_admin:false while the UI treated it as a platform admin.
        payload["platform_admin"] = bool(fresh.get("platform_admin")) or str(
            fresh.get("role_id") or ""
        ).upper() == "PLATFORM_ADMIN"
        # Tenant claims are trusted by every other service. Rebuild them from
        # the live record on every request: an old token must not keep a
        # revoked laundry/hotel/shop membership (or a suspended one) alive.
        # Support-entry tokens are the deliberate exception — their scope is
        # minted by the tenant registry for an audited session and is not
        # persisted on the user row, so replacing it would break hand-off.
        if not payload.get("support_entry"):
            from .memberships import build_claims
            from .entity_memberships import build_entity_claims

            payload.update(build_claims(fresh, payload.get("laundry_id")))
            payload.update(build_entity_claims(fresh, "hotels", payload.get("hotel_id")))
            payload.update(build_entity_claims(fresh, "shops", payload.get("shop_id")))

    # Phase 2: set tenant context from trusted JWT claims (fail-closed consumers
    # use require_tenant_id(); missing tenant is allowed here for platform flows).
    try:
        from .tenancy_context import context_from_current_user, set_tenant_context
        set_tenant_context(context_from_current_user(payload))
    except Exception:
        # Never block auth on context wiring; tenant-scoped repos still fail closed.
        pass

    return payload


def is_platform_admin(current_user: dict) -> bool:
    """Return True if the user holds platform admin privileges."""
    if not isinstance(current_user, dict):
        return False
    role = str(current_user.get("role") or "").strip().upper()
    return bool(current_user.get("platform_admin")) or role == "PLATFORM_ADMIN"


def require_platform_admin(current_user: dict = Security(get_current_user)) -> dict:
    """FastAPI dependency to require platform administrator privileges."""
    if not is_platform_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform administrator access required",
        )
    return current_user


def require_role(allowed_roles: list):
    """FastAPI dependency factory to validate roles.

    ``PLATFORM_ADMIN`` outranks ``ADMIN``. The user directory is the platform
    operator's responsibility, so an account holding the platform role must not
    be locked out of a route that a laundry administrator can reach — that
    inversion is what returned 403 to the platform account while the UI showed
    it the Users page.
    """

    allowed = {str(r).upper() for r in allowed_roles}

    def dependency(current_user: dict = Security(get_current_user)):
        role = str(current_user.get("role") or "").upper()
        if role in allowed or (role == "PLATFORM_ADMIN" and "ADMIN" in allowed):
            return current_user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{role}' is not authorized to access this resource",
        )

    return dependency
