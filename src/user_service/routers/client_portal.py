"""client portal.py.

Split from `main.py`; shares router(s) from
`account_common`.
"""
from ..auth_helper import apply_session_cookie, clear_session_cookie, get_current_user, is_platform_admin, require_role
from ..client_accounts import authenticate as authenticate_client, build_client_token, client_scope_of, create_client_account, get_client_session, list_for_laundry as list_client_accounts, normalize_client_type, normalize_role, public_view as client_public_view, set_status as set_client_status
from ..client_associations import list_associations as list_client_associations, switch_to as switch_client_laundry
from ..memberships import normalize_laundry_id
from ..services import login_throttle
from ..tenancy import resolve_laundry_id
from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel
from .account_common import _membership_admin_scope, _require_membership_scope
from fastapi import APIRouter

router = APIRouter()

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

@router.post("/client/auth/login")
def client_login(payload: ClientLoginPayload, request: Request = None, response: Response = None):
    """Sign in a hotel user. Same generic error for unknown and wrong password."""
    client_ip = (request.client.host if request and request.client else "unknown")
    login_throttle.assert_login_allowed(payload.auth_id, client_ip)
    doc = authenticate_client(
        payload.auth_id, payload.password, payload.laundry_id, payload.client_type
    )
    if not doc:
        login_throttle.record_login_failure(payload.auth_id, client_ip)
        raise HTTPException(status_code=400, detail="Invalid username or password")
    login_throttle.record_login_success(payload.auth_id)
    token = build_client_token(doc)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "client": client_public_view(doc),
    }

@router.post("/client/auth/logout")
def client_logout(response: Response = None):
    """Clear the httpOnly session cookie for client sessions. Idempotent and
    unauthenticated — signing out must work even when the token expired."""
    if response is not None:
        clear_session_cookie(response)
    return {"ok": True}


@router.get("/client/auth/status")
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

@router.get("/clients", dependencies=[Depends(require_role(["ADMIN"]))])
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

@router.post("/clients", status_code=201, dependencies=[Depends(require_role(["ADMIN"]))])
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

@router.patch("/clients/{client_id}/status", dependencies=[Depends(require_role(["ADMIN"]))])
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

@router.get("/client/auth/laundries")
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

@router.post("/client/auth/switch")
def client_switch(payload: ClientSwitchPayload, session: dict = Depends(get_client_session), request: Request = None, response: Response = None):
    """Re-issue this session for another laundry the same login belongs to.

    The token is replaced, not widened: it still carries exactly one scope, so
    switching can never make two laundries readable at once.
    """
    doc = switch_client_laundry(session, payload.laundry_id)
    token = build_client_token(doc)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "client": client_public_view(doc),
    }

@router.post("/client/auth/refresh")
def client_refresh_token(session: dict = Depends(get_client_session), request: Request = None, response: Response = None):
    """Re-issue a hotel or shop token, re-reading the account's live state.

    switch_to() already loads the stored account for the session's current
    laundry and refuses a suspended or missing one, so refreshing cannot
    resurrect an account an administrator has just switched off.
    """
    scope = client_scope_of(session)
    doc = switch_client_laundry(session, scope["laundry_id"])
    token = build_client_token(doc)
    if response is not None and request is not None:
        apply_session_cookie(response, request, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "client": client_public_view(doc),
    }

class ClientStaffCreatePayload(BaseModel):
    auth_id: str
    user_name: str
    password: str
    email: str | None = None
    role: str | None = None

@router.post("/client/staff", status_code=201)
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

@router.get("/client/staff")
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

