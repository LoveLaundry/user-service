"""admin routes.py.

Split from `main.py`; shares router(s) from
`account_common`.
"""
from ..auth_helper import require_role
from datetime import datetime, timezone
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from fastapi import APIRouter

router = APIRouter()

class RouteAccessUpdate(BaseModel):
    role: str = Field(..., min_length=1, max_length=64)
    disabled_routes: list[str] = Field(default_factory=list)

@router.get("/admin/route-access")
async def admin_get_route_access(current_user: dict = Depends(require_role(["ADMIN", "PLATFORM_ADMIN"]))):
    from ..database.main_db import route_access_overrides_collection

    docs = list(route_access_overrides_collection.find({}, {"_id": 0}))
    out = {}
    for d in docs:
        role = str(d.get("role") or "").upper()
        if not role:
            continue
        out[role] = {"disabled_routes": d.get("disabled_routes") or []}
    return {"overrides": out}

@router.put("/admin/route-access")
async def admin_put_route_access(payload: RouteAccessUpdate, current_user: dict = Depends(require_role(["ADMIN", "PLATFORM_ADMIN"]))):
    from ..database.main_db import route_access_overrides_collection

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

