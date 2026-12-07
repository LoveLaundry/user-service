"""Platform admin console hardening (Phase 9).

- short sessions: ADMIN_SESSION_MINUTES (default 30)
- optional IP allowlist: ADMIN_ALLOWED_IPS (comma list; exact IPs + CIDR)
- rate limit all admin endpoints
- require MFA (TOTP) when ADMIN_REQUIRE_MFA=true (or console hardening defaults)
- TOTP verification helper (RFC 6238) - can wire login flows to set mfa_verified
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import struct
import threading
import time
from typing import Any, Callable, TypeVar

from fastapi import HTTPException, Request

T = TypeVar("T")


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def admin_session_minutes() -> int:
    try:
        return max(1, int(os.getenv("ADMIN_SESSION_MINUTES", "30")))
    except ValueError:
        return 30


def _rate_limit_per_minute() -> int:
    try:
        return max(1, int(os.getenv("ADMIN_RATE_LIMIT_PER_MINUTE", "120")))
    except ValueError:
        return 120


def ip_allowed(ip: str | None, allowlist_raw: str | None = None) -> bool:
    raw = allowlist_raw if allowlist_raw is not None else os.getenv("ADMIN_ALLOWED_IPS", "")
    allowed = [x.strip() for x in (raw or "").split(",") if x.strip()]
    if not allowed:
        return True
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for item in allowed:
        try:
            if "/" in item:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            elif addr == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def check_ip_allowlist(request: Request) -> None:
    allow = os.getenv("ADMIN_ALLOWED_IPS", "").strip()
    if not allow:
        return
    ip = request.client.host if request.client else None
    if not ip_allowed(ip, allow):
        raise HTTPException(status_code=403, detail="Forbidden")


_lock = threading.Lock()
_hits: dict[str, list[float]] = {}


def check_rate_limit(request: Request, current_user: dict | None = None) -> None:
    if _env_bool("ADMIN_RATE_LIMIT_DISABLED", False):
        return
    admin = ""
    if current_user:
        admin = str(current_user.get("user_id") or current_user.get("auth_id") or "")
    ip = request.client.host if request.client else "unknown"
    key = f"{admin or 'anon'}|{ip}|{request.url.path}"
    now = time.time()
    window = 60.0
    limit = _rate_limit_per_minute()
    with _lock:
        arr = [t for t in _hits.get(key, []) if now - t < window]
        if len(arr) >= limit:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        arr.append(now)
        _hits[key] = arr


def check_admin_session(current_user: dict) -> None:
    """Short session check based on JWT iat + ADMIN_SESSION_MINUTES."""
    iat = current_user.get("iat")
    if iat is None:
        # Some pilot tokens may not carry iat; JWT exp is still verified upstream.
        return
    try:
        issued = float(iat)
    except (TypeError, ValueError):
        return
    max_age = admin_session_minutes() * 60
    if time.time() - issued > max_age:
        raise HTTPException(status_code=401, detail="Admin session expired")


def mfa_required() -> bool:
    # Spec: require MFA for platform admins. Keep explicit env gate for pilot rollout,
    # defaulting to true when admin console itself is enabled.
    if "ADMIN_REQUIRE_MFA" in os.environ:
        return _env_bool("ADMIN_REQUIRE_MFA", True)
    return _check_mfa_default_require()


def _check_mfa_default_require() -> bool:
    return _env_bool("ADMIN_CONSOLE_ENABLED", False)


def check_mfa(current_user: dict) -> None:
    if not mfa_required():
        return
    if current_user.get("mfa_verified") or current_user.get("mfa") or "mfa" in (current_user.get("amr") or []):
        return
    raise HTTPException(status_code=403, detail="MFA required")


def verify_totp(secret_b32: str, code: str, *, for_time: float | None = None, period: int = 30, digits: int = 6, window: int = 1) -> bool:
    """RFC 6238 TOTP verify. secret_b32 is base32 secret. code is user-entered OTP."""
    if not secret_b32 or not code:
        return False
    key = base64.b32decode(secret_b32.strip().replace(" ", "").upper() + "=" * ((8 - len(secret_b32.strip()) % 8) % 8))
    t = int((for_time if for_time is not None else time.time()) // period)
    want = "".join(ch for ch in str(code) if ch.isdigit())
    for drift in range(-window, window + 1):
        msg = struct.pack(">Q", t + drift)
        h = hmac.new(key, msg, hashlib.sha1).digest()
        off = h[-1] & 0x0F
        truncated = struct.unpack(">I", h[off:off + 4])[0] & 0x7FFFFFFF
        otp = str(truncated % (10 ** digits)).zfill(digits)
        if hmac.compare_digest(otp, want.zfill(digits)):
            return True
    return False


def require_admin_hardening(request: Request, current_user: dict) -> dict:
    check_ip_allowlist(request)
    check_rate_limit(request, current_user)
    check_admin_session(current_user)
    check_mfa(current_user)
    return current_user
