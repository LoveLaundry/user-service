"""Security hardening middleware for User Service.

• SecurityHeadersMiddleware — injects strict response headers
• RateLimitMiddleware — sliding-window token bucket per client IP
• Insecure secret detection — health endpoint reports when defaults are active

Middleware implementations live in ``ll_common.security``; this module keeps
the service-specific CORS policy in ``apply_security`` and uses the strict
``TRUSTED_PROXY_CIDRS`` client-key variant.
"""
import os

from fastapi import FastAPI

from .ll_common import security as _shared

_client_key = _shared.client_key_strict
SecurityHeadersMiddleware = _shared.SecurityHeadersMiddleware
RateLimitMiddleware = _shared.RateLimitMiddleware


def __getattr__(name: str):
    return getattr(_shared, name)


# Canonical production frontend origins. Localhost origins are only allowed
# outside production (ENVIRONMENT/APP_ENV=development|dev|local|test or DEBUG).
PRODUCTION_ALLOWED_ORIGINS = [
    "https://lovelaundry-manager.vercel.app",
    "https://system-lovelaundry-lk.vercel.app",
    "https://lovelaundry-shop-app.vercel.app",
    "https://shop.lovelaundry.lk",
    "https://hotel.lovelaundry.lk",
    "https://linen.lovelaundry.lk",
    "https://hotels-manager-amber.vercel.app",
    "https://hotels-manager.vercel.app",
    "https://shops-manager.vercel.app",
    "https://public.lovelaundry.lk",
]

LOCAL_DEV_ORIGINS = [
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
]

_DEV_ENVIRONMENTS = {"development", "dev", "local", "test"}


def _is_dev_environment() -> bool:
    env = (os.getenv("ENVIRONMENT") or os.getenv("APP_ENV") or "").strip().lower()
    debug = os.getenv("DEBUG", "").strip().lower() in {"1", "true", "yes"}
    return env in _DEV_ENVIRONMENTS or debug


def resolve_origins() -> list[str]:
    """Single source of truth for the CORS allowlist.

    An explicit ``ALLOWED_ORIGINS``/``CORS_ORIGINS`` env var (CSV) overrides the
    built-in defaults entirely; a literal "*" is never accepted. Localhost dev
    origins are appended only outside production.
    """
    raw = ",".join(
        part
        for part in (os.getenv("ALLOWED_ORIGINS", ""), os.getenv("CORS_ORIGINS", ""))
        if part.strip()
    )
    configured = [
        o.strip()
        for o in raw.split(",")
        if o.strip() and o.strip() != "*"
    ]
    if configured:
        return list(dict.fromkeys(configured))
    origins = list(PRODUCTION_ALLOWED_ORIGINS)
    if _is_dev_environment():
        origins += [o for o in LOCAL_DEV_ORIGINS if o not in origins]
    return origins


def apply_security(app: FastAPI, rate_limit: int = 300) -> None:
    """Mount CORS, security headers, and rate limiting on the FastAPI app."""
    from fastapi.middleware.cors import CORSMiddleware

    origins = resolve_origins()
    # Order matters: Starlette runs the most recently added middleware first.
    # CORS is added LAST so it wraps the rate limiter and the security headers —
    # otherwise a 429 short-circuits before CORS and the browser reports the
    # rejected request as a CORS failure instead of a rate limit.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        requests_per_minute=rate_limit,
        client_key=_shared.client_key_strict,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False if "*" in origins else True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


# ── Insecure-secret state tracking (for health endpoint) ─────────────────────
_jwt_insecure = False
_master_insecure = False


def mark_jwt_insecure() -> None:
    global _jwt_insecure
    _jwt_insecure = True


def mark_master_insecure() -> None:
    global _master_insecure
    _master_insecure = True


def insecure_flags() -> dict:
    return {
        "jwt_secret_uses_fallback": _jwt_insecure,
        "master_key_uses_fallback": _master_insecure,
    }
