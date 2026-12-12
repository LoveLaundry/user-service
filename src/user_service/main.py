"""`main` facade.

Core routes remain here; feature routes live in sibling modules
sharing router(s) from `account_common`. Module attributes
are re-exported through ``__getattr__`` for backward compatibility.
"""
import asyncio
import logging
import os
import sentry_sdk
from .config import DB_TYPE, DatabaseType
from .database.connection_manager import close_all
from .database.main_db import ensure_indexes
from .repository_factory import close_connections
from .routers.admin_database import router as admin_database_router
from .routers.account_auth import router as account_auth_router
from .routers.user_accounts import router as user_accounts_router
from .routers.client_portal import router as client_portal_router
from .routers.admin_routes import router as admin_routes_router
from .routers.hotels import router as hotels_router
from .routers.laundries import router as laundries_router
from .routers.shops import router as shops_router
from .routers.cron import router as cron_router
from .security import apply_security, insecure_flags, resolve_origins
from .services import synchronization_service
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from .routers import account_auth as _account_auth
from .routers import user_accounts as _user_accounts
from .routers import client_portal as _client_portal
from .routers import admin_routes as _admin_routes
from .routers import account_common as _account_common

_FEATURE_MODULES = (_account_auth, _user_accounts, _client_portal, _admin_routes, _account_common)

def __getattr__(name):
    for _m in _FEATURE_MODULES:
        try:
            return getattr(_m, name)
        except AttributeError:
            pass
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

logger = logging.getLogger(__name__)

# Configure logging first
logging.basicConfig(level=logging.INFO)

ALLOWED_ORIGINS = resolve_origins()

ALLOW_CREDENTIALS = True

logger.info(f"CORS configured with origins: {ALLOWED_ORIGINS}, credentials: {ALLOW_CREDENTIALS}")

ON_VERCEL = os.getenv("VERCEL") == "1"

SENTRY_DSN = os.getenv("SENTRY_DSN")

if SENTRY_DSN:
    sentry_sdk.init(
        dsn=SENTRY_DSN,
        traces_sample_rate=0.1,
    )

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: create schema/indexes and launch the sync worker; shutdown:
    stop the worker and close connections."""
    try:
        if DB_TYPE in (DatabaseType.POSTGRESQL, DatabaseType.SQLITE):
            from .database import Base, engine

            if engine:
                await asyncio.to_thread(Base.metadata.create_all, bind=engine)
        else:
            await asyncio.to_thread(ensure_indexes)
    except Exception:
        logger.exception("Failed to initialize database schema on startup")

    if not ON_VERCEL:
        try:
            synchronization_service.start_worker()
        except Exception:
            logger.exception("Failed to start sync worker")
    yield
    try:
        await asyncio.to_thread(synchronization_service.stop_worker)
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)
    try:
        await asyncio.to_thread(close_connections)
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)
    try:
        await asyncio.to_thread(close_all)
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)

app = FastAPI(lifespan=lifespan, title="User Service", version="1.0.0")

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
app.include_router(cron_router)
app.include_router(account_auth_router)
app.include_router(user_accounts_router)
app.include_router(client_portal_router)
app.include_router(admin_routes_router)

@app.get("/")
def root():
    return {
        "message": "User Service API",
        "version": "1.0.0",
        "database": DB_TYPE.value,
    }

def _database_reachable() -> bool:
    """Best-effort connectivity check for the configured DB_TYPE."""
    try:
        if DB_TYPE == DatabaseType.MONGODB:
            from .database.connection_manager import ROLE_MAIN, ping

            return ping(ROLE_MAIN)
        from .database import engine

        if engine is None:
            return False
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
        return True
    except Exception:
        logger.exception("Database health check failed")
        return False

@app.get("/live")
async def live():
    """Cheap liveness probe — no I/O."""
    return {"status": "ok"}

@app.get("/health")
async def health():
    db_ok = await asyncio.to_thread(_database_reachable)
    rate_limiting = any(
        getattr(m.cls, "__name__", "") == "RateLimitMiddleware"
        for m in app.user_middleware
    )
    payload = {
        "status": "ok" if db_ok else "degraded",
        "database": DB_TYPE.value,
        "security": {
            "headers": True,
            "rate_limiting": rate_limiting,
            "insecure_defaults": insecure_flags(),
        },
    }
    return JSONResponse(status_code=200 if db_ok else 503, content=payload)

