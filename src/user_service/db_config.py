"""DB env config validation (Phase 4A).

Fail fast with clear errors on unknown type, missing URL, or URL scheme mismatch.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

SUPPORTED = {"postgres", "mysql", "mongodb", "sqlite", "prisma"}
SCHEMES = {
    "postgres": ("postgresql://", "postgres://", "postgresql+"),
    "mysql": ("mysql://", "mysql+"),
    "mongodb": ("mongodb://", "mongodb+srv://"),
    "sqlite": ("sqlite://", "sqlite+", "file:"),
    "prisma": ("postgresql://", "postgres://", "postgresql+", "mysql://", "mysql+", "sqlite://", "sqlite+", "file:"),
}


@dataclass(frozen=True)
class DbConfig:
    db_type: str
    database_url: str
    prisma_provider: Optional[str] = None
    db_targets: list[str] = None  # type: ignore[assignment]
    db_primary: Optional[str] = None
    db_sync_mode: str = "async_outbox"
    tenancy_mode: str = "shared"
    db_routing: str = "global"


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"DB config error: {msg}")


def load_db_config(env: dict[str, str] | None = None) -> DbConfig:
    e = env or os.environ
    db_type = (e.get("DB_TYPE") or "").strip().lower()
    database_url = (e.get("DATABASE_URL") or e.get("MONGODB_MAIN_URI") or "").strip()
    prisma_provider = (e.get("PRISMA_PROVIDER") or "").strip().lower() or None
    db_targets_raw = (e.get("DB_TARGETS") or "").strip()
    db_targets = [t.strip().lower() for t in db_targets_raw.split(",") if t.strip()] if db_targets_raw else []
    db_primary = (e.get("DB_PRIMARY") or "").strip().lower() or None
    db_sync_mode = (e.get("DB_SYNC_MODE") or "async_outbox").strip().lower()
    tenancy_mode = (e.get("TENANCY_MODE") or "shared").strip().lower()
    db_routing = (e.get("DB_ROUTING") or "global").strip().lower()

    # Backward compat: if DB_TYPE not set, infer from URL (existing behavior).
    if not db_type:
        if database_url.startswith(("sqlite://", "sqlite+", "file:")):
            db_type = "sqlite"
        elif database_url.startswith(("mongodb://", "mongodb+srv://")):
            db_type = "mongodb"
        elif database_url.startswith(("postgresql://", "postgres://", "postgresql+")):
            db_type = "postgres"
        elif database_url.startswith(("mysql://", "mysql+")):
            db_type = "mysql"
        else:
            db_type = "mongodb"  # legacy default

    _require(db_type in SUPPORTED, f"unknown DB_TYPE '{db_type}'. Supported: {sorted(SUPPORTED)}")
    _require(bool(database_url), f"DATABASE_URL (or DB_<TYPE>_URL) is required for DB_TYPE={db_type}")

    if db_type == "prisma":
        _require(prisma_provider in {"postgresql", "mysql", "sqlite"}, "PRISMA_PROVIDER must be 'postgresql', 'mysql', or 'sqlite' when DB_TYPE=prisma")
        allowed = SCHEMES[prisma_provider]  # type: ignore[index]
        _require(database_url.startswith(allowed), f"DATABASE_URL scheme does not match PRISMA_PROVIDER={prisma_provider}")
    else:
        allowed = SCHEMES[db_type]
        _require(database_url.startswith(allowed), f"DATABASE_URL scheme does not match DB_TYPE={db_type}")

    _require(db_sync_mode in {"async_outbox", "sync"}, "DB_SYNC_MODE must be 'async_outbox' or 'sync'")
    _require(tenancy_mode in {"shared", "database_per_tenant"}, "TENANCY_MODE must be 'shared' or 'database_per_tenant'")
    _require(db_routing in {"global", "per_tenant"}, "DB_ROUTING must be 'global' or 'per_tenant'")

    if db_targets:
        for t in db_targets:
            _require(t in SUPPORTED, f"DB_TARGETS contains unsupported engine '{t}'")
        _require(db_primary in db_targets, "DB_PRIMARY must be set and included in DB_TARGETS")
        for t in db_targets:
            url = (e.get(f"DB_{t.upper()}_URL") or "").strip()
            _require(bool(url), f"DB_{t.upper()}_URL is required when '{t}' is in DB_TARGETS")
    return DbConfig(
        db_type=db_type,
        database_url=database_url,
        prisma_provider=prisma_provider,
        db_targets=db_targets,
        db_primary=db_primary,
        db_sync_mode=db_sync_mode,
        tenancy_mode=tenancy_mode,
        db_routing=db_routing,
    )
