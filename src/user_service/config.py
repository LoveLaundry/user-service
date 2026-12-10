import os
from enum import Enum
from dotenv import load_dotenv

load_dotenv()


class DatabaseType(Enum):
    MONGODB = "mongodb"
    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    SQLITE = "sqlite"
    PRISMA = "prisma"


def detect_database_type(database_url: str) -> DatabaseType:
    """Infer the engine from a SQLAlchemy/Mongo connection URL."""
    if not database_url:
        raise ValueError("DATABASE_URL is not set")
    u = database_url.lower()
    if u.startswith(("mongodb://", "mongodb+srv://")):
        return DatabaseType.MONGODB
    if u.startswith(("postgres://", "postgresql://", "postgresql+", "postgres+")):
        return DatabaseType.POSTGRESQL
    if u.startswith(("mysql://", "mysql+")):
        return DatabaseType.MYSQL
    if u.startswith(("sqlite://", "sqlite+", "file:")):
        return DatabaseType.SQLITE
    raise ValueError(f"Unsupported database URL format: {database_url}")


# Prefer DATABASE_URL; DB_MAIN_URL/MONGODB_MAIN_URI are MAIN-role aliases.
DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("DB_MAIN_URL") or os.getenv("MONGODB_MAIN_URI") or ""
PRISMA_PROVIDER = (os.getenv("PRISMA_PROVIDER") or "").strip().lower() or None
DB_TYPE_ENV = (os.getenv("DB_TYPE") or "").strip().lower()
if not DATABASE_URL:
    DATABASE_URL = "mongodb://127.0.0.1:27017"
    DB_TYPE = DatabaseType.MONGODB
elif DB_TYPE_ENV:
    aliases = {
        "mongo": DatabaseType.MONGODB, "mongodb": DatabaseType.MONGODB,
        "postgres": DatabaseType.POSTGRESQL, "postgresql": DatabaseType.POSTGRESQL,
        "mysql": DatabaseType.MYSQL, "sqlite": DatabaseType.SQLITE, "prisma": DatabaseType.PRISMA,
    }
    if DB_TYPE_ENV not in aliases:
        raise ValueError(f"Unsupported DB_TYPE '{DB_TYPE_ENV}'")
    DB_TYPE = aliases[DB_TYPE_ENV]
    if DB_TYPE == DatabaseType.PRISMA:
        provider = PRISMA_PROVIDER or detect_database_type(DATABASE_URL).value
        if provider in {"postgres", "postgresql"}:
            DB_TYPE = DatabaseType.PRISMA
        elif provider not in {"mysql", "sqlite"}:
            raise ValueError("PRISMA_PROVIDER must be postgresql, mysql, or sqlite when DB_TYPE=prisma")
else:
    DB_TYPE = detect_database_type(DATABASE_URL)

MONGODB_DB_NAME = os.getenv("MONGODB_DB_NAME", "user_db")
MONGODB_COLLECTION = os.getenv("MONGODB_COLLECTION", "users")

# ─── Three-database architecture (new) ─────────────────────────────────
# MAIN        — production source of truth (all normal reads/writes).
# SECONDARY   — verification/replica DB, written only by the sync worker.
# LOCAL       — admin-triggered replica; never a read source for the API.
DB_MAIN_URL = os.getenv("DB_MAIN_URL")
DB_SECONDARY_URL = os.getenv("DB_SECONDARY_URL")
DB_LOCAL_URL = os.getenv("DB_LOCAL_URL")
MONGODB_MAIN_URI = os.getenv("MONGODB_MAIN_URI")
MONGODB_MAIN_DB = os.getenv("MONGODB_MAIN_DB")
MONGODB_SECONDARY_URI = os.getenv("MONGODB_SECONDARY_URI")
MONGODB_SECONDARY_DB = os.getenv("MONGODB_SECONDARY_DB")
MONGODB_LOCAL_URI = os.getenv("MONGODB_LOCAL_URI")
MONGODB_LOCAL_DB = os.getenv("MONGODB_LOCAL_DB")

# ─── Sync worker tuning ────────────────────────────────────────────────
SYNC_RETRY_MAX_ATTEMPTS = int(os.getenv("SYNC_RETRY_MAX_ATTEMPTS", "5"))
SYNC_RETRY_BASE_DELAY_SECONDS = int(os.getenv("SYNC_RETRY_BASE_DELAY_SECONDS", "3"))
SYNC_WORKER_POLL_SECONDS = float(os.getenv("SYNC_WORKER_POLL_SECONDS", "1.0"))
SYNC_ENABLED = os.getenv("SYNC_ENABLED", "true").lower() in ("true", "1", "yes")


# ─── Resolved role databases ───────────────────────────────────────────
def resolve_main_uri() -> str:
    return DB_MAIN_URL or MONGODB_MAIN_URI or DATABASE_URL


def resolve_main_db() -> str:
    return MONGODB_MAIN_DB or MONGODB_DB_NAME


def resolve_secondary_uri() -> str:
    return DB_SECONDARY_URL or MONGODB_SECONDARY_URI or "mongodb://unconfigured"


def resolve_secondary_db() -> str:
    return MONGODB_SECONDARY_DB or DB_SECONDARY_URL or f"{resolve_main_db()}_secondary"


def resolve_local_uri() -> str:
    return DB_LOCAL_URL or MONGODB_LOCAL_URI or "mongodb://unconfigured"


def resolve_local_db() -> str:
    return MONGODB_LOCAL_DB or DB_LOCAL_URL or f"{resolve_main_db()}_local"