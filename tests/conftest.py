"""Shared harness for user-service tests.

No real MongoDB instance is required. A ``mongomock`` database stands in for
every MAIN / SECONDARY / LOCAL collection, patched onto the database modules
BEFORE the repositories/services/router are (re)loaded, so their module-level
bindings (``from ..database.main_db import users_collection``) resolve to the
mock.
"""
import importlib
import os

import pytest
from mongomock import MongoClient

# Must be set before user_service.config is imported: DB_TYPE is derived from
# DATABASE_URL at import time and these tests exercise the MongoDB backend.
os.environ.setdefault("DATABASE_URL", "mongodb://localhost:27017")
# Pin every Mongo role at localhost. `auth_helper` calls load_dotenv() at import
# time, so without these the .env Atlas URI can leak into os.environ and a test
# run tries to resolve the production cluster (and hangs on DNS).
for _k in ("MONGODB_MAIN_URI", "MONGODB_SECONDARY_URI", "MONGODB_LOCAL_URI"):
    os.environ.setdefault(_k, "mongodb://localhost:27017")
os.environ.setdefault("JWT_SECRET", "test-secret-not-a-real-credential")
os.environ.setdefault("MASTER_KEY", "test-master-key-not-real")
os.environ.setdefault("RATE_LIMIT_STORE", "memory")
os.environ.setdefault("ALLOW_LEGACY_UNSTAMPED", "1")

MOCK_DB_NAME = "mock_user"

COLLECTION_NAMES = [
    "users_collection",
    "sync_queue_collection",
    "sync_status_collection",
    "sync_logs_collection",
    "laundries_collection",
    "hotels_collection",
    "shops_collection",
    "client_accounts_collection",
    "rate_limit_counters_collection",
    # Control-plane collections reached lazily via ``main_db._db.get_collection``
    # (admin audit, MFA, outbox, refresh sessions, route overrides). Without
    # these, admin-console code paths in tests wrote to the real cluster.
    "platform_admin_audit",
    "platform_admin_mfa",
    "platform_admin_mfa_recovery",
    "platform_admin_outbox",
    "auth_refresh_sessions",
    "route_access_overrides",
]

# Modules whose module-level collection bindings must point at the mock.
# Anything that does `from ..database.main_db import <collection>` caches the
# handle at import time, so it must be reloaded after patching.
DEPENDENT_MODULES = [
    "user_service.repositories.entity_registry",
    "user_service.repositories.main_repository",
    "user_service.repositories.secondary_repository",
    "user_service.services.verification_service",
    "user_service.services.synchronization_service",
    "user_service.mongodb_repository",
    "user_service.routers.laundries",
    "user_service.routers.hotels",
    "user_service.routers.shops",
    "user_service.routers.cron",
    "user_service.client_accounts",
    "user_service.client_associations",
    "user_service.main",
]

# (module, attribute) pairs that must all resolve to the mock database.
GUARDED_HANDLES = [
    ("user_service.mongodb_repository", "users_collection"),
    ("user_service.routers.laundries", "laundries_collection"),
    ("user_service.routers.hotels", "hotels_collection"),
    ("user_service.routers.hotels", "client_accounts_collection"),
    ("user_service.routers.shops", "shops_collection"),
    ("user_service.routers.shops", "client_accounts_collection"),
    ("user_service.routers.cron", "sync_queue_collection"),
    ("user_service.client_accounts", "client_accounts_collection"),
    ("user_service.client_associations", "client_accounts_collection"),
    ("user_service.repositories.main_repository", "sync_queue_collection"),
    ("user_service.repositories.main_repository", "sync_status_collection"),
    ("user_service.services.synchronization_service", "sync_queue_collection"),
    ("user_service.services.synchronization_service", "sync_logs_collection"),
    ("user_service.repositories.secondary_repository", "sync_status_collection"),
    ("user_service.services.verification_service", "sync_status_collection"),
]


@pytest.fixture(scope="session")
def mock_client():
    return MongoClient()


@pytest.fixture(scope="session", autouse=True)
def mocked_db(mock_client):
    """Swap every database collection for a mongomock stand-in."""
    db = mock_client[MOCK_DB_NAME]

    import user_service.database.main_db as main_db
    import user_service.database.secondary_db as secondary_db
    import user_service.database.local_db as local_db

    for name in COLLECTION_NAMES:
        coll = db.get_collection(name)
        setattr(main_db, name, coll)
        setattr(secondary_db, name, coll)
        setattr(local_db, name, coll)

    # Modules like admin_console.mongo_audit / mfa resolve collections lazily
    # through ``from ..database.main_db import _db`` at call time, bypassing
    # the per-collection patching above. Point every role's ``_db`` at the
    # mock so those lookups can never reach a real cluster.
    setattr(main_db, "_db", db)
    setattr(secondary_db, "_db", db)
    setattr(local_db, "_db", db)

    for module_name in DEPENDENT_MODULES:
        importlib.reload(importlib.import_module(module_name))

    _assert_no_live_clients()
    return db


def _assert_no_live_clients() -> None:
    """Fail loudly if any module still holds a real MongoDB collection.

    A stale handle points at whatever ``.env`` names, which in development is
    the PRODUCTION Atlas cluster â€” a stray write in a test would mutate live
    data. Assert every cached handle belongs to the mongomock database.
    """
    prefix = f"{MOCK_DB_NAME}."
    leaked = []
    for module_name, attr in GUARDED_HANDLES:
        module = importlib.import_module(module_name)
        collection = getattr(module, attr, None)
        full_name = getattr(collection, "full_name", None)
        if full_name is None or not str(full_name).startswith(prefix):
            leaked.append(f"{module_name}.{attr} -> {full_name}")

    if leaked:
        pytest.fail(
            "Refusing to run: modules still hold live MongoDB collection(s) "
            f"[{'; '.join(leaked)}]. Tests would mutate a real database. "
            "Add the owning module to DEPENDENT_MODULES."
        )

    # The lazy ``_db.get_collection(...)`` path must also be mocked: admin
    # audit/MFA/inspector code reaches collections through it at call time.
    import user_service.database.main_db as main_db
    import user_service.database.secondary_db as secondary_db
    import user_service.database.local_db as local_db

    for label, module in (
        ("main_db", main_db),
        ("secondary_db", secondary_db),
        ("local_db", local_db),
    ):
        db_name = getattr(getattr(module, "_db", None), "name", None)
        if db_name != MOCK_DB_NAME:
            pytest.fail(
                f"Refusing to run: {label}._db points at '{db_name}', not the "
                f"mongomock database '{MOCK_DB_NAME}'. Tests would mutate a "
                "real database through lazy get_collection lookups."
            )


@pytest.fixture(autouse=True)
def clean_db(mocked_db):
    """Isolate tests: every mocked collection starts empty."""
    for name in COLLECTION_NAMES:
        mocked_db[name].delete_many({})
    yield
