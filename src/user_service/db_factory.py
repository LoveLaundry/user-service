"""Database factory (Phase 4A).

Single entry point: create_database(env) returns repositories + UnitOfWork for the
configured DB_TYPE. Services/controllers should not branch on db type.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Optional

from .db_config import DbConfig, load_db_config


@dataclass
class DatabaseBundle:
    config: DbConfig
    users: Any
    unit_of_work: Any
    engine: Any = None  # SQL engine / mongo client / prisma client

    def health_check(self) -> dict[str, Any]:
        # Lightweight; adapters may override with real ping.
        return {"ok": True, "db_type": self.config.db_type}

    def close(self) -> None:
        close = getattr(self.engine, "close", None) or getattr(self.engine, "dispose", None)
        if callable(close):
            close()


def create_database(env: dict[str, str] | None = None) -> DatabaseBundle:
    cfg = load_db_config(env)
    db_type = cfg.db_type

    if db_type == "mongodb":
        from .database.main_db import users_collection
        from .mongodb_repository import MongoDBUserRepository
        from .adapters.mongo.unit_of_work import MongoUnitOfWork
        from .database.connection_manager import get_client, get_database
        repo = MongoDBUserRepository()
        uow = MongoUnitOfWork(get_client("MAIN"), get_database("MAIN"))
        return DatabaseBundle(config=cfg, users=repo, unit_of_work=uow, engine=get_client("MAIN"))

    if db_type in {"postgres", "mysql"}:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from .adapters.sql.unit_of_work import SqlUnitOfWork
        from .adapters.sql.user_repository import SqlUserRepository
        pool_size = int((env or os.environ).get("DB_POOL_SIZE", "5"))
        max_overflow = int((env or os.environ).get("DB_MAX_OVERFLOW", "5"))
        engine = create_engine(cfg.database_url, pool_size=pool_size, max_overflow=max_overflow, pool_pre_ping=True)
        session_factory = sessionmaker(bind=engine)
        # default repo bound to a short-lived session; prefer UoW for writes
        session = session_factory()
        repo = SqlUserRepository(session)
        uow = SqlUnitOfWork(session_factory)
        return DatabaseBundle(config=cfg, users=repo, unit_of_work=uow, engine=engine)

    if db_type == "prisma":
        # prisma-client-py: client is generated per provider schema.
        # We expose config + schema selection; runtime client wiring happens after prisma generate.
        from .adapters.prisma.client import prisma_schema_path
        return DatabaseBundle(
            config=cfg,
            users=None,
            unit_of_work=None,
            engine={"provider": cfg.prisma_provider, "schema": prisma_schema_path(cfg.prisma_provider)},
        )

    raise RuntimeError(f"Unsupported DB_TYPE: {db_type}")
