import os
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .document_store import normalize_sql_url

from .document_store import normalize_sql_url

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if DATABASE_URL and not (DATABASE_URL.startswith("mongodb://") or DATABASE_URL.startswith("mongodb+srv://")):
    provider = (os.getenv("PRISMA_PROVIDER") or "").strip().lower() or None
    normalized = normalize_sql_url(DATABASE_URL, provider)
    connect_args = {"check_same_thread": False} if normalized.startswith("sqlite") else {}
    engine = create_engine(normalized, pool_pre_ping=True, connect_args=connect_args)
    SessionLocal = sessionmaker(bind=engine)
else:
    engine = None
    SessionLocal = None


class Base(DeclarativeBase):
    pass


def get_db():
    """Get database session for PostgreSQL/SQLite"""
    if SessionLocal is None:
        raise RuntimeError("SessionLocal is not initialized. This should only be used with PostgreSQL/SQLite.")
    
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
