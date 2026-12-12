"""Tenant-mismatch behaviour of the SQL user repository.

``SqlUserRepository.create`` stamps ``laundry_id`` from the tenant context and
rejects a payload that names a different laundry via
``BaseTenantRepository._assert_tenant_match`` (sanitised 404). The ``except
HTTPException`` guard around that check referenced ``HTTPException`` without
importing it, so a real mismatch surfaced as a ``NameError``/500 instead of
the intended 4xx.
"""
import pytest
from fastapi import HTTPException

from user_service.adapters.sql.user_repository import SqlUserRepository
from user_service.models import User
from user_service.tenancy_context import TenantContext, tenant_context_scope


class _FakeSession:
    """Minimal Session stand-in: create() only needs add/commit/refresh."""

    def __init__(self):
        self.added = []

    def add(self, obj):
        self.added.append(obj)

    def commit(self):
        pass

    def refresh(self, obj):
        obj.id = 1
        from datetime import datetime, timezone

        obj.created_at = obj.updated_at = datetime.now(timezone.utc)


@pytest.fixture
def sql_laundry_column(monkeypatch):
    """Simulate the migrated schema where ``users`` carries ``laundry_id``.

    The current User model has no laundry_id column, so the stamping branch
    is skipped; the tests below exercise it by adding the attribute.
    """
    monkeypatch.setattr(User, "laundry_id", None, raising=False)
    return User


def _user_data(**overrides):
    data = {
        "user_name": "Tester",
        "role_id": "staff",
        "auth_id": "auth-1",
        "password": "secret",
    }
    data.update(overrides)
    return data


def test_create_with_foreign_laundry_id_returns_404_not_500(sql_laundry_column):
    repo = SqlUserRepository(db=_FakeSession())
    ctx = TenantContext(tenant_id="acme", actor_id="u-1")

    with tenant_context_scope(ctx), pytest.raises(HTTPException) as exc:
        repo.create(_user_data(laundry_id="other-laundry"))

    assert exc.value.status_code == 404


def test_create_stamps_context_tenant(sql_laundry_column):
    session = _FakeSession()
    repo = SqlUserRepository(db=session)
    ctx = TenantContext(tenant_id="acme", actor_id="u-1")

    with tenant_context_scope(ctx):
        repo.create(_user_data(laundry_id="acme"))

    assert len(session.added) == 1
    assert session.added[0].laundry_id == "acme"


def test_create_without_tenant_context_still_works(sql_laundry_column):
    """No tenant context: stamping is skipped rather than crashing."""
    session = _FakeSession()
    repo = SqlUserRepository(db=session)
    repo.create(_user_data())
    assert len(session.added) == 1
