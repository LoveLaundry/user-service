"""Cron sync-drain endpoint: secret-gated, drains the MAIN->SECONDARY queue."""
import pytest

from user_service.routers import cron
from user_service.services import synchronization_service

_SECRET = "test-cron-secret"


@pytest.fixture
def cron_secret(monkeypatch):
    monkeypatch.setenv("CRON_SECRET", _SECRET)


@pytest.mark.asyncio
async def test_disabled_without_cron_secret(monkeypatch):
    monkeypatch.delenv("CRON_SECRET", raising=False)
    with pytest.raises(Exception) as exc:
        await cron.sync_drain(authorization="Bearer anything")
    assert getattr(exc.value, "status_code", None) == 404


@pytest.mark.asyncio
async def test_rejects_missing_and_wrong_token(cron_secret):
    with pytest.raises(Exception) as exc:
        await cron.sync_drain(authorization="")
    assert getattr(exc.value, "status_code", None) == 401

    with pytest.raises(Exception) as exc:
        await cron.sync_drain(authorization="Bearer wrong")
    assert getattr(exc.value, "status_code", None) == 401


@pytest.mark.asyncio
async def test_drains_queue_and_reports_pending(cron_secret, monkeypatch, mocked_db):
    calls = []

    def fake_drain(limit: int = 50) -> int:
        calls.append(limit)
        return 3

    monkeypatch.setattr(synchronization_service, "drain_due_jobs", fake_drain)

    mocked_db["sync_queue_collection"].insert_many(
        [
            {"status": "PENDING", "entity": "users", "record_id": "1"},
            {"status": "SYNCING", "entity": "users", "record_id": "2"},
            {"status": "DONE", "entity": "users", "record_id": "3"},
        ]
    )

    result = await cron.sync_drain(authorization=f"Bearer {_SECRET}")

    assert result == {"processed": 3, "pending": 2}


@pytest.mark.asyncio
async def test_route_is_mounted_on_app():
    from user_service.main import app

    paths = app.openapi()["paths"]
    assert "/cron/sync-drain" in paths
    assert "get" in paths["/cron/sync-drain"]
