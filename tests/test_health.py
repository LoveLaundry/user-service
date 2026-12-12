"""/health verifies DB reachability (503 when down); /live stays cheap."""
import asyncio
import importlib
import json

# user_service/__init__ exports a ``main()`` function that shadows the module
# on ``from user_service import main`` — importlib resolves the real module.
user_main = importlib.import_module("user_service.main")


def test_live_is_cheap():
    assert asyncio.run(user_main.live()) == {"status": "ok"}


def test_health_ok(monkeypatch):
    monkeypatch.setattr(user_main, "_database_reachable", lambda: True)
    response = asyncio.run(user_main.health())
    assert response.status_code == 200
    body = json.loads(response.body)
    assert body["status"] == "ok"
    assert body["database"] == user_main.DB_TYPE.value
    assert body["security"]["rate_limiting"] is True


def test_health_degraded_returns_503(monkeypatch):
    monkeypatch.setattr(user_main, "_database_reachable", lambda: False)
    response = asyncio.run(user_main.health())
    assert response.status_code == 503
    body = json.loads(response.body)
    assert body["status"] == "degraded"
