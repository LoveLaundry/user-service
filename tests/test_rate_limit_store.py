"""RateLimitStore: shared Mongo counters + bounded memory fallback (3.15)."""
import asyncio

import pytest
from mongomock import MongoClient

from user_service.rate_limit_store import RateLimitStore


@pytest.fixture
def mongo_store():
    return RateLimitStore(
        collection=MongoClient()["db"]["rate_limit_counters"]
    )


def _hit(store, key, limit, window=60):
    return asyncio.run(store.hit(key, limit, window))


def test_memory_path_limits_then_blocks(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "memory")
    store = RateLimitStore(collection=None)
    for _ in range(3):
        allowed, _ = _hit(store, "k", 3)
        assert allowed
    allowed, retry = _hit(store, "k", 3)
    assert not allowed
    assert retry > 0


def test_mongo_counters_are_shared_across_instances(mongo_store, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "mongo")
    other = RateLimitStore(collection=mongo_store._collection)
    for _ in range(2):
        assert _hit(mongo_store, "shared", 2)[0]
    assert not _hit(other, "shared", 2)[0]


def test_store_failure_falls_back_to_memory(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "mongo")

    class Boom:
        def find_one_and_update(self, *a, **k):
            raise RuntimeError("db down")

    store = RateLimitStore(collection=Boom())
    allowed, _ = _hit(store, "fb", 5)
    assert allowed


def test_env_memory_forces_local_path(mongo_store, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "memory")
    assert _hit(mongo_store, "forced", 1)[0]
    assert not _hit(mongo_store, "forced", 1)[0]
