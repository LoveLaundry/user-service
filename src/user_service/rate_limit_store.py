"""Distributed fixed-window rate-limit counters.

MongoDB is the shared store so limits hold across serverless instances;
a bounded in-memory fallback keeps limiting active during a DB outage.
Set ``RATE_LIMIT_STORE=memory`` to force the local path (tests/dev).
"""
import asyncio
import logging
import os
import time
from datetime import datetime, timezone

from pymongo import ReturnDocument

logger = logging.getLogger(__name__)

_MEMORY_MAX_KEYS = 20000


def _mongo_enabled() -> bool:
    return os.getenv("RATE_LIMIT_STORE", "mongo").strip().lower() != "memory"


class RateLimitStore:
    """Fixed-window hit counter. ``hit`` returns ``(allowed, retry_after)``.

    The collection handle is resolved lazily so tests can swap it after
    import, pymongo calls run in a worker thread to keep the event loop
    free, and the in-memory fallback is per-instance (it mirrors the
    pre-shared-store behaviour).
    """

    def __init__(self, collection=None):
        self._collection = collection
        self._mem: dict[str, list] = {}

    def _coll(self):
        if self._collection is not None:
            return self._collection
        from .database.main_db import rate_limit_counters_collection

        return rate_limit_counters_collection

    async def hit(self, key: str, limit: int, window_seconds: int = 60):
        if _mongo_enabled():
            try:
                return await asyncio.to_thread(
                    self._mongo_hit, key, limit, window_seconds
                )
            except Exception:
                logger.exception("rate-limit store unavailable; using memory fallback")
        return self._memory_hit(key, limit, window_seconds)

    def _mongo_hit(self, key: str, limit: int, window_seconds: int):
        now = time.time()
        window_id = int(now // window_seconds)
        doc_key = f"{key}:{window_id}"
        expire_at = datetime.fromtimestamp(
            (window_id + 2) * window_seconds, tz=timezone.utc
        )
        coll = self._coll()
        doc = coll.find_one_and_update(
            {"_id": doc_key},
            {
                "$inc": {"count": 1},
                "$setOnInsert": {"expire_at": expire_at},
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        count = int((doc or {}).get("count", 1))
        if count <= limit:
            return True, 0.0
        retry_after = max(1.0, (window_id + 1) * window_seconds - now)
        return False, retry_after

    def _memory_hit(self, key: str, limit: int, window_seconds: int):
        """Bounded local fallback — same fixed-window semantics as Mongo."""
        now = time.time()
        window_id = int(now // window_seconds)
        mem = self._mem
        if len(mem) > _MEMORY_MAX_KEYS:
            for stale in [k for k, v in mem.items() if v[0] != window_id]:
                del mem[stale]
            if len(mem) > _MEMORY_MAX_KEYS:
                mem.clear()
        entry = mem.get(key)
        if entry is None or entry[0] != window_id:
            entry = [window_id, 0]
            mem[key] = entry
        entry[1] += 1
        if entry[1] <= limit:
            return True, 0.0
        retry_after = max(1.0, (window_id + 1) * window_seconds - now)
        return False, retry_after
