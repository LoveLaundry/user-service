"""Outbox + sync worker skeleton (Phase 4D).

- Write to primary and insert outbox row in SAME transaction (adapter responsibility).
- Worker is state-based and idempotent: re-read from primary, upsert into secondaries if newer.
- Per-target cursor, exponential backoff, dead-letter after N attempts.
- Reads always go to primary; failover is explicit and logged.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
import time


@dataclass
class OutboxEvent:
    id: str
    entity_type: str
    entity_id: str
    tenant_id: str
    op: str  # upsert|delete
    version: int
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    attempts: int = 0
    last_error: Optional[str] = None


class OutboxStore:
    def __init__(self):
        self._events: list[OutboxEvent] = []

    def append(self, event: OutboxEvent) -> None:
        self._events.append(event)

    def pending(self, limit: int = 100) -> list[OutboxEvent]:
        return list(self._events[:limit])

    def ack(self, event_id: str) -> None:
        self._events = [e for e in self._events if e.id != event_id]

    def mark_failed(self, event_id: str, err: str, max_attempts: int = 10) -> None:
        for e in self._events:
            if e.id == event_id:
                e.attempts += 1
                e.last_error = err
                if e.attempts >= max_attempts:
                    # dead-letter: in real impl move to dead_letter table
                    self._events = [x for x in self._events if x.id != event_id]


class SyncWorker:
    def __init__(self, outbox: OutboxStore, primary_reader, secondary_writers: dict[str, Any], max_attempts: int = 10):
        self.outbox = outbox
        self.primary_reader = primary_reader
        self.secondary_writers = secondary_writers
        self.max_attempts = max_attempts

    def process_once(self) -> dict[str, int]:
        stats = {"processed": 0, "failed": 0}
        for event in self.outbox.pending():
            try:
                current = self.primary_reader(event.entity_type, event.entity_id, event.tenant_id)
                for name, writer in self.secondary_writers.items():
                    writer(event, current)  # must be idempotent upsert by (tenant_id, entity_id, version)
                self.outbox.ack(event.id)
                stats["processed"] += 1
            except Exception as e:  # noqa: BLE001
                stats["failed"] += 1
                self.outbox.mark_failed(event.id, str(e), self.max_attempts)
        return stats
