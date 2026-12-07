"""App-generated identifiers (ULID strings).

ULIDs are sortable, globally unique, and safe to generate outside the database.
They are stored as plain strings in the domain layer (no DB/ORM types).
"""
from __future__ import annotations

import os
import time


_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _encode_base32(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def new_ulid() -> str:
    """Return a 26-char ULID string (48-bit timestamp + 80-bit randomness)."""
    ts_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    rand = int.from_bytes(os.urandom(10), "big")
    return _encode_base32(ts_ms, 10) + _encode_base32(rand, 16)


def is_ulid(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 26:
        return False
    return all(c in _CROCKFORD for c in value.upper())
