"""Per-account and per-IP login throttling with lockout.

Fixed-window failure counters live in the shared ``rate_limit_counters``
collection (same store as the HTTP rate limiter, different key prefix) so
limits hold across serverless instances. Every function fails OPEN on a
store error — a counter outage must never lock users out of the product.
"""
import logging
import time
from datetime import datetime, timezone

from fastapi import HTTPException
from pymongo import ReturnDocument

logger = logging.getLogger(__name__)

ACCOUNT_MAX_FAILURES = 5
ACCOUNT_WINDOW_SECONDS = 600
IP_MAX_FAILURES = 60
IP_WINDOW_SECONDS = 600


def _collection():
    from ..database.main_db import rate_limit_counters_collection

    return rate_limit_counters_collection


def _norm(username: str) -> str:
    return str(username or "").strip().lower()


def _count(key: str, window_seconds: int):
    now = time.time()
    window_id = int(now // window_seconds)
    doc = _collection().find_one(
        {"_id": f"{key}:{window_id}"}, {"count": 1}
    )
    retry_after = max(1.0, (window_id + 1) * window_seconds - now)
    return int((doc or {}).get("count", 0)), retry_after


def _bump(key: str, window_seconds: int) -> None:
    now = time.time()
    window_id = int(now // window_seconds)
    doc_key = f"{key}:{window_id}"
    expire_at = datetime.fromtimestamp(
        (window_id + 2) * window_seconds, tz=timezone.utc
    )
    _collection().find_one_and_update(
        {"_id": doc_key},
        {
            "$inc": {"count": 1},
            "$setOnInsert": {"expire_at": expire_at},
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )


def _reset(key: str, window_seconds: int) -> None:
    window_id = int(time.time() // window_seconds)
    _collection().delete_one({"_id": f"{key}:{window_id}"})


def assert_login_allowed(username: str, ip: str) -> None:
    """Raise 429 when the account or IP failure counter is exhausted.

    Read-only check — the attempt itself is only counted by
    :func:`record_login_failure` so successful sign-ins never accrue.
    """
    try:
        acct_count, acct_retry = _count(
            f"login:acct:{_norm(username)}", ACCOUNT_WINDOW_SECONDS
        )
        ip_count, ip_retry = _count(f"login:ip:{ip}", IP_WINDOW_SECONDS)
    except Exception:
        logger.exception("login throttle check failed; allowing attempt")
        return
    if acct_count >= ACCOUNT_MAX_FAILURES:
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts for this account. Try again later.",
            headers={"Retry-After": str(max(1, int(acct_retry)))},
        )
    if ip_count >= IP_MAX_FAILURES:
        raise HTTPException(
            status_code=429,
            detail="Too many sign-in attempts from this network. Try again later.",
            headers={"Retry-After": str(max(1, int(ip_retry)))},
        )


def record_login_failure(username: str, ip: str) -> None:
    try:
        _bump(f"login:acct:{_norm(username)}", ACCOUNT_WINDOW_SECONDS)
        _bump(f"login:ip:{ip}", IP_WINDOW_SECONDS)
    except Exception:
        logger.exception("login throttle record failed")


def record_login_success(username: str) -> None:
    try:
        _reset(f"login:acct:{_norm(username)}", ACCOUNT_WINDOW_SECONDS)
    except Exception:
        logger.exception("login throttle reset failed")
