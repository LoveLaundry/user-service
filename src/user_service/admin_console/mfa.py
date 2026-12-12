"""Platform-admin TOTP MFA (pilot).

- per-admin TOTP secret stored encrypted at rest in control-plane `platform_admin_mfa`
- verify code -> issue short-lived access token with mfa_verified=true
- secrets are NEVER returned, logged, or embedded in error messages
"""
from __future__ import annotations
import logging

logger = logging.getLogger(__name__)

from datetime import datetime, timezone
import os
import time
from typing import Any

from .security import verify_totp


def _col():
    from ..database.main_db import _db
    return _db.get_collection("platform_admin_mfa")


def _encrypt_secret(secret: str) -> dict[str, Any]:
    from ..crypto_helper import encrypt_dict
    return encrypt_dict({"secret": secret}, ["secret"])


def _decrypt_secret(doc: dict[str, Any]) -> str:
    from ..crypto_helper import decrypt_dict
    data = decrypt_dict(doc.get("encrypted") or {}, ["secret"])
    return str(data.get("secret") or "")


def provision_admin_totp(admin_id: str, secret_b32: str) -> None:
    """Ops/provisioning helper. Stores encrypted secret. Not exposed via API."""
    _col().update_one(
        {"_id": admin_id},
        {"$set": {"_id": admin_id, "encrypted": _encrypt_secret(secret_b32), "updated_at": datetime.now(timezone.utc).isoformat()}},
        upsert=True,
    )


def provision_admin_totp_verified(admin_id: str, secret_b32: str, code: str) -> bool:
    """Verification-before-activation: only store secret after current TOTP verifies."""
    secret = (secret_b32 or "").strip().replace(" ", "").upper()
    if not admin_id or not secret or not code:
        return False
    try:
        verified = verify_totp(secret, code)
    except (ValueError, __import__("binascii").Error):
        return False
    if not verified:
        return False
    provision_admin_totp(admin_id, secret)
    return True


def has_admin_totp(admin_id: str) -> bool:
    if not admin_id:
        return False
    try:
        return _col().find_one({"_id": admin_id}) is not None
    except Exception:
        return False


def disable_admin_totp(admin_id: str, code: str) -> bool:
    """Remove active MFA secret only after verifying current TOTP."""
    if not verify_admin_totp(admin_id, code):
        return False
    try:
        _col().delete_one({"_id": admin_id})
    except Exception:
        return False
    return True


def _recovery_col():
    from ..database.main_db import _db
    return _db.get_collection("platform_admin_mfa_recovery")


def _hash_recovery_code(code: str) -> str:
    import hashlib
    return hashlib.sha256((code or "").strip().upper().encode("utf-8")).hexdigest()


def provision_admin_recovery_codes(admin_id: str, codes: list[str]) -> None:
    """Store hashed one-time recovery codes. Codes are never returned by HTTP APIs."""
    hashed = [_hash_recovery_code(c) for c in codes if (c or "").strip()]
    created_at = time.time()
    try:
        ttl_days = float(os.getenv("ADMIN_RECOVERY_CODE_TTL_DAYS", "30"))
    except ValueError:
        ttl_days = 30.0
    if ttl_days <= 0:
        ttl_days = 30.0
    expires_at = created_at + ttl_days * 86400
    _recovery_col().update_one(
        {"_id": admin_id},
        {"$set": {"_id": admin_id, "codes": hashed, "created_at": created_at, "expires_at": expires_at}},
        upsert=True,
    )


def consume_admin_recovery_code(admin_id: str, code: str) -> bool:
    if not admin_id or not (code or "").strip():
        return False
    h = _hash_recovery_code(code)
    try:
        doc = _recovery_col().find_one({"_id": admin_id}) or {}
        expires_at = doc.get("expires_at")
        if expires_at is not None and float(expires_at) <= time.time():
            return False
        remaining = list(doc.get("codes") or [])
        if h not in remaining:
            return False
        remaining.remove(h)
        _recovery_col().update_one({"_id": admin_id}, {"$set": {"codes": remaining}})
        return True
    except Exception:
        return False


def clear_admin_recovery_codes(admin_id: str) -> None:
    try:
        _recovery_col().delete_one({"_id": admin_id})
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)


def recovery_codes_expiry(admin_id: str, *, warn_within_days: float | None = None) -> dict[str, Any]:
    """Safe expiry metadata (no secrets); per provisioned recovery-code batch."""
    try:
        doc = _recovery_col().find_one({"_id": admin_id}) or {}
    except Exception:
        doc = {}
    remaining = len(list(doc.get("codes") or []))
    expires_at_raw = doc.get("expires_at")
    expires_at: float | None = None
    try:
        if expires_at_raw is not None:
            expires_at = float(expires_at_raw)
    except (TypeError, ValueError):
        expires_at = None
    if remaining <= 0 or expires_at is None:
        return {
            "recovery_codes_remaining": 0 if remaining <= 0 else remaining,
            "recovery_codes_expires_at": None,
            "recovery_codes_expiring_soon": False,
            "recovery_codes_expired": False,
        }
    if warn_within_days is None:
        try:
            warn_within_days = float(os.getenv("ADMIN_RECOVERY_CODE_EXPIRY_WARNING_DAYS", "7"))
        except ValueError:
            warn_within_days = 7.0
    if warn_within_days <= 0:
        warn_within_days = 7.0
    now = time.time()
    expired = expires_at <= now
    expiring_soon = (not expired) and expires_at <= now + warn_within_days * 86400
    # If expired, actual remaining is zero.
    remaining_effective = 0 if expired else remaining
    return {
        "recovery_codes_remaining": remaining_effective,
        "recovery_codes_expires_at": datetime.fromtimestamp(expires_at, timezone.utc).isoformat(),
        "recovery_codes_expiring_soon": expiring_soon,
        "recovery_codes_expired": expired,
    }


def recovery_codes_remaining(admin_id: str) -> int:
    try:
        doc = _recovery_col().find_one({"_id": admin_id}) or {}
        expires_at = doc.get("expires_at")
        if expires_at is not None and float(expires_at) <= time.time():
            return 0
        return len(list(doc.get("codes") or []))
    except Exception:
        return 0


def reset_admin_totp(admin_id: str) -> None:
    """Remove secret for lost-device reset; re-enrollment required. No audit deletion."""
    try:
        _col().delete_one({"_id": admin_id})
    except Exception:
        logger.warning("non-fatal error suppressed", exc_info=True)


def verify_admin_totp(admin_id: str, code: str) -> bool:
    if not admin_id or not code:
        return False
    try:
        doc = _col().find_one({"_id": admin_id})
        if not doc:
            return False
        secret = _decrypt_secret(doc)
        return verify_totp(secret, code)
    except Exception:
        return False
