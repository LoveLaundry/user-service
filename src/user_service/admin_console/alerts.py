"""Optional external admin alerts (webhook; Slack-compatible text).

- disabled unless ADMIN_ALERT_WEBHOOK_URL is set
- payload is minimized + redacted; never includes secrets, recovery codes,
  passwords, tokens, connection strings, or tenant data
- webhook URL itself is never logged or returned
"""
from __future__ import annotations

import os
from typing import Any

# Conservative allow-list; expand only after data-protection review.
ALERT_ACTIONS = {
    "admin.mfa_recovery_codes_expiry_warning",
    "admin.mfa_verify_failed",
    "admin.mfa_setup_failed",
    "admin.mfa_disable_failed",
    "admin.mfa_recover_failed",
    "admin.mfa_recover_unavailable",
    "admin.mfa_recover",
}


def send_alert(entry: dict[str, Any], *, timeout: float = 3.0) -> bool:
    url = (os.getenv("ADMIN_ALERT_WEBHOOK_URL") or "").strip()
    if not url:
        return False
    action = str(entry.get("action") or "")
    if action not in ALERT_ACTIONS:
        return False
    reveal_reason = entry.get("reveal_reason")
    safe = {
        "ts": entry.get("ts"),
        "action": action,
        "reveal_reason": reveal_reason,
        "route": entry.get("route"),
        # entity/database names are safe identifiers; omit tenant/admin/ip.
        "database": entry.get("database"),
        "entity": entry.get("entity"),
    }
    text = f"Platform admin alert: {action}"
    if reveal_reason:
        text += f" ({reveal_reason})"
    payload = {"text": text, "event": safe}
    try:
        import httpx
        httpx.post(url, json=payload, timeout=timeout)
        return True
    except Exception:
        return False
