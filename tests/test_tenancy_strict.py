"""Phase 3.16: tenancy helpers fail closed on unstamped documents unless
the ALLOW_LEGACY_UNSTAMPED migration flag is set."""
import pytest
from fastapi import HTTPException

from user_service.tenancy import (
    LOVE_LAUNDRY_ID,
    assert_same_laundry,
    laundry_match,
)


def test_strict_mode_hides_unstamped_documents(monkeypatch):
    monkeypatch.delenv("ALLOW_LEGACY_UNSTAMPED", raising=False)
    assert laundry_match(LOVE_LAUNDRY_ID) == {"laundry_id": LOVE_LAUNDRY_ID}
    with pytest.raises(HTTPException) as exc:
        assert_same_laundry({"_id": "x"}, LOVE_LAUNDRY_ID)
    assert exc.value.status_code == 404
    assert_same_laundry({"laundry_id": LOVE_LAUNDRY_ID}, LOVE_LAUNDRY_ID)


def test_legacy_flag_restores_unstamped_fallback(monkeypatch):
    monkeypatch.setenv("ALLOW_LEGACY_UNSTAMPED", "1")
    assert "$or" in laundry_match(LOVE_LAUNDRY_ID)
    assert_same_laundry({"_id": "x"}, LOVE_LAUNDRY_ID)
