"""httpOnly session cookie auth (Phase 4.24).

The JWT used to live only in ``localStorage`` where any XSS payload could
read it. Login endpoints now also set an httpOnly ``ll_session`` cookie and
every auth dependency accepts it as a Bearer alternative. These tests pin
both halves: the cookie is issued correctly, and cookie-only requests
authenticate.
"""
import jwt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request
from starlette.responses import Response

from user_service import client_accounts as ca
from user_service.auth_helper import (
    apply_session_cookie,
    create_access_token,
    get_current_user,
    token_from_request,
)
from user_service.ll_common.auth import SESSION_COOKIE_NAME

SECRET = __import__("os").environ["JWT_SECRET"]


def _request(headers=None, cookies=None, scheme="http"):
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    for key, value in (cookies or {}).items():
        raw.append((b"cookie", f"{key}={value}".encode()))
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": raw,
            "scheme": scheme,
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 5000),
        }
    )


# ── token_from_request ────────────────────────────────────────────────────


def test_bearer_header_wins_over_cookie():
    request = _request(
        headers={"Authorization": "Bearer header-token"},
        cookies={SESSION_COOKIE_NAME: "cookie-token"},
    )
    assert token_from_request(request) == "header-token"


def test_cookie_is_the_fallback():
    request = _request(cookies={SESSION_COOKIE_NAME: "cookie-token"})
    assert token_from_request(request) == "cookie-token"


def test_no_credential_returns_none():
    assert token_from_request(_request()) is None
    assert token_from_request(_request(headers={"Authorization": "Basic abc"})) is None


# ── cookie attributes ────────────────────────────────────────────────────


def test_cookie_is_httponly_and_lax_on_http():
    response = Response()
    apply_session_cookie(response, _request(scheme="http"), "tok")
    cookie = response.headers["set-cookie"]
    assert SESSION_COOKIE_NAME in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=lax" in cookie
    assert "Secure" not in cookie


def test_cookie_is_secure_on_https():
    response = Response()
    apply_session_cookie(response, _request(scheme="https"), "tok")
    assert "Secure" in response.headers["set-cookie"]


# ── staff session dependency ─────────────────────────────────────────────


def test_get_current_user_accepts_the_cookie():
    # No auth_id claim: the dependency skips the account reload, which is
    # exactly the path a stateless token check takes.
    token = create_access_token({"user_id": "u1", "role": "STAFF"})
    payload = get_current_user(_request(cookies={SESSION_COOKIE_NAME: token}))
    assert payload["user_id"] == "u1"


def test_get_current_user_still_accepts_bearer():
    token = create_access_token({"user_id": "u2", "role": "STAFF"})
    payload = get_current_user(
        _request(headers={"Authorization": f"Bearer {token}"})
    )
    assert payload["user_id"] == "u2"


def test_get_current_user_rejects_missing_credentials():
    with pytest.raises(HTTPException) as exc:
        get_current_user(_request())
    assert exc.value.status_code == 401


# ── client session dependency ────────────────────────────────────────────


def _client_doc(mocked_db, **kw):
    return ca.create_client_account(
        laundry_id=kw.pop("laundry_id", "lovelaundry"),
        client_name=kw.pop("client_name", "Cinnamon Grand"),
        auth_id=kw.pop("auth_id", "cinnamon"),
        user_name=kw.pop("user_name", "Front Desk"),
        password=kw.pop("password", "hotelpass1"),
        **kw,
    )


def test_client_session_accepts_the_cookie(mocked_db):
    doc = _client_doc(mocked_db)
    token = ca.build_client_token(doc)
    session = ca.get_client_session(_request(cookies={SESSION_COOKIE_NAME: token}))
    assert session["client_scope"]["client_name"] == "Cinnamon Grand"
    assert session["client_scope"]["laundry_id"] == "lovelaundry"


def test_client_session_rejects_a_staff_token_in_the_cookie(mocked_db):
    staff_token = create_access_token({"user_id": "u1", "role": "STAFF"})
    with pytest.raises(HTTPException) as exc:
        ca.get_client_session(_request(cookies={SESSION_COOKIE_NAME: staff_token}))
    assert exc.value.status_code == 403


# ── end-to-end through the app ───────────────────────────────────────────


@pytest.fixture()
def client(mocked_db):
    from user_service.main import app

    return TestClient(app)


def _staff_user(repo):
    return repo.create(
        {
            "user_name": "Cookie User",
            "email": "cookie@example.com",
            "password": "s3cret-pass",
            "auth_id": "auth-cookie",
            "employee_id": "EMP-CK1",
            "role_id": "STAFF",
            "mobile_number": "0771234888",
        }
    )


def test_staff_login_sets_cookie_and_cookie_alone_authenticates(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    _staff_user(repo)

    response = client.post(
        "/auth/login", json={"username": "auth-cookie", "password": "s3cret-pass"}
    )
    assert response.status_code == 200, response.text
    set_cookie = response.headers.get("set-cookie", "")
    assert SESSION_COOKIE_NAME in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie

    # TestClient keeps the cookie jar: a request with NO Authorization header
    # must still authenticate — that is the whole point of the cookie.
    status = client.get("/auth/status")
    assert status.status_code == 200, status.text
    assert status.json()["auth_id"] == "auth-cookie"


def test_client_login_sets_cookie_and_cookie_alone_authenticates(client, mocked_db):
    _client_doc(mocked_db)

    response = client.post(
        "/client/auth/login",
        json={"auth_id": "cinnamon", "password": "hotelpass1", "client_type": "HOTEL"},
    )
    assert response.status_code == 200, response.text
    set_cookie = response.headers.get("set-cookie", "")
    assert SESSION_COOKIE_NAME in set_cookie
    assert "HttpOnly" in set_cookie

    status = client.get("/client/auth/status")
    assert status.status_code == 200, status.text
    assert status.json()["client_name"] == "Cinnamon Grand"


def test_client_refresh_rotates_the_cookie(client, mocked_db):
    _client_doc(mocked_db)
    login = client.post(
        "/client/auth/login",
        json={"auth_id": "cinnamon", "password": "hotelpass1", "client_type": "HOTEL"},
    )
    assert login.status_code == 200

    refresh = client.post("/client/auth/refresh")
    assert refresh.status_code == 200, refresh.text
    assert SESSION_COOKIE_NAME in refresh.headers.get("set-cookie", "")


def test_staff_refresh_rotates_the_cookie(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    _staff_user(repo)
    login = client.post(
        "/auth/login", json={"username": "auth-cookie", "password": "s3cret-pass"}
    )
    assert login.status_code == 200

    refresh = client.post("/auth/refresh")
    assert refresh.status_code == 200, refresh.text
    assert SESSION_COOKIE_NAME in refresh.headers.get("set-cookie", "")


def test_logout_clears_the_cookie(client, mocked_db):
    _client_doc(mocked_db)
    login = client.post(
        "/client/auth/login",
        json={"auth_id": "cinnamon", "password": "hotelpass1", "client_type": "HOTEL"},
    )
    assert login.status_code == 200
    assert client.cookies.get(SESSION_COOKIE_NAME)

    logout = client.post("/client/auth/logout")
    assert logout.status_code == 200
    # The jar is empty afterwards and the status endpoint now rejects.
    assert client.cookies.get(SESSION_COOKIE_NAME) is None
    status = client.get("/client/auth/status")
    assert status.status_code == 401


def test_staff_logout_clears_the_cookie(client, mocked_db):
    from user_service.repository_factory import get_repository

    repo = next(get_repository())
    _staff_user(repo)
    login = client.post(
        "/auth/login", json={"username": "auth-cookie", "password": "s3cret-pass"}
    )
    assert login.status_code == 200
    assert client.cookies.get(SESSION_COOKIE_NAME)

    logout = client.post("/auth/logout")
    assert logout.status_code == 200
    assert client.cookies.get(SESSION_COOKIE_NAME) is None
    assert client.get("/auth/status").status_code == 401


def test_cookie_token_is_still_a_valid_jwt(client, mocked_db):
    """The cookie carries the same signed JWT the body returns — no second
    credential format to keep in sync."""
    _client_doc(mocked_db)
    response = client.post(
        "/client/auth/login",
        json={"auth_id": "cinnamon", "password": "hotelpass1", "client_type": "HOTEL"},
    )
    body_token = response.json()["access_token"]
    cookie_token = client.cookies.get(SESSION_COOKIE_NAME)
    assert cookie_token == body_token
    jwt.decode(cookie_token, SECRET, algorithms=["HS256"])
