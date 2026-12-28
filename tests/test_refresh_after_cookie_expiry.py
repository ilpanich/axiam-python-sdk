"""The server gives ``axiam_access`` a ``Max-Age`` equal to the token's lifetime, so after it the
cookie is no longer sent while ``axiam_refresh`` lives on. Refresh must still work then: the
tenant and organization of the session are still known. The clock is moved, nothing sleeps."""

from __future__ import annotations

import base64
import http.cookiejar
import json
import time
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient, NetworkError

BASE_URL = "https://example.test"
LIFETIME = 900


def token(number: int) -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claims = {
        "sub": "u",
        "tenant_id": "t-1",
        "org_id": "o-1",
        "jti": str(number),
        "exp": 9999999999,
    }
    return f"{part({'alg': 'EdDSA'})}.{part(claims)}.sig"


def session_response(number: int) -> httpx.Response:
    return httpx.Response(
        200,
        json={"user": {"id": "u"}, "session_id": "s", "expires_in": LIFETIME},
        headers=[
            ("set-cookie", f"axiam_access={token(number)}; Path=/; Max-Age={LIFETIME}"),
            (
                "set-cookie",
                f"axiam_refresh=refresh-{number}; Path=/api/v1/auth/refresh; Max-Age=2592000",
            ),
            ("x-csrf-token", f"csrf-{number}"),
        ],
    )


class Server:
    def __init__(self, router: respx.MockRouter) -> None:
        self.issued = 1
        for path in ("login", "mfa/verify"):
            router.post(f"{BASE_URL}/api/v1/auth/{path}").mock(
                side_effect=lambda request: session_response(1)
            )
        router.post(f"{BASE_URL}/api/v1/auth/logout").mock(return_value=httpx.Response(204))
        self.refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(side_effect=self._renew)
        self.check = router.post(f"{BASE_URL}/api/v1/authz/check").mock(side_effect=self._check)

    def _renew(self, request: httpx.Request) -> httpx.Response:
        assert "axiam_refresh=" in request.headers.get("cookie", "")
        assert json.loads(request.content) == {"tenant_id": "t-1", "org_id": "o-1"}
        self.issued += 1
        return session_response(self.issued)

    def _check(self, request: httpx.Request) -> httpx.Response:
        if "axiam_access=" not in request.headers.get("cookie", ""):
            return httpx.Response(401)
        return httpx.Response(200, json={"allowed": True})


def expire_access_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    later = time.time() + LIFETIME + 1
    monkeypatch.setattr(http.cookiejar.time, "time", lambda: later)


def sign_in(client: AxiamClient, kind: str) -> None:
    if kind == "login":
        client.login("a@example.test", "pw")
    else:
        client.verify_mfa("mfa-token", "123456")


@pytest.mark.parametrize("kind", ["login", "verify_mfa"])
def test_automatic_refresh_after_the_access_cookie_expired(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    server = Server(respx_mock)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    sign_in(client, kind)
    expire_access_cookie(monkeypatch)

    assert client.check_access("read", "r").allowed
    assert "axiam_access" not in server.check.calls[0].request.headers.get("cookie", "")
    assert server.refresh.call_count == 1


def test_explicit_refresh_after_the_access_cookie_expired(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(respx_mock)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    client.login("a@example.test", "pw")
    expire_access_cookie(monkeypatch)

    client.refresh()
    assert server.refresh.call_count == 1


async def test_async_refresh_after_the_access_cookie_expired(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(respx_mock)
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme")
    await client.login("a@example.test", "pw")
    expire_access_cookie(monkeypatch)

    assert (await client.check_access("read", "r")).allowed
    assert "axiam_access" not in server.check.calls[0].request.headers.get("cookie", "")
    assert server.refresh.call_count == 1


@pytest.mark.parametrize("end", ["logout", "close"])
def test_no_refresh_after_logout_or_close(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    server = Server(respx_mock)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    client.login("a@example.test", "pw")
    expire_access_cookie(monkeypatch)

    getattr(client, end)()
    with pytest.raises((AuthError, NetworkError)):
        client.refresh()
    # A logout with an expired access cookie renews it once, privately, to end the session at
    # the server (§9 rule 9); neither ending leaves the client able to refresh.
    assert server.refresh.call_count == (1 if end == "logout" else 0)
