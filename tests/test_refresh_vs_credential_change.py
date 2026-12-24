"""CONTRACT.md §9 rule 8: a refresh still in flight when a login, logout or close happens does
not bring the earlier session back. The refresh response is held on the wire by events; there are
no sleeps."""

from __future__ import annotations

import asyncio
import base64
import json
import threading
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient

BASE_URL = "https://example.test"
TIMEOUT = 10


def token(who: str) -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claims = {"sub": who, "tenant_id": "t-1", "org_id": "o-1", "jti": who, "exp": 9999999999}
    return f"{part({'alg': 'EdDSA'})}.{part(claims)}.sig"


def session_response(who: str, **extra: Any) -> httpx.Response:
    return httpx.Response(
        200,
        json={"user": {"id": who}, "session_id": who, "expires_in": 900, **extra},
        headers=[
            ("set-cookie", f"axiam_access={token(who)}; Path=/"),
            ("set-cookie", f"axiam_refresh=refresh-{who}; Path=/api/v1/auth/refresh"),
            ("x-csrf-token", f"csrf-{who}"),
        ],
    )


class Server:
    """A login route that signs in ``first`` then ``second``, a held refresh and a check."""

    def __init__(self, router: respx.MockRouter, *, hold: Any) -> None:
        logins = iter(["first", "second"])
        router.post(f"{BASE_URL}/api/v1/auth/login").mock(
            side_effect=lambda request: session_response(next(logins))
        )
        self.refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(side_effect=hold)
        router.post(f"{BASE_URL}/api/v1/auth/logout").mock(return_value=httpx.Response(204))
        self.check = router.post(f"{BASE_URL}/api/v1/authz/check").mock(
            return_value=httpx.Response(200, json={"allowed": True})
        )


def jar(client: Any) -> dict[str, str]:
    return {c.name: c.value for c in client._session._cookies.jar}


def assert_only_second(client: Any) -> None:
    assert jar(client) == {"axiam_access": token("second"), "axiam_refresh": "refresh-second"}
    assert client._session.refresh_guard.cached_access_token() == token("second")


def assert_nothing_held(client: Any) -> None:
    assert jar(client) == {}
    assert client._session.refresh_guard.cached_access_token() is None
    assert client._session.refresh_guard.cached_refresh_token() is None
    assert client._session._get_csrf_token() is None


class Held:
    """A sync refresh route that answers only once released."""

    def __init__(self, status: int = 200) -> None:
        self.started, self.release = threading.Event(), threading.Event()
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.started.set()
        assert self.release.wait(TIMEOUT)
        if self.status != 200:
            return httpx.Response(self.status, headers=[("set-cookie", "axiam_access=; Path=/")])
        return session_response("stale")


def run(target: Any, results: list[Any]) -> threading.Thread:
    def call() -> None:
        try:
            results.append(target())
        except BaseException as exc:  # noqa: BLE001 - the outcome under test
            results.append(exc)

    thread = threading.Thread(target=call)
    thread.start()
    return thread


@pytest.mark.parametrize("change", ["login", "logout", "close"])
@pytest.mark.parametrize("status", [200, 401])
def test_a_late_refresh_is_discarded(
    respx_mock: respx.MockRouter, change: str, status: int
) -> None:
    held = Held(status)
    server = Server(respx_mock, hold=held)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    client.login("a@example.test", "pw")

    results: list[Any] = []
    caller = run(client.refresh, results)
    assert held.started.wait(TIMEOUT)
    if change == "login":
        client.login("b@example.test", "pw")
    elif change == "logout":
        client.logout()
    else:
        client.close()
    held.release.set()
    caller.join(TIMEOUT)

    assert [type(r) for r in results] == [AuthError]
    if change == "login":
        assert_only_second(client)
        assert client.check_access("read", "r").allowed
        sent = server.check.calls.last.request
        assert token("second") in sent.headers["cookie"]
        assert sent.headers["x-csrf-token"] == "csrf-second"
    else:
        assert_nothing_held(client)
    if change == "logout":
        with pytest.raises(AuthError):
            client.check_access("read", "r")
        assert server.check.call_count == 0


def test_the_late_response_is_never_in_the_shared_jar(respx_mock: respx.MockRouter) -> None:
    """The HTTP library stores a response's cookies on receipt, so the refresh must not be sent
    on a transport that holds the session's jar: nothing of it may appear even before the SDK
    judges the response."""
    held = Held()
    Server(respx_mock, hold=held)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    client.login("a@example.test", "pw")
    seen: list[dict[str, str]] = []
    original = client._commit_refresh

    def commit(*args: Any) -> Any:
        seen.append(jar(client))
        return original(*args)

    client._commit_refresh = commit  # type: ignore[method-assign]
    held.release.set()
    client.refresh()

    assert seen[0]["axiam_access"] == token("first")
    assert jar(client)["axiam_access"] == token("stale")


def test_a_request_is_not_replayed_under_the_new_session(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock, hold=[session_response("stale")])
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    client.login("a@example.test", "pw")

    def answer_after_another_login(request: httpx.Request) -> httpx.Response:
        client.login("b@example.test", "pw")
        return httpx.Response(401)

    server.check.mock(side_effect=answer_after_another_login)
    with pytest.raises(AuthError):
        client.check_access("read", "r")
    assert server.check.call_count == 1
    assert server.refresh.call_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["login", "logout", "aclose"])
async def test_async_late_refresh_is_discarded_for_every_waiter(
    respx_mock: respx.MockRouter, change: str
) -> None:
    started, release = asyncio.Event(), asyncio.Event()

    async def held(request: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.wait_for(release.wait(), TIMEOUT)
        return session_response("stale")

    server = Server(respx_mock, hold=held)
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme")
    await client.login("a@example.test", "pw")

    callers = [asyncio.ensure_future(client.refresh()) for _ in range(3)]
    await asyncio.wait_for(started.wait(), TIMEOUT)
    if change == "login":
        await client.login("b@example.test", "pw")
    else:
        await getattr(client, change)()
    release.set()
    results = await asyncio.gather(*callers, return_exceptions=True)

    assert [type(r) for r in results] == [AuthError] * 3
    assert server.refresh.call_count == 1
    if change == "login":
        assert_only_second(client)
        assert (await client.check_access("read", "r")).allowed
        assert token("second") in server.check.calls.last.request.headers["cookie"]
    else:
        assert_nothing_held(client)
    if change == "logout":
        with pytest.raises(AuthError):
            await client.check_access("read", "r")
        assert server.check.call_count == 0
