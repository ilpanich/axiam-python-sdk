"""CONTRACT.md §27.4 rule 1: ``platform.health``, ``platform.ready`` and
``privacy.cancel_delete`` need no session."""

from __future__ import annotations

import asyncio
import secrets
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient, NetworkError

BASE_URL = "https://example.test"
_CALLS = [
    ("/health", lambda c: c.platform.health()),
    ("/ready", lambda c: c.platform.ready()),
    (
        "/api/v1/auth/account/delete/cancel",
        lambda c: c.privacy.cancel_delete("t" + secrets.token_hex(16)),
    ),
]


def _answer(path: str) -> httpx.Response:
    if path.endswith("cancel"):
        return httpx.Response(204)
    return httpx.Response(200, json={"status": "ok", "database": "ok", "profile": "full"})


def _client() -> AxiamClient:
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
    # A cookie left over that is no session of its own.
    client._session.sync_client.cookies.set("axiam_refresh", secrets.token_hex(8))
    return client


def _sent_bare(route: respx.Route) -> None:
    assert route.call_count == 1
    headers = route.calls[0].request.headers
    assert "authorization" not in headers
    assert not headers.get("cookie")


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_it_reaches_the_server_without_a_session(path: str, call: Any) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(url__startswith=f"{BASE_URL}{path}").mock(return_value=_answer(path))
        with _client() as client:
            call(client)
    _sent_bare(route)


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_so_does_the_async_client(path: str, call: Any) -> None:
    async def run() -> respx.Route:
        with respx.mock(assert_all_called=False) as router:
            route = router.get(url__startswith=f"{BASE_URL}{path}").mock(return_value=_answer(path))
            async with AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme") as client:
                client._session.async_client.cookies.set("axiam_refresh", secrets.token_hex(8))
                await call(client)
            return route

    _sent_bare(asyncio.run(run()))


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_a_401_starts_no_refresh(path: str, call: Any) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(url__startswith=f"{BASE_URL}{path}").mock(return_value=httpx.Response(401))
        with _client() as client:
            with pytest.raises(AuthError):
                call(client)
        assert len(router.calls) == 1


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_a_closed_client_still_refuses(path: str, call: Any) -> None:
    with respx.mock(assert_all_called=False) as router:
        client = _client()
        client.close()
        with pytest.raises(NetworkError):
            call(client)
        assert not router.calls


def test_another_operation_is_still_refused_without_a_wire_call() -> None:
    with respx.mock(assert_all_called=False) as router:
        with _client() as client:
            with pytest.raises(AuthError):
                client.users.list()
        assert not router.calls


def _signs_in(path: str) -> httpx.Response:
    """An answer that tries to hand the client a session."""
    answer = _answer(path)
    for name in ("axiam_access", "axiam_refresh"):
        answer.headers = httpx.Headers(
            [
                *answer.headers.multi_items(),
                ("set-cookie", f"{name}={secrets.token_hex(8)}; Path=/"),
            ]
        )
    answer.headers["X-CSRF-Token"] = secrets.token_hex(8)
    return answer


def _mount(router: respx.MockRouter, path: str) -> None:
    router.get(url__startswith=f"{BASE_URL}{path}").mock(return_value=_signs_in(path))
    router.get(f"{BASE_URL}/health").mock(return_value=_signs_in("/health"))


def _unchanged(client: Any, router: respx.MockRouter, sent: int) -> None:
    assert client._session._csrf_token is None
    assert router.calls.last.request.url.path == "/health"
    headers = router.calls.last.request.headers
    assert not headers.get("cookie") or "axiam_" not in headers["cookie"]
    assert "x-csrf-token" not in headers
    assert len(router.calls) == sent


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_its_answer_signs_nobody_in(path: str, call: Any) -> None:
    with respx.mock(assert_all_called=False) as router:
        _mount(router, path)
        with AxiamClient(base_url=BASE_URL, tenant_slug="acme") as client:
            call(client)
            with pytest.raises(AuthError):
                client.privacy.list_consents()
            client.platform.health()
            _unchanged(client, router, 2)


@pytest.mark.parametrize(("path", "call"), _CALLS)
def test_nor_does_it_on_the_async_client(path: str, call: Any) -> None:
    async def run() -> None:
        with respx.mock(assert_all_called=False) as router:
            _mount(router, path)
            async with AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme") as client:
                await call(client)
                with pytest.raises(AuthError):
                    await client.privacy.list_consents()
                await client.platform.health()
                _unchanged(client, router, 2)

    asyncio.run(run())
