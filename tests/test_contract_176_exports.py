"""CONTRACT §27.8 "Raw bodies" (contract 1.76): the two exports return their content; and §8b:
no error repeats a broker URL."""

from __future__ import annotations

import asyncio
import http.server
import secrets
import threading
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

from axiam_sdk import NetworkError
from axiam_sdk.amqp import aio_pika_dialer
from axiam_sdk.management import NotFoundError
from tests.management_support import (
    BASE_URL,
    EXAMPLE_ID,
    ORG_ID,
    with_async_client,
    with_client,
)

EXPORT = '{"name":"Zoë"}\n{"name":"é"}\n'.encode()
DOWNLOAD = "/api/v1/account/export/tok"
AUDIT = f"/api/v1/organizations/{ORG_ID}/tenants/{EXAMPLE_ID}/audit-export"
_CALLS = [
    ("GET", DOWNLOAD, lambda c: c.privacy.download_export("tok")),
    ("POST", AUDIT, lambda c: c.tenants.export_audit(EXAMPLE_ID)),
]


@pytest.mark.parametrize(("method", "path", "call"), _CALLS)
@pytest.mark.parametrize("body", [EXPORT, b""])
def test_an_export_returns_the_body_as_received(
    method: str, path: str, call: Any, body: bytes
) -> None:
    with with_client() as (router, client):
        router.request(method, f"{BASE_URL}{path}").mock(
            return_value=httpx.Response(200, content=body)
        )
        assert call(client) == body


@pytest.mark.parametrize(("method", "path", "call"), _CALLS)
def test_the_async_client_returns_it_too(method: str, path: str, call: Any) -> None:
    async def run() -> bytes:
        async with with_async_client() as (router, client):
            router.request(method, f"{BASE_URL}{path}").mock(
                return_value=httpx.Response(200, content=EXPORT)
            )
            return await call(client)  # type: ignore[no-any-return]

    assert asyncio.run(run()) == EXPORT


@pytest.mark.parametrize(("method", "path", "call"), _CALLS)
def test_a_404_maps_as_usual(method: str, path: str, call: Any) -> None:
    with with_client() as (router, client):
        router.request(method, f"{BASE_URL}{path}").mock(
            return_value=httpx.Response(404, json={"error": "not_found", "message": "gone"})
        )
        with pytest.raises(NotFoundError, match="gone"):
            call(client)


def test_download_export_is_one_request_on_a_503() -> None:
    with with_client() as (router, client):
        route = router.get(f"{BASE_URL}{DOWNLOAD}").mock(return_value=httpx.Response(503))
        with pytest.raises(NetworkError):
            client.privacy.download_export("tok")
        assert route.call_count == 1


def test_download_export_is_one_request_on_a_503_of_the_async_client() -> None:
    async def run() -> int:
        async with with_async_client() as (router, client):
            route = router.get(f"{BASE_URL}{DOWNLOAD}").mock(return_value=httpx.Response(503))
            with pytest.raises(NetworkError):
                await client.privacy.download_export("tok")
            return int(route.call_count)

    assert asyncio.run(run()) == 1


@contextmanager
def _breaking_off(part: bytes) -> Iterator[tuple[str, list[str]]]:
    """A real socket: a body shorter than its ``Content-Length``, then the connection closes."""
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "4096")
            self.end_headers()
            self.wfile.write(part)
            self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", seen
    finally:
        server.shutdown()
        server.server_close()


def test_a_broken_download_is_one_request_and_a_network_error_without_the_part() -> None:
    marker = "m" + secrets.token_hex(8)
    with _breaking_off(marker.encode()) as (origin, seen), with_client() as (router, client):
        router.route(host="127.0.0.1").pass_through()
        client._session.base_url = origin
        client._session.sync_client.base_url = origin
        with pytest.raises(NetworkError) as caught:
            client.privacy.download_export("tok")
    assert len(seen) == 1
    assert marker not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize(
    "url",
    [
        "amqp://axiam:{pw}@broker.example.test:5672/",
        "amqps://axiam:{pw}/broker@example.test",
        "amqps://axiam:{pw}@broker.example.test:notaport/",
    ],
)
def test_no_error_repeats_a_broker_url(url: str) -> None:
    password = "p" + secrets.token_hex(12)

    async def run() -> None:
        dial = aio_pika_dialer(url.format(pw=password))
        await asyncio.wait_for(dial(), 10)

    with pytest.raises(Exception) as caught:
        asyncio.run(run())
    text = "".join(traceback.format_exception(caught.value))
    assert password not in text
    assert caught.value.__context__ is None


def _rendered(error: BaseException) -> str:
    """Everything an application could print of ``error``: chain, context and debug forms."""
    seen: list[str] = []
    link: BaseException | None = error
    while link is not None:
        seen += [str(link), repr(link), repr(vars(link))]
        link = link.__cause__ or link.__context__
    return "".join(seen + traceback.format_exception(error))


@pytest.mark.parametrize(
    "fault", [httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadTimeout]
)
def test_no_error_of_a_download_holds_the_token(fault: type[httpx.TransportError]) -> None:
    token = "t" + secrets.token_hex(16)

    def fail(request: httpx.Request) -> httpx.Response:
        raise fault(f"failed for {request.url}", request=request)

    with with_client() as (router, client):
        router.get(f"{BASE_URL}/api/v1/account/export/{token}").mock(side_effect=fail)
        with pytest.raises(NetworkError) as caught:
            client.privacy.download_export(token)
    assert token not in _rendered(caught.value)


@pytest.mark.parametrize("fault", [httpx.ConnectError, httpx.ReadTimeout])
def test_no_error_of_an_async_download_holds_the_token(
    fault: type[httpx.TransportError],
) -> None:
    token = "t" + secrets.token_hex(16)

    def fail(request: httpx.Request) -> httpx.Response:
        raise fault(f"failed for {request.url}", request=request)

    async def run() -> BaseException:
        async with with_async_client() as (router, client):
            router.get(f"{BASE_URL}/api/v1/account/export/{token}").mock(side_effect=fail)
            with pytest.raises(NetworkError) as caught:
                await client.privacy.download_export(token)
            return caught.value

    assert token not in _rendered(asyncio.run(run()))


_SECRET_URL_CALLS = [
    ("/api/v1/auth/reset/context", lambda c, t: c.password_reset_context(token=t)),
    ("/api/v1/auth/account/delete/cancel", lambda c, t: c.privacy.cancel_delete(t)),
    ("/api/v1/account/export/", lambda c, t: c.privacy.download_export(t)),
]
_FAULTS = [httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadTimeout]


def _failing(fault: type[httpx.TransportError]) -> Any:
    def fail(request: httpx.Request) -> httpx.Response:
        raise fault(f"failed for {request.url}", request=request)

    return fail


@pytest.mark.parametrize(("path", "call"), _SECRET_URL_CALLS)
@pytest.mark.parametrize("fault", _FAULTS)
def test_no_error_of_a_secret_url_call_holds_the_token(
    path: str, call: Any, fault: type[httpx.TransportError]
) -> None:
    token = "t" + secrets.token_hex(16)
    with with_client() as (router, client):
        router.get(url__startswith=f"{BASE_URL}{path}").mock(side_effect=_failing(fault))
        with pytest.raises(NetworkError) as caught:
            call(client, token)
    assert token not in _rendered(caught.value)


@pytest.mark.parametrize(("path", "call"), _SECRET_URL_CALLS)
@pytest.mark.parametrize("fault", _FAULTS)
def test_nor_of_the_async_client(path: str, call: Any, fault: type[httpx.TransportError]) -> None:
    token = "t" + secrets.token_hex(16)

    async def run() -> BaseException:
        async with with_async_client() as (router, client):
            router.get(url__startswith=f"{BASE_URL}{path}").mock(side_effect=_failing(fault))
            with pytest.raises(NetworkError) as caught:
                await call(client, token)
            return caught.value

    assert token not in _rendered(asyncio.run(run()))


def test_cancel_delete_is_one_request_on_a_503() -> None:
    with with_client() as (router, client):
        route = router.get(url__startswith=f"{BASE_URL}/api/v1/auth/account/delete/cancel").mock(
            return_value=httpx.Response(503)
        )
        with pytest.raises(NetworkError):
            client.privacy.cancel_delete("t" + secrets.token_hex(16))
    assert route.call_count == 1
