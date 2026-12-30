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
