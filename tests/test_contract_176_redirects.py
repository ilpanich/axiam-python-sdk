"""CONTRACT.md §12.1 rule 3 "Reads" (contract 1.76), an answer that is no JSON, and a broker
URL without a readable host (§8b)."""

from __future__ import annotations

import asyncio
import secrets
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AxiamClient, NetworkError, _opaque
from axiam_sdk.amqp._reactor import InsecureReactorUrlError, aio_pika_dialer
from tests._opaque_fake import FakeOpaqueLibrary
from tests.management_support import with_client

BASE_URL = "https://example.test"
TENANT_ID = str(uuid.uuid4())


@contextmanager
def _serve(host: str, status: int, location: str, seen: list[str]) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer((host, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://{host}:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
@pytest.mark.parametrize(
    "read", [lambda c: c.users.list(), lambda c: c.oidc_discover()], ids=["management", "discovery"]
)
def test_a_redirected_read_is_an_error_and_reaches_nothing(
    host: str, read: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    seen: list[str] = []
    elsewhere: list[str] = []
    with _serve(host, 200, "", seen) as target:
        with _serve("127.0.0.1", 302, f"{target}/elsewhere", elsewhere) as base:
            with with_client() as (router, client):
                router.route(host="127.0.0.1").pass_through()
                client._session.base_url = base
                client._session.sync_client.base_url = base
                with pytest.raises(NetworkError) as caught:
                    read(client)
    assert elsewhere and not seen
    assert "/elsewhere" not in f"{caught.value!r} {caught.value}"


def _device(client: Any) -> Any:
    return client.device_authorize(tenant_id=TENANT_ID)


_UNREADABLE = [
    ("/api/v1/auth/opaque/login/start", lambda c: c.login_opaque("ada", secrets.token_hex(8))),
    ("/api/v1/auth/opaque/register/start", lambda c: c.opaque_enrollment(secrets.token_hex(8))),
    ("/oauth2/device_authorization", _device),
]


def _routes(router: respx.MockRouter, path: str, body: str) -> None:
    router.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": BASE_URL,
                "authorization_endpoint": f"{BASE_URL}/oauth2/authorize",
                "token_endpoint": f"{BASE_URL}/oauth2/token",
                "jwks_uri": f"{BASE_URL}/oauth2/jwks",
                "device_authorization_endpoint": f"{BASE_URL}/oauth2/device_authorization",
            },
        )
    )
    router.post(url__startswith=f"{BASE_URL}{path}").mock(
        return_value=httpx.Response(200, text=body)
    )


def _without_the_body(error: BaseException, body: str) -> None:
    link: BaseException | None = error
    while link is not None:
        assert body not in f"{link!r} {link} {getattr(link, 'doc', '')}"
        link = link.__cause__ or link.__context__


@pytest.fixture
def lib() -> Iterator[None]:
    _opaque._set_for_tests(FakeOpaqueLibrary())
    try:
        yield
    finally:
        _opaque._reset_for_tests()


@pytest.mark.parametrize(("path", "call"), _UNREADABLE)
def test_an_answer_that_is_no_json_is_a_network_error(path: str, call: Any, lib: None) -> None:
    body = "x" + secrets.token_hex(16)
    with respx.mock(assert_all_called=False) as router:
        _routes(router, path, body)
        with AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id="app") as client:
            with pytest.raises(NetworkError) as caught:
                call(client)
    _without_the_body(caught.value, body)


@pytest.mark.parametrize(("path", "call"), _UNREADABLE)
def test_the_async_client_too(path: str, call: Any, lib: None) -> None:
    body = "x" + secrets.token_hex(16)

    async def run() -> BaseException:
        with respx.mock(assert_all_called=False) as router:
            _routes(router, path, body)
            async with AsyncAxiamClient(
                base_url=BASE_URL, tenant_slug="acme", client_id="app"
            ) as client:
                with pytest.raises(NetworkError) as caught:
                    await call(client)
                return caught.value

    _without_the_body(asyncio.run(run()), body)


@pytest.mark.parametrize(
    "shape",
    [
        "amqps:///v",
        "amqps://u:PW@/v",
        "amqps://:5671/v",
        "amqps://u:PW@host:99x/v",
        "amqps://u:PW@host:99999/v",
        "amqps://u:PW@",
        "amqps://u:PW@[bad/v",
    ],
)
def test_a_broker_url_without_a_readable_host_is_refused(shape: str) -> None:
    password = secrets.token_hex(8)
    with pytest.raises(InsecureReactorUrlError) as caught:
        aio_pika_dialer(shape.replace("PW", password))
    _without_the_body(caught.value, password)


def test_a_broker_url_with_a_host_and_no_user_is_kept() -> None:
    aio_pika_dialer("amqps://broker.test:5671/v")
