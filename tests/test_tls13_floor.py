"""CONTRACT.md §6.3 (contract 1.73) -- the TLS 1.3 minimum.

Every TLS context the SDK builds sets ``minimum_version = TLSv1_3`` (rules 1-2), and a caller's
own ``ssl.SSLContext`` that still allows TLS 1.2 is refused rather than used (rule 3: no API lowers
the floor). Rule 5's handshake tests run per transport against local servers started here and
trusted through ``custom_ca``: a server capped at TLS 1.2 is refused, a TLS 1.3 server answers.

gRPC is the rule-4 exception (``grpcio`` exposes no minimum-version setting) and is documented
in the README rather than tested here.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from jwt.exceptions import PyJWKClientConnectionError

from axiam_sdk import AxiamClient
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._session import _Session
from axiam_sdk.amqp._reactor import reactor_tls_context
from tests.test_mtls_client_cert import _free_port, _MtlsPki

_TLS12 = ssl.TLSVersion.TLSv1_2
_TLS13 = ssl.TLSVersion.TLSv1_3


class _HttpsServer:
    """An HTTPS server on localhost that answers ``{"keys": []}`` to every GET, speaking exactly
    one TLS version; with ``require_client_cert`` it demands a certificate from the test CA."""

    def __init__(
        self, pki: _MtlsPki, version: ssl.TLSVersion, *, require_client_cert: bool = False
    ) -> None:
        """Bind the server on an ephemeral port, its TLS pinned to ``version``."""
        self.port = _free_port()

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps({"keys": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        class _QuietServer(http.server.HTTPServer):
            def handle_error(self, *args: object) -> None:
                return  # a refused handshake is the expected outcome of half the tests

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = version
        context.maximum_version = version
        context.load_cert_chain(
            certfile=str(pki._server_cert_path), keyfile=str(pki._server_key_path)
        )
        if require_client_cert:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cadata=pki.ca_pem.decode("ascii"))
        self._httpd = _QuietServer(("localhost", self.port), _Handler)
        self._httpd.socket = context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        """``https://localhost:<port>``."""
        return f"https://localhost:{self.port}"

    def __enter__(self) -> _HttpsServer:
        """Start serving in a background thread."""
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        """Stop the server and join its thread."""
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


@pytest.fixture
def pki(tmp_path: Path) -> _MtlsPki:
    """A throwaway CA with a ``localhost`` server leaf and a client leaf."""
    return _MtlsPki(tmp_path)


@pytest.fixture
def tls12_server(pki: _MtlsPki) -> Iterator[_HttpsServer]:
    """A server capped at TLS 1.2."""
    with _HttpsServer(pki, _TLS12) as server:
        yield server


@pytest.fixture
def tls13_server(pki: _MtlsPki) -> Iterator[_HttpsServer]:
    """A TLS 1.3 server."""
    with _HttpsServer(pki, _TLS13) as server:
        yield server


_TRUST = ["custom_ca", "default_trust", "client_cert"]
"""The three ways the REST transport builds its context."""


def _session(pki: _MtlsPki, base_url: str, trust: str, monkeypatch: pytest.MonkeyPatch) -> _Session:
    """A session whose context is built the ``trust`` way."""
    if trust == "default_trust":
        # No custom_ca: the SDK's own default context, which honours SSL_CERT_FILE as httpx does.
        monkeypatch.setenv("SSL_CERT_FILE", str(pki.ca_path))
        return _Session(base_url=base_url, tenant_slug="acme")
    if trust == "client_cert":
        return _Session(
            base_url=base_url,
            tenant_slug="acme",
            custom_ca=pki.ca_pem,
            client_cert=pki.client_cert_pem,
            client_key=pki.client_key_pem,
        )
    return _Session(base_url=base_url, tenant_slug="acme", custom_ca=pki.ca_pem)


# --------------------------------------------------------------------------- REST


@pytest.mark.parametrize("trust", _TRUST)
def test_rest_context_floor_is_tls13(
    pki: _MtlsPki, trust: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(pki, "https://axiam.example.test", trust, monkeypatch)
    try:
        assert session.tls_context.minimum_version == _TLS13
    finally:
        session.close()


@pytest.mark.parametrize("trust", _TRUST)
def test_rest_refuses_a_tls12_server(
    pki: _MtlsPki, trust: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _HttpsServer(pki, _TLS12, require_client_cert=trust == "client_cert") as server:
        session = _session(pki, server.base_url, trust, monkeypatch)
        try:
            with pytest.raises(httpx.ConnectError):
                session._send_sync(session.sync_client.build_request("GET", "/"))
        finally:
            session.close()


@pytest.mark.parametrize("trust", _TRUST)
def test_rest_reaches_a_tls13_server(
    pki: _MtlsPki, trust: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _HttpsServer(pki, _TLS13, require_client_cert=trust == "client_cert") as server:
        session = _session(pki, server.base_url, trust, monkeypatch)
        try:
            response = session._send_sync(session.sync_client.build_request("GET", "/"))
            assert response.status_code == 200
        finally:
            session.close()


async def test_rest_async_refuses_tls12_and_reaches_tls13(
    pki: _MtlsPki, tls12_server: _HttpsServer, tls13_server: _HttpsServer
) -> None:
    for server, refused in ((tls12_server, True), (tls13_server, False)):
        session = _Session(base_url=server.base_url, tenant_slug="acme", custom_ca=pki.ca_pem)
        try:
            request = session.async_client.build_request("GET", "/")
            if refused:
                with pytest.raises(httpx.ConnectError):
                    await session._send_async(request)
            else:
                assert (await session._send_async(request)).status_code == 200
        finally:
            await session.aclose()


# --------------------------------------------------------------------------- JWKS / discovery


def test_jwks_fetch_floor_is_tls13_even_without_a_custom_ca() -> None:
    verifier = JwksVerifier("https://axiam.example.test", accept_any_tenant_audience=True)
    assert verifier._client.ssl_context.minimum_version == _TLS13


def test_jwks_fetch_refuses_a_tls12_server(pki: _MtlsPki, tls12_server: _HttpsServer) -> None:
    verifier = JwksVerifier(
        tls12_server.base_url, custom_ca=pki.ca_pem, accept_any_tenant_audience=True
    )
    with pytest.raises(PyJWKClientConnectionError):
        verifier._client.fetch_data()


def test_jwks_fetch_reaches_a_tls13_server(pki: _MtlsPki, tls13_server: _HttpsServer) -> None:
    verifier = JwksVerifier(
        tls13_server.base_url, custom_ca=pki.ca_pem, accept_any_tenant_audience=True
    )
    assert verifier._client.fetch_data() == {"keys": []}


# --------------------------------------------------------------------------- AMQP (reactor dialer)


async def _amqp_handshake(pki: _MtlsPki, port: int) -> None:
    """Handshake with the context the reactor dialer hands aio-pika, over asyncio as aiormq."""
    _, writer = await asyncio.open_connection(
        "localhost", port, ssl=reactor_tls_context(pki.ca_pem.decode()), server_hostname="localhost"
    )
    writer.close()
    await writer.wait_closed()


def test_amqp_context_floor_is_tls13() -> None:
    assert reactor_tls_context().minimum_version == _TLS13


async def test_amqp_refuses_a_tls12_broker(pki: _MtlsPki, tls12_server: _HttpsServer) -> None:
    with pytest.raises(ssl.SSLError):
        await _amqp_handshake(pki, tls12_server.port)


async def test_amqp_reaches_a_tls13_broker(pki: _MtlsPki, tls13_server: _HttpsServer) -> None:
    await _amqp_handshake(pki, tls13_server.port)


# --------------------------------------------------------------------------- rule 3: no opt-out


def test_a_caller_context_that_allows_tls12_is_refused() -> None:
    context = ssl.create_default_context()  # minimum_version is TLS 1.2 on every supported Python
    assert context.minimum_version < _TLS13
    with pytest.raises(ValueError, match="TLSv1_3"):
        AxiamClient(base_url="https://axiam.example.test", tenant_slug="acme", custom_ca=context)
    with pytest.raises(ValueError, match="TLSv1_3"):
        JwksVerifier(
            "https://axiam.example.test", custom_ca=context, accept_any_tenant_audience=True
        )
    assert context.minimum_version < _TLS13  # refused, not modified


def test_a_caller_context_with_the_floor_is_used_untouched(
    pki: _MtlsPki, tls12_server: _HttpsServer
) -> None:
    context = ssl.create_default_context(cadata=pki.ca_pem.decode("ascii"))
    context.minimum_version = _TLS13
    client = AxiamClient(base_url=tls12_server.base_url, tenant_slug="acme", custom_ca=context)
    try:
        assert client._session.tls_context is context
        with pytest.raises(httpx.ConnectError):
            client._session._send_sync(client._session.sync_client.build_request("GET", "/"))
    finally:
        client.close()


def test_the_floor_is_never_process_global(pki: _MtlsPki) -> None:
    before = ssl.create_default_context().minimum_version
    httpx_before = httpx.create_ssl_context().minimum_version
    AxiamClient(base_url="https://axiam.example.test", tenant_slug="acme", custom_ca=pki.ca_pem)
    JwksVerifier("https://axiam.example.test", accept_any_tenant_audience=True)
    reactor_tls_context()
    assert ssl.create_default_context().minimum_version == before
    assert httpx.create_ssl_context().minimum_version == httpx_before
