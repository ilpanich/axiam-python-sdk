"""Regression tests for the contract 1.77 audit findings that have no conformance vector."""

from __future__ import annotations

import secrets

import grpc
import httpx
import pytest

from axiam_sdk import AxiamClient
from axiam_sdk._dpop import InMemoryJtiStore
from axiam_sdk._errors import NetworkError
from axiam_sdk._mcp import is_metadata_document_request, mcp_guard_challenges
from axiam_sdk.grpc._interceptor import DEFAULT_TIMEOUT_SECONDS, SyncAuthInterceptor
from axiam_sdk.grpc.client import AuthzGrpcClient
from axiam_sdk.grpc.gen import authorization_pb2

BASE = "https://iam.example.test"
TENANT_ID = "11111111-1111-1111-1111-111111111111"


def test_session_headers_stay_on_the_full_origin() -> None:
    """Hardening 4: another port of the same host is another origin."""
    client = AxiamClient(base_url=BASE, tenant_slug="acme")
    session = client._session
    assert session.is_own_origin(httpx.URL("/api/v1/x"))
    assert session.is_own_origin(httpx.URL(f"{BASE}:443/api"))
    assert not session.is_own_origin(httpx.URL(f"{BASE}:8443/api"))
    assert not session.is_own_origin(httpx.URL("http://iam.example.test/api"))
    assert not session.is_own_origin(httpx.URL("https://other.example.test/api"))


@pytest.mark.parametrize(
    ("url", "path", "exempt"),
    [
        ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource", True),
        ("/.well-known/oauth-protected-resource/mcp", None, True),
        ("/admin/users", "/admin/users", False),
        ("", "/", False),
        ("/.well-known/oauth-protected-resource-x", None, False),
    ],
)
def test_only_a_well_known_metadata_path_skips_authentication(
    url: str, path: str | None, exempt: bool
) -> None:
    """Hardening 7: the URL is still announced; only the exemption is withheld."""
    challenges = mcp_guard_challenges(
        "https://mcp.example.test/mcp", f"https://mcp.example.test{url}", "require_auth"
    )
    assert challenges is not None
    assert f"https://mcp.example.test{url}" in challenges.no_credential
    assert is_metadata_document_request(challenges, "GET", path or url) is exempt


def test_a_batch_answer_of_another_length_is_no_answer() -> None:
    """Hardening 11."""
    client = AuthzGrpcClient("localhost:1", token_fn=lambda: "t", tenant_id=TENANT_ID)

    class Stub:
        def BatchCheckAccess(self, _wire: object) -> object:  # noqa: N802 - the RPC's name
            return authorization_pb2.BatchCheckAccessResponse()

    client._stub = Stub()
    with pytest.raises(NetworkError, match="0 results for 1 checks"):
        client.batch_check([("s", "read", "r", None)])


def test_a_grpc_call_without_a_timeout_gets_a_deadline() -> None:
    """Hardening 3: the default applies, and a call's own timeout wins."""
    interceptor = SyncAuthInterceptor(token_fn=lambda: None, tenant_id=TENANT_ID)
    seen: list[float | None] = []

    class Details(grpc.ClientCallDetails):  # type: ignore[misc]
        def __init__(self, timeout: float | None = None) -> None:
            self.method, self.metadata, self.timeout = "/m", None, timeout

        def _replace(self, **changes: object) -> Details:
            replaced = Details(changes.get("timeout", self.timeout))  # type: ignore[arg-type]
            replaced.metadata = changes.get("metadata")
            return replaced

    for details in (Details(), Details(2.0)):
        interceptor.intercept_unary_unary(lambda d, _r: seen.append(d.timeout), details, object())
    assert seen == [DEFAULT_TIMEOUT_SECONDS, 2.0]


def test_the_jti_store_never_drops_a_live_entry() -> None:
    """Hardening 2: sweeping at intervals keeps every unexpired entry."""
    store = InMemoryJtiStore()
    kept = secrets.token_hex(8)
    assert store.claim(kept, 4_000_000_000.0)
    for i in range(300):
        assert store.claim(f"expired-{i}", 0.0)
    assert not store.claim(kept, 4_000_000_000.0)
