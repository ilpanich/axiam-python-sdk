"""Regression tests for the contract 1.77 audit findings that have no conformance vector."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable

import grpc
import httpx
import pytest
import respx

from axiam_sdk import AxiamClient, SecondFactorProof
from axiam_sdk._dpop import InMemoryJtiStore
from axiam_sdk._errors import AuthError, NetworkError
from axiam_sdk._mcp import is_metadata_document_request, mcp_guard_challenges
from axiam_sdk._models import ResourceSet
from axiam_sdk.grpc._interceptor import DEFAULT_TIMEOUT_SECONDS, SyncAuthInterceptor
from axiam_sdk.grpc.client import AuthzGrpcClient, _to_user_info
from axiam_sdk.grpc.gen import authorization_pb2, userinfo_pb2
from axiam_sdk.management import models
from tests.management_support import BASE_URL, with_client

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


# ── §5.2 rule 4, §38: the second factor and the callback address ─────────────


def _sent(route: respx.Route) -> dict[str, object]:
    body: dict[str, object] = json.loads(route.calls.last.request.content)
    return body


def test_each_change_sends_either_form_of_the_factor_proof_or_none() -> None:
    code, password, token = "654321", secrets.token_urlsafe(12), secrets.token_urlsafe(12)
    forms: list[tuple[SecondFactorProof | None, dict[str, object] | None]] = [
        (None, None),
        (SecondFactorProof.totp(code), {"totp_code": code}),
        (
            SecondFactorProof.webauthn(state_token=token, response={"id": "x"}),
            {"state_token": token, "response": {"id": "x"}},
        ),
    ]
    for proof, expected in forms:
        with with_client() as (router, client):
            route = router.route(url__startswith=f"{BASE_URL}/api/v1/").mock(
                return_value=httpx.Response(401, json={})
            )
            operations: list[Callable[[], object]] = [
                lambda c=client, p=proof: c.mfa_confirm(totp_code="1", factor_proof=p),
                lambda c=client, p=proof: c.webauthn_register_finish(
                    state_token="s", credential_name="k", response={}, factor_proof=p
                ),
                lambda c=client, p=proof: c.users.reset_mfa(TENANT_ID, password, factor_proof=p),
                lambda c=client, p=proof: c.users.delete_mfa_method(
                    TENANT_ID, "m", password, factor_proof=p
                ),
                lambda c=client, p=proof: c.unlink_provider(
                    link_id="l", current_password=password, factor_proof=p
                ),
                lambda c=client, p=proof: c.start_provider_link(
                    federation_config_id="f",
                    redirect_uri="https://app.test/cb",
                    current_password=password,
                    factor_proof=p,
                ),
                lambda c=client, p=proof: c.accept_provider_link_offer(offer="o", factor_proof=p),
            ]
            for index, operation in enumerate(operations, 1):
                with pytest.raises(AuthError):
                    operation()
                assert route.call_count == index, "a single-use proof is never sent twice"
                assert _sent(route).get("factor_proof") == expected
    assert code not in repr(SecondFactorProof.totp(code))
    assert code not in repr(models.FactorProof(totp_code=code))


def test_step_up_token_and_callback_members_are_sent_as_given() -> None:
    token, state = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
    with with_client() as (router, client):
        route = router.route(url__startswith=f"{BASE_URL}/api/v1/").mock(
            return_value=httpx.Response(401, json={})
        )
        completions: list[Callable[..., object]] = [
            client.sso_complete,
            client.sso_complete_oauth2,
            client.complete_provider_link,
            client.complete_provider_link_step_up,
        ]
        for complete in completions:
            with pytest.raises(AuthError):
                complete(state=state, code="c")
            assert _sent(route) == {"state": state, "code": "c"}
            with pytest.raises(AuthError):
                complete(state=state, code="c", callback_config_id="f", iss="https://idp.test")
            assert _sent(route) == {
                "state": state,
                "code": "c",
                "callback_config_id": "f",
                "iss": "https://idp.test",
            }
        with pytest.raises(AuthError):
            client.mfa_confirm(totp_code="1", step_up_token=token)
        assert _sent(route) == {"totp_code": "1", "step_up_token": token}


def test_webauthn_step_up_start_sends_no_body_and_keeps_the_session() -> None:
    with with_client() as (router, client):
        route = router.post(f"{BASE_URL}/api/v1/auth/webauthn/step-up/start").mock(
            return_value=httpx.Response(200, json={"challenge": {"a": 1}, "state_token": "st"})
        )
        session = client._session.cookie_value("axiam_access")
        challenge = client.webauthn_step_up_start()
        assert challenge.state_token.get_secret_value() == "st"
        assert route.calls.last.request.content == b""
        assert client._session.cookie_value("axiam_access") == session


# ── §20.2 rule 1: the PAT is the only credential ─────────────────────────────


def test_the_pat_is_the_only_credential_of_a_protection_call() -> None:
    pat = secrets.token_urlsafe(16)
    with with_client() as (router, client):
        assert client._session.cookie_value("axiam_access"), "the client is signed in"
        client._session._csrf_token = secrets.token_hex(8)
        route = router.route(url__startswith=f"{BASE_URL}/uma2/").mock(
            return_value=httpx.Response(401, json={})
        )
        refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(
            return_value=httpx.Response(200, json={})
        )
        calls: list[Callable[[], object]] = [
            lambda: client.uma_register_resource(pat, ResourceSet(name="n", resource_scopes=[])),
            lambda: client.uma_list_resources(pat),
        ]
        for call in calls:
            with pytest.raises(AuthError):
                call()
            headers = route.calls.last.request.headers
            assert headers["authorization"] == f"Bearer {pat}"
            assert not headers.get("cookie")
            assert "x-csrf-token" not in headers
        assert refresh.call_count == 0


# ── §1.1 rule 5 ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("verified", [True, False, None])
def test_email_verified_keeps_false_and_absent_apart(verified: bool | None) -> None:
    wire = userinfo_pb2.GetUserInfoResponse(sub="s", tenant_id="t", org_id="o", email="e")
    if verified is not None:
        wire.email_verified = verified
    assert _to_user_info(wire).email_verified is verified
