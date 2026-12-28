"""The re-check of the session fixes: an account operation refreshes and repeats once after a
``401``, a password or single-use proof does not, logout with a device token sends nothing, and a
public client can revoke."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from axiam_sdk import AuthError, AxiamClient
from tests._oidc_testkit import discovery_document
from tests.test_device_auth import BASE_URL as DEVICE_URL
from tests.test_device_auth import _async_device_client, _device_client
from tests.test_session_matrix import (
    API,
    BASE_URL,
    Server,
    aclient,
    client,
    expire_access_cookie,
    token,
)

LINKS = f"{API}/users/me/federation-links"
MODES = ["sync", "async"]


async def run(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def make(mode: str) -> Any:
    return client() if mode == "sync" else aclient()


REPEATED: dict[str, tuple[str, str, Any, Callable[[Any], Any]]] = {
    "mfa_enroll": (
        "POST",
        f"{API}/auth/mfa/enroll",
        httpx.Response(200, json={"secret_base32": "s", "totp_uri": "u"}),
        lambda c: c.mfa_enroll(),
    ),
    "webauthn_register_start": (
        "POST",
        f"{API}/auth/webauthn/register/start",
        httpx.Response(200, json={"challenge": {}, "state_token": "s"}),
        lambda c: c.webauthn_register_start(),
    ),
    "list_my_provider_links": (
        "GET",
        LINKS,
        httpx.Response(200, json={"links": [], "providers": []}),
        lambda c: c.list_my_provider_links(),
    ),
    "resend_own_verification": (
        "POST",
        f"{API}/users/me/resend-verification",
        httpx.Response(204),
        lambda c: c.resend_own_verification(),
    ),
}

ONCE: dict[str, tuple[str, str, Callable[[Any], Any]]] = {
    "mfa_confirm": (
        "POST",
        f"{API}/auth/mfa/confirm",
        lambda c: c.mfa_confirm(totp_code="000000"),
    ),
    "webauthn_register_finish": (
        "POST",
        f"{API}/auth/webauthn/register/finish",
        lambda c: c.webauthn_register_finish(state_token="s", credential_name="k", response={}),
    ),
    "start_provider_link": (
        "POST",
        f"{LINKS}/start",
        lambda c: c.start_provider_link(
            federation_config_id="f", redirect_uri="https://app.test", current_password="pw"
        ),
    ),
    "complete_provider_link": (
        "POST",
        f"{LINKS}/complete",
        lambda c: c.complete_provider_link(state="s", code="c"),
    ),
    "unlink_provider": (
        "DELETE",
        f"{LINKS}/l",
        lambda c: c.unlink_provider(link_id="l", current_password="pw"),
    ),
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", REPEATED)
@pytest.mark.parametrize("expired", [False, True])
async def test_an_account_operation_refreshes_and_repeats_once(
    mode: str,
    name: str,
    expired: bool,
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = Server(respx_mock)
    method, url, ok, call = REPEATED[name]
    route = respx_mock.request(method, url).mock(side_effect=[httpx.Response(401), ok])
    c = make(mode)
    await run(c.login("a@x", "pw"))
    if expired:
        expire_access_cookie(monkeypatch)

    await run(call(c))

    assert route.call_count == 2
    assert server.refresh.call_count == 1


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", ONCE)
async def test_a_password_or_proof_is_sent_once(
    mode: str, name: str, respx_mock: respx.MockRouter
) -> None:
    server = Server(respx_mock)
    method, url, call = ONCE[name]
    route = respx_mock.request(method, url).mock(return_value=httpx.Response(401))
    c = make(mode)
    await run(c.login("a@x", "pw"))

    with pytest.raises(AuthError):
        await run(call(c))

    assert route.call_count == 1
    assert server.refresh.call_count == 0


@pytest.mark.parametrize("mode", MODES)
async def test_logout_with_a_device_token_sends_nothing_and_succeeds(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    respx_mock.post(f"{DEVICE_URL}/api/v1/auth/device").mock(
        return_value=httpx.Response(
            200, json={"access_token": token("dev"), "token_type": "Bearer", "expires_in": 900}
        )
    )
    c = _device_client() if mode == "sync" else _async_device_client()
    await run(c.authenticate_device())

    await run(c.logout())

    assert len(respx_mock.calls) == 1
    assert c._session.bearer_token is None
    with pytest.raises(AuthError):
        await run(c.check_access("read", "r"))
    assert len(respx_mock.calls) == 1


@pytest.mark.parametrize("mode", MODES)
async def test_a_public_client_revokes_with_its_client_id_alone(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(path="/.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=discovery_document())
    )
    revoke = respx_mock.post(path="/oauth2/revoke").mock(return_value=httpx.Response(200))
    kind = AxiamClient if mode == "sync" else type(aclient())
    c = kind(base_url=BASE_URL, tenant_slug="acme", client_id="app")
    tenant = "11111111-1111-4111-8111-111111111111"

    await run(c.revoke(token="t", tenant_id=tenant))

    assert set(parse_qs(revoke.calls.last.request.content.decode())) == {"token", "client_id"}
    with pytest.raises(AuthError):
        await run(c.introspect(token="t", tenant_id=tenant))
    assert revoke.call_count == 1
