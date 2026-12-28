"""``oidc_exchange``/``oidc_refresh``/``login_client_credentials`` tests
(CONTRACT.md §12.1): form-encoded body, ``?tenant_id=`` query parameter,
grant-specific field sets, ID-token validation wiring, and
``OAuth2ErrorResponse`` -> ``OAuthProtocolError`` mapping — sync and async.
"""

from __future__ import annotations

import asyncio
import threading
from urllib.parse import parse_qsl

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient, OAuthProtocolError
from tests._oidc_testkit import (
    BASE_URL,
    CLIENT_ID,
    CLIENT_SECRET,
    FakeJwksEndpoint,
    discovery_document,
    make_ed25519_keypair_and_jwk,
    make_id_token_claims,
    sign_id_token,
)
from tests._refresh_joins import AsyncCallers, SyncWaiters

TENANT_ID = "11111111-1111-1111-1111-111111111111"


def _form_body(request: httpx.Request) -> dict[str, str]:
    assert request.headers["content-type"].startswith("application/x-www-form-urlencoded")
    return dict(parse_qsl(request.content.decode()))


def _mock_discovery(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=discovery_document())
    )


def _token_response(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "access_token": "access-token-1",
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_token": "refresh-token-1",
    }
    body.update(overrides)
    return body


def _signed_exchange_response(
    client: AxiamClient | AsyncAxiamClient, nonce: str
) -> dict[str, object]:
    """A code exchange's answer as the server gives it, with an id_token ``client`` accepts."""
    private_key, jwk = make_ed25519_keypair_and_jwk()
    FakeJwksEndpoint([jwk]).bind_to_client(client)
    id_token = sign_id_token(private_key, jwk["kid"], make_id_token_claims(nonce=nonce))
    return _token_response(id_token=id_token, scope="openid")


# ---------------------------------------------------------------------
# oidc_exchange — happy path, wire shape, tenant_id query param
# ---------------------------------------------------------------------


def test_oidc_exchange_happy_path_is_form_encoded_with_tenant_id_query(
    respx_mock: respx.MockRouter,
) -> None:
    _mock_discovery(respx_mock)
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_signed_exchange_response(client, "nonce-value"))
    )

    token_set = client.oidc_exchange(
        code="auth-code-1",
        code_verifier="verifier-value",
        redirect_uri="https://app.test/cb",
        nonce="nonce-value",
        tenant_id=TENANT_ID,
    )

    assert token_set.access_token.get_secret_value() == "access-token-1"
    assert token_set.token_type == "Bearer"
    assert token_set.expires_in == 900
    assert token_set.refresh_token is not None
    assert token_set.refresh_token.get_secret_value() == "refresh-token-1"
    assert token_set.id_claims is not None

    request = route.calls.last.request
    assert dict(request.url.params) == {"tenant_id": TENANT_ID}
    form = _form_body(request)
    assert form == {
        "grant_type": "authorization_code",
        "code": "auth-code-1",
        "code_verifier": "verifier-value",
        "redirect_uri": "https://app.test/cb",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    }


@pytest.mark.asyncio
async def test_async_oidc_exchange_happy_path(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    client = AsyncAxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_signed_exchange_response(client, "nonce-value"))
    )

    token_set = await client.oidc_exchange(
        code="auth-code-1",
        code_verifier="verifier-value",
        redirect_uri="https://app.test/cb",
        nonce="nonce-value",
        tenant_id=TENANT_ID,
    )

    assert token_set.access_token.get_secret_value() == "access-token-1"


def test_oidc_exchange_public_client_omits_client_secret(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_signed_exchange_response(client, "n"))
    )

    client.oidc_exchange(
        code="c",
        code_verifier="v",
        redirect_uri="https://app.test/cb",
        nonce="n",
        tenant_id=TENANT_ID,
    )

    form = _form_body(route.calls.last.request)
    assert "client_secret" not in form


def test_oidc_exchange_validates_id_token(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    private_key, jwk = make_ed25519_keypair_and_jwk()
    id_token = sign_id_token(private_key, jwk["kid"], make_id_token_claims(nonce="expected-nonce"))
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(id_token=id_token, scope="openid"))
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    FakeJwksEndpoint([jwk]).bind_to_client(client)

    token_set = client.oidc_exchange(
        code="c",
        code_verifier="v",
        redirect_uri="https://app.test/cb",
        nonce="expected-nonce",
        tenant_id=TENANT_ID,
    )

    assert token_set.id_token is not None
    assert token_set.id_claims is not None
    assert token_set.id_claims.sub == "user-1"


def test_oidc_exchange_discards_whole_token_set_on_id_token_failure(
    respx_mock: respx.MockRouter,
) -> None:
    """§12.4 rule 7: on ANY validation failure the access/refresh token from
    the same response must never be returned."""
    _mock_discovery(respx_mock)
    private_key, jwk = make_ed25519_keypair_and_jwk()
    id_token = sign_id_token(private_key, jwk["kid"], make_id_token_claims(nonce="wrong-nonce"))
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            200,
            json=_token_response(
                access_token="should-never-be-returned", id_token=id_token, scope="openid"
            ),
        )
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    FakeJwksEndpoint([jwk]).bind_to_client(client)

    with pytest.raises(AuthError) as excinfo:
        client.oidc_exchange(
            code="c",
            code_verifier="v",
            redirect_uri="https://app.test/cb",
            nonce="expected-nonce",
            tenant_id=TENANT_ID,
        )
    assert excinfo.value.reason == "nonce_mismatch"


def test_oidc_exchange_requires_tenant_id() -> None:
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    with pytest.raises(AuthError, match="tenant_id"):
        client._resolve_oauth2_tenant_id(None)


def test_oidc_exchange_rejects_a_tenant_slug_where_a_uuid_is_required() -> None:
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    with pytest.raises(AuthError, match="UUID"):
        client._resolve_oauth2_tenant_id("not-a-uuid")


# ---------------------------------------------------------------------
# OAuth2ErrorResponse -> OAuthProtocolError
# ---------------------------------------------------------------------


def test_oidc_exchange_400_oauth2_error_maps_to_oauth_protocol_error(
    respx_mock: respx.MockRouter,
) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            400, json={"error": "invalid_grant", "error_description": "code expired"}
        )
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    with pytest.raises(OAuthProtocolError) as excinfo:
        client.oidc_exchange(
            code="c",
            code_verifier="v",
            redirect_uri="https://app.test/cb",
            nonce="n",
            tenant_id=TENANT_ID,
        )

    exc = excinfo.value
    assert str(exc) == "invalid_grant: code expired"
    assert exc.error == "invalid_grant"
    assert exc.error_description == "code expired"
    assert isinstance(exc, AuthError), "OAuthProtocolError MUST remain an AuthError subtype"


def test_oauth_protocol_error_is_caught_by_except_autherror(
    respx_mock: respx.MockRouter,
) -> None:
    """Backward compatibility (port-brief-addendum item 17): existing
    ``except AuthError:`` blocks keep working unchanged."""
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            400, json={"error": "invalid_client", "error_description": "bad client"}
        )
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    caught = False
    try:
        client.oidc_exchange(
            code="c",
            code_verifier="v",
            redirect_uri="https://app.test/cb",
            nonce="n",
            tenant_id=TENANT_ID,
        )
    except AuthError as exc:
        caught = True
        assert isinstance(exc, OAuthProtocolError)
    assert caught


# ---------------------------------------------------------------------
# oidc_refresh
# ---------------------------------------------------------------------


def test_oidc_refresh_is_a_distinct_grant(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(access_token="refreshed-token"))
    )
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    token_set = client.oidc_refresh(refresh_token="old-refresh-token", tenant_id=TENANT_ID)

    assert token_set.access_token.get_secret_value() == "refreshed-token"
    form = _form_body(route.calls.last.request)
    assert form["grant_type"] == "refresh_token"
    assert form["refresh_token"] == "old-refresh-token"
    assert "code" not in form
    assert "code_verifier" not in form


@pytest.mark.asyncio
async def test_async_oidc_refresh_happy_path(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(access_token="refreshed-token"))
    )
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    token_set = await client.oidc_refresh(refresh_token="old-refresh-token", tenant_id=TENANT_ID)
    assert token_set.access_token.get_secret_value() == "refreshed-token"


def test_a_refresh_response_scope_replaces_the_grant_scope(respx_mock: respx.MockRouter) -> None:
    """§12.1 (contract 1.60): the server intersects the grant's scopes with the
    client's registration at every refresh, so the response may carry a narrower
    ``scope`` -- and no ID token once ``openid`` is gone. The token set carries the
    response's ``scope``, never the original grant's."""
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        side_effect=[
            httpx.Response(200, json=_token_response(scope="openid profile email")),
            httpx.Response(200, json=_token_response(scope="profile")),
        ]
    )
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    granted = client.oidc_refresh(refresh_token="rt-1", tenant_id=TENANT_ID)
    narrowed = client.oidc_refresh(refresh_token="rt-2", tenant_id=TENANT_ID)

    assert granted.scope == "openid profile email"
    assert narrowed.scope == "profile"
    assert narrowed.id_token is None and narrowed.id_claims is None


@pytest.mark.asyncio
async def test_async_a_refresh_response_scope_replaces_the_grant_scope(
    respx_mock: respx.MockRouter,
) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(scope="profile"))
    )
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    narrowed = await client.oidc_refresh(refresh_token="rt-2", tenant_id=TENANT_ID)
    assert narrowed.scope == "profile"


def test_oidc_refresh_id_token_skips_nonce_check(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    private_key, jwk = make_ed25519_keypair_and_jwk()
    claims = make_id_token_claims()
    del claims["nonce"]
    id_token = sign_id_token(private_key, jwk["kid"], claims)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(id_token=id_token))
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    FakeJwksEndpoint([jwk]).bind_to_client(client)

    token_set = client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID)
    assert token_set.id_claims is not None


def test_oidc_refresh_single_flight_collapses_five_concurrent_sync_callers(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """§9 test requirement: N (>=5) concurrent requests against the same
    guard must trigger exactly 1 wire call."""
    import threading

    _mock_discovery(respx_mock)
    calls = {"n": 0}
    waiters = SyncWaiters(monkeypatch)

    def responder(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        waiters.wait_for(5)  # held open until the other five have joined
        return httpx.Response(200, json=_token_response(access_token="one-refresh-token"))

    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(side_effect=responder)
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    results: list[object] = [None] * 6

    def worker(index: int) -> None:
        results[index] = client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert calls["n"] == 1
    for result in results:
        assert result is not None
        assert result.access_token.get_secret_value() == "one-refresh-token"  # type: ignore[union-attr]


@pytest.mark.asyncio
async def test_oidc_refresh_single_flight_collapses_five_concurrent_async_callers(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    _mock_discovery(respx_mock)
    calls = {"n": 0}
    callers = AsyncCallers(monkeypatch)

    async def responder(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        await callers.wait_for(6)  # held open until all six have joined
        return httpx.Response(200, json=_token_response(access_token="one-refresh-token"))

    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(side_effect=responder)
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    results = await asyncio.gather(
        *[client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID) for _ in range(6)]
    )

    assert calls["n"] == 1
    assert all(r.access_token.get_secret_value() == "one-refresh-token" for r in results)


def test_oidc_refresh_does_not_take_the_cookie_session_refresh_guard(
    respx_mock: respx.MockRouter,
) -> None:
    """§9 rule 7: ``oidc_refresh`` has its own (per-token keyed) guard; it must
    not wait on the cookie-session ``RefreshGuard`` lock. The lock is held for
    the whole call, so a call that took it would never return."""
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response())
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    client.oidc_discover()
    outcome: list[object] = []

    guard_lock = client._session.refresh_guard._lock
    with guard_lock:
        worker = threading.Thread(
            target=lambda: outcome.append(
                client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID)
            )
        )
        worker.start()
        worker.join(5)
        finished = not worker.is_alive()
    worker.join(5)

    assert finished, "oidc_refresh waited on the cookie-session refresh guard lock"
    assert len(outcome) == 1


@pytest.mark.asyncio
async def test_async_oidc_refresh_does_not_take_the_cookie_session_refresh_guard(
    respx_mock: respx.MockRouter,
) -> None:
    """Async twin: the guard lock is held while ``oidc_refresh`` runs."""
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response())
    )
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    await client.oidc_discover()

    with client._session.refresh_guard._lock:
        result = await asyncio.wait_for(
            client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID), timeout=5
        )

    assert result.access_token


# ---------------------------------------------------------------------
# login_client_credentials
# ---------------------------------------------------------------------


def test_login_client_credentials_happy_path(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            200,
            json={"access_token": "service-token", "token_type": "Bearer", "expires_in": 3600},
        )
    )
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    token_set = client.login_client_credentials(tenant_id=TENANT_ID, scope="authz:check")

    assert token_set.access_token.get_secret_value() == "service-token"
    assert token_set.id_token is None
    form = _form_body(route.calls.last.request)
    assert form == {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "authz:check",
    }


def test_login_client_credentials_requires_client_secret() -> None:
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)
    with pytest.raises(AuthError, match="confidential-client"):
        client._client_credentials_form(scope=None)


@pytest.mark.asyncio
async def test_async_login_client_credentials_happy_path(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            200,
            json={"access_token": "service-token", "token_type": "Bearer", "expires_in": 3600},
        )
    )
    client = AsyncAxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    token_set = await client.login_client_credentials(tenant_id=TENANT_ID)
    assert token_set.access_token.get_secret_value() == "service-token"


# ---------------------------------------------------------------------
# The tenant is now published INSIDE the advertised endpoint URLs
# ---------------------------------------------------------------------
#
# As of contract 1.42 the discovery document's token / revocation /
# introspection / device-authorization / PAR / end-session URLs already carry
# `?tenant_id=<uuid>` whenever the discovery request named a tenant or the
# deployment sets `oauth2_default_tenant_id`. An SDK that APPENDS its own
# copy therefore puts `tenant_id` on the wire twice, and the server reads
# whichever one its query deserialiser happens to reach first.
#
# This SDK replaces rather than appends (`httpx.URL.copy_merge_params`, whose
# `QueryParams.merge` overwrites the key), so it was never affected. These
# tests exist to keep it that way: a refactor to `append_pair`-style building
# fails here rather than in production against a tenant-scoped deployment.


def test_a_tenant_scoped_token_endpoint_does_not_double_the_tenant_id(
    respx_mock: respx.MockRouter,
) -> None:
    other_tenant = "22222222-2222-2222-2222-222222222222"
    respx_mock.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json=discovery_document(
                token_endpoint=f"{BASE_URL}/oauth2/token?tenant_id={other_tenant}"
            ),
        )
    )
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_signed_exchange_response(client, "nonce-value"))
    )

    client.oidc_exchange(
        code="auth-code-1",
        code_verifier="verifier-value",
        redirect_uri="https://app.test/cb",
        nonce="nonce-value",
        tenant_id=TENANT_ID,
    )

    sent = route.calls.last.request
    # Exactly one tenant_id on the wire, and it is the RESOLVED one: that is
    # the tenant the caller/session actually authenticated against, and a
    # silent mismatch between the two is worse than a deterministic winner.
    assert sent.url.params.get_list("tenant_id") == [TENANT_ID]


def test_other_query_parameters_on_the_advertised_endpoint_are_preserved(
    respx_mock: respx.MockRouter,
) -> None:
    # RFC 6749 §3.1/§3.2 — a client MUST retain the endpoint's own query
    # component. Dropping it to "clean up" the URL breaks a deployment that
    # routes on it.
    respx_mock.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json=discovery_document(token_endpoint=f"{BASE_URL}/oauth2/token?region=eu-west-1"),
        )
    )
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response())
    )
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    client.oidc_refresh(refresh_token="rt", tenant_id=TENANT_ID)

    sent = route.calls.last.request
    assert sent.url.params.get_list("tenant_id") == [TENANT_ID]
    assert sent.url.params["region"] == "eu-west-1"


# ---------------------------------------------------------------------
# §12.1 rule 3 — a 3xx is a NetworkError, whatever its body (C165-25)
# ---------------------------------------------------------------------

_SECOND_HOST = "http://second.example.test"


def _redirect_route(respx_mock: respx.MockRouter) -> tuple[respx.Route, respx.Route]:
    _mock_discovery(respx_mock)
    first = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(
            307,
            headers={"Location": f"{_SECOND_HOST}/oauth2/token"},
            json={"error": "invalid_grant", "error_description": "from an intermediary"},
        )
    )
    second = respx_mock.post(f"{_SECOND_HOST}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response())
    )
    return first, second


def _assert_redirect_is_network_error(exc: BaseException) -> None:
    from axiam_sdk import NetworkError

    assert type(exc) is NetworkError
    assert not isinstance(exc, OAuthProtocolError)
    text = f"{exc!r} {exc} {exc.__cause__!r}"
    for secret in ("refresh-token-1", CLIENT_SECRET, "the-refresh-token"):
        assert secret not in text


def test_oidc_refresh_3xx_with_error_body_is_network_error(
    respx_mock: respx.MockRouter,
) -> None:
    first, second = _redirect_route(respx_mock)
    client = AxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    with pytest.raises(Exception) as excinfo:
        client.oidc_refresh(refresh_token="the-refresh-token", tenant_id=TENANT_ID)

    _assert_redirect_is_network_error(excinfo.value)
    assert first.call_count == 1
    assert second.call_count == 0


async def test_async_oidc_refresh_3xx_with_error_body_is_network_error(
    respx_mock: respx.MockRouter,
) -> None:
    first, second = _redirect_route(respx_mock)
    client = AsyncAxiamClient(
        base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
    )

    with pytest.raises(Exception) as excinfo:
        await client.oidc_refresh(refresh_token="the-refresh-token", tenant_id=TENANT_ID)

    _assert_redirect_is_network_error(excinfo.value)
    assert first.call_count == 1
    assert second.call_count == 0


def test_oidc_exchange_without_an_id_token_is_refused(respx_mock: respx.MockRouter) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response(scope="openid"))
    )
    client = AxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    with pytest.raises(AuthError) as refused:
        client.oidc_exchange(
            code="c",
            code_verifier="v",
            redirect_uri="https://app.test/cb",
            nonce="n",
            tenant_id=TENANT_ID,
        )

    assert refused.value.reason == "id_token_missing"


async def test_async_oidc_exchange_without_an_id_token_is_refused(
    respx_mock: respx.MockRouter,
) -> None:
    _mock_discovery(respx_mock)
    respx_mock.post(f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(200, json=_token_response())
    )
    client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID)

    with pytest.raises(AuthError) as refused:
        await client.oidc_exchange(
            code="c",
            code_verifier="v",
            redirect_uri="https://app.test/cb",
            nonce="n",
            tenant_id=TENANT_ID,
        )

    assert refused.value.reason == "id_token_missing"
