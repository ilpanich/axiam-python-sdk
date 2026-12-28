"""Contract 1.75, provider linking: confirming with a provider (§38), the choice of proof, and
the link offer a refused sign-in carries (§38.3)."""

from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from axiam_sdk import (
    AsyncAxiamClient,
    AuthError,
    AuthzError,
    AxiamClient,
    LinkProof,
    NetworkError,
)
from axiam_sdk.management import NotFoundError
from tests.test_session_matrix import API, aclient, client, signed_in

LINKS = f"{API}/users/me/federation-links"
OFFERS = f"{API}/auth/federation/link-offer"
BIND = "__Host-axiam_fed_bind"
PASSWORD = "current-password-secret"
TOKEN = "step-up-token-secret"
CODE = "provider-code-secret"
OFFER = "link-offer-secret"
SECRETS = (PASSWORD, TOKEN, CODE, OFFER)
MODES = ["sync", "async"]

LINK = {
    "id": "11111111-1111-4111-8111-111111111111",
    "federation_config_id": "22222222-2222-4222-8222-222222222222",
    "provider_name": "Google",
    "provider_kind": "google",
    "external_account": "ann@example.com",
    "created_at": "2026-12-27T10:00:00Z",
}
RESULT = {"link": LINK, "already_linked": False}
START = {"authorize_url": "https://idp.example/a", "state": "st", "expires_in_secs": 600}
DESCRIBED = {
    "provider_name": "Google",
    "provider_kind": "a_kind_added_later",
    "federation_config_id": "22222222-2222-4222-8222-222222222222",
    "external_account": "ann@example.com",
    "external_name": "Ann Example",
    "email": "ann@example.com",
    "org_slug": "acme",
    "tenant_slug": "acme",
    "expires_in_secs": 900,
}


async def run(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def make(mode: str) -> Any:
    return client() if mode == "sync" else aclient()


async def signed(mode: str, router: respx.MockRouter) -> Any:
    router.post(f"{API}/auth/login").mock(return_value=signed_in("a"))
    c = make(mode)
    await run(c.login("a@example.test", "pw"))
    return c


def answer(
    router: respx.MockRouter, method: str, url: str, status: int, body: Any = None
) -> respx.Route:
    response = httpx.Response(status) if body is None else httpx.Response(status, json=body)
    return router.route(method=method, url=url).mock(return_value=response)


def sent(route: respx.Route, index: int = -1) -> Any:
    return json.loads(route.calls[index].request.content)


PROOFS = [
    (lambda: LinkProof.password(PASSWORD), {"current_password": PASSWORD}),
    (lambda: LinkProof.password(SecretStr(PASSWORD)), {"current_password": PASSWORD}),
    (lambda: LinkProof.step_up_token(TOKEN), {"step_up_token": TOKEN}),
    (lambda: LinkProof.step_up_token(SecretStr(TOKEN)), {"step_up_token": TOKEN}),
]


@pytest.mark.parametrize("mode", MODES)
async def test_the_step_up_operations_have_their_exact_shapes(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    c = await signed(mode, respx_mock)
    start = answer(respx_mock, "POST", f"{LINKS}/step-up/start", 200, START)
    complete = answer(
        respx_mock,
        "POST",
        f"{LINKS}/step-up/complete",
        200,
        {"step_up_token": TOKEN, "expires_in_secs": 300},
    )
    started = await run(
        c.start_provider_link_step_up(link_id=LINK["id"], redirect_uri="https://app.test/cb?x=1")
    )
    done = await run(c.complete_provider_link_step_up(state=started.state, code=SecretStr(CODE)))
    assert sent(start) == {"link_id": LINK["id"], "redirect_uri": "https://app.test/cb?x=1"}
    assert sent(complete) == {"state": "st", "code": CODE}
    assert started.authorize_url == START["authorize_url"]
    assert done.step_up_token.get_secret_value() == TOKEN and done.expires_in_secs == 300
    assert TOKEN not in f"{done!r}{done!s}"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("proof,member", PROOFS, ids=["password", "secret", "token", "secret2"])
async def test_a_proof_sends_exactly_one_member(
    mode: str,
    proof: Callable[[], Any],
    member: dict[str, str],
    respx_mock: respx.MockRouter,
) -> None:
    c = await signed(mode, respx_mock)
    start = answer(respx_mock, "POST", f"{LINKS}/start", 200, START)
    unlink = answer(respx_mock, "DELETE", f"{LINKS}/{LINK['id']}", 204)
    accept = answer(respx_mock, "POST", f"{LINKS}/offer/complete", 200, RESULT)
    config = LINK["federation_config_id"]
    await run(
        c.start_provider_link_with_proof(
            federation_config_id=config, redirect_uri="https://a/cb", proof=proof()
        )
    )
    assert sent(start) == {
        "federation_config_id": config,
        "redirect_uri": "https://a/cb",
        **member,
    }
    await run(
        c.start_provider_link_with_proof(
            federation_config_id=config,
            redirect_uri="https://a/cb",
            proof=proof(),
            invitation_token=SecretStr("invite"),
        )
    )
    assert sent(start)["invitation_token"] == "invite"
    await run(c.unlink_provider_with_proof(link_id=LINK["id"], proof=proof()))
    assert sent(unlink) == member
    assert unlink.calls[0].request.headers["content-type"] == "application/json"
    result = await run(c.accept_provider_link_offer(offer=SecretStr(OFFER), proof=proof()))
    assert sent(accept) == {"offer": OFFER, **member}
    assert result.link.external_account == "ann@example.com"
    await run(c.accept_provider_link_offer(offer=OFFER))
    assert sent(accept) == {"offer": OFFER}
    rendered = f"{proof()!r}{proof()!s}"
    assert PASSWORD not in rendered and TOKEN not in rendered
    assert not [
        name
        for name in dir(proof())
        if not name.startswith("_") and name not in ("password", "step_up_token")
    ]


@pytest.mark.parametrize("mode", MODES)
async def test_the_released_link_operations_send_the_same_bytes(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    c = await signed(mode, respx_mock)
    start = answer(respx_mock, "POST", f"{LINKS}/start", 200, START)
    complete = answer(respx_mock, "POST", f"{LINKS}/complete", 200, RESULT)
    unlink = answer(respx_mock, "DELETE", f"{LINKS}/{LINK['id']}", 204)
    await run(
        c.start_provider_link(
            federation_config_id="f", redirect_uri="https://a/cb", current_password="pw"
        )
    )
    await run(c.complete_provider_link(state="s", code="c"))
    await run(c.unlink_provider(link_id=LINK["id"], current_password="pw"))
    assert start.calls[0].request.content == (
        b'{"federation_config_id":"f","redirect_uri":"https://a/cb","current_password":"pw"}'
    )
    assert complete.calls[0].request.content == b'{"state":"s","code":"c"}'
    assert unlink.calls[0].request.content == b'{"current_password":"pw"}'


@pytest.mark.parametrize("mode", MODES)
async def test_the_offer_is_described_and_declined(mode: str, respx_mock: respx.MockRouter) -> None:
    c = make(mode)  # public: no session is needed
    describe = answer(respx_mock, "POST", OFFERS, 200, DESCRIBED)
    decline = answer(respx_mock, "POST", f"{OFFERS}/decline", 204)
    offer = await run(c.get_provider_link_offer(offer=SecretStr(OFFER)))
    assert offer.model_dump() == DESCRIBED
    assert await run(c.decline_provider_link_offer(offer=OFFER)) is None
    assert sent(describe) == {"offer": OFFER} and sent(decline) == {"offer": OFFER}
    bare = {k: v for k, v in DESCRIBED.items() if k not in ("external_name", "tenant_slug")}
    answer(respx_mock, "POST", OFFERS, 200, bare)
    offer = await run(c.get_provider_link_offer(offer=OFFER))
    assert offer.external_name is None and offer.tenant_slug is None


@pytest.mark.parametrize("mode", MODES)
async def test_the_listing_decodes_with_and_without_the_new_members(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    c = await signed(mode, respx_mock)
    answer(respx_mock, "GET", LINKS, 200, {"links": [LINK], "providers": []})
    old = await run(c.list_my_provider_links())
    assert (old.step_up, old.first_password, old.links[0].can_step_up) == (None, None, None)
    for step_up, first, can in (
        ("password", "reset_mail", True),
        ("provider", "verify_email_first", False),
        ("unavailable", "administrator", False),
        ("a_method_added_later", "a_route_added_later", True),
    ):
        answer(
            respx_mock,
            "GET",
            LINKS,
            200,
            {
                "links": [{**LINK, "can_step_up": can}],
                "providers": [],
                "step_up": step_up,
                "first_password": first,
            },
        )
        listing = await run(c.list_my_provider_links())
        assert (listing.step_up, listing.first_password) == (step_up, first)
        assert listing.links[0].can_step_up is can


#: (method, url, call) of every new operation that needs a session.
def operations() -> dict[str, tuple[str, str, Callable[[Any], Any]]]:
    return {
        "start_provider_link_step_up": (
            "POST",
            f"{LINKS}/step-up/start",
            lambda c: c.start_provider_link_step_up(link_id="l", redirect_uri="https://a/cb"),
        ),
        "complete_provider_link_step_up": (
            "POST",
            f"{LINKS}/step-up/complete",
            lambda c: c.complete_provider_link_step_up(state="s", code=CODE),
        ),
        "start_provider_link_with_proof": (
            "POST",
            f"{LINKS}/start",
            lambda c: c.start_provider_link_with_proof(
                federation_config_id="f",
                redirect_uri="https://a/cb",
                proof=LinkProof.password(PASSWORD),
            ),
        ),
        "unlink_provider_with_proof": (
            "DELETE",
            f"{LINKS}/l",
            lambda c: c.unlink_provider_with_proof(
                link_id="l", proof=LinkProof.step_up_token(TOKEN)
            ),
        ),
        "get_provider_link_offer": (
            "POST",
            OFFERS,
            lambda c: c.get_provider_link_offer(offer=OFFER),
        ),
        "decline_provider_link_offer": (
            "POST",
            f"{OFFERS}/decline",
            lambda c: c.decline_provider_link_offer(offer=OFFER),
        ),
        "accept_provider_link_offer": (
            "POST",
            f"{LINKS}/offer/complete",
            lambda c: c.accept_provider_link_offer(offer=OFFER, proof=LinkProof.password(PASSWORD)),
        ),
    }


REFUSALS = [
    (400, {"error": "validation_error", "message": "bad"}, NetworkError),
    (401, {"error": "authentication_failed", "message": "no"}, AuthError),
    (401, {"error": "x", "message": "gone", "reason_code": "link_offer_invalid"}, AuthError),
    (403, {"error": "step_up_required", "message": "Confirm with your provider."}, AuthzError),
    (
        403,
        {"error": "step_up_required", "message": "m", "reason_code": "current_password"},
        AuthzError,
    ),
    (
        403,
        {
            "error": "step_up_unavailable",
            "message": "m",
            "reason_code": "provider_cannot_prove_sign_in",
        },
        AuthzError,
    ),
    (
        403,
        {"error": "step_up_unavailable", "message": "m", "reason_code": "sign_in_time_missing"},
        AuthzError,
    ),
    (
        403,
        {"error": "step_up_unavailable", "message": "m", "reason_code": "sign_in_too_old"},
        AuthzError,
    ),
    (404, {"error": "not_found", "message": "no"}, NotFoundError),
    (
        409,
        {"error": "conflict", "message": "m", "reason_code": "signed_in_to_another_account"},
        AuthzError,
    ),
]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", sorted(operations()))
async def test_a_refusal_is_raised_once_and_names_its_reason(
    mode: str,
    name: str,
    respx_mock: respx.MockRouter,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    c = await signed(mode, respx_mock)
    refresh = answer(respx_mock, "POST", f"{API}/auth/refresh", 200, {})
    method, url, call = operations()[name]
    rendered = []
    for status, body, kind in REFUSALS:
        route = answer(respx_mock, method, url, status, body)
        before = route.call_count
        with pytest.raises(kind) as raised:
            await run(call(c))
        error: Any = raised.value
        assert route.call_count - before == 1 and refresh.call_count == 0, (name, status)
        if isinstance(error, (AuthError, AuthzError)) and not isinstance(error, NotFoundError):
            assert error.reason_code == body.get("reason_code")
            assert error.error == body["error"]
            assert error.server_message == body["message"]
        rendered.append(f"{error!s}{error!r}{error.__cause__!r}")
    text = caplog.text + "".join(rendered)
    for secret in SECRETS:
        assert secret not in text


@pytest.mark.parametrize("mode", MODES)
async def test_an_account_whose_links_a_provider_manages(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    """§38.5 test 11."""
    c = await signed(mode, respx_mock)
    listing = answer(respx_mock, "GET", LINKS, 200, {"links": [], "providers": []})
    assert (await run(c.list_my_provider_links())).managed is False
    listing.mock(
        return_value=httpx.Response(200, json={"links": [], "providers": [], "managed": True})
    )
    assert (await run(c.list_my_provider_links())).managed is True

    body = {"error": "step_up_unavailable", "message": "m", "reason_code": "managed_by_provider"}
    for name in (
        "start_provider_link_with_proof",
        "unlink_provider_with_proof",
        "accept_provider_link_offer",
    ):
        method, url, call = operations()[name]
        route = answer(respx_mock, method, url, 403, body)
        before = route.call_count
        with pytest.raises(AuthzError) as raised:
            await run(call(c))
        assert (raised.value.error, raised.value.reason_code, raised.value.server_message) == (
            "step_up_unavailable",
            "managed_by_provider",
            "m",
        )
        assert route.call_count - before == 1, name

    # Nothing is refused locally: an administrator's invitation still works.
    method, url, _ = operations()["start_provider_link_with_proof"]
    start = answer(
        respx_mock,
        method,
        url,
        200,
        {"authorize_url": "https://idp.example.test/a", "state": "st", "expires_in_secs": 60},
    )
    before = start.call_count
    await run(
        c.start_provider_link(
            federation_config_id="11111111-1111-4111-8111-111111111111",
            redirect_uri="https://app.example.test/cb",
            current_password=PASSWORD,
            invitation_token="invitation",
        )
    )
    assert start.call_count - before == 1


def sign_ins() -> dict[str, tuple[str, Callable[[Any], Any]]]:
    return {
        "sso_complete": (
            f"{API}/auth/federation/oidc/callback",
            lambda c: c.sso_complete(state="s", code="c"),
        ),
        "sso_complete_oauth2": (
            f"{API}/auth/federation/oauth2/callback",
            lambda c: c.sso_complete_oauth2(state="s", code="c"),
        ),
        "sso_complete_handoff": (
            f"{API}/auth/federation/handoff",
            lambda c: c.sso_complete_handoff(code="c"),
        ),
    }


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", sorted(sign_ins()))
async def test_a_refused_sign_in_carries_the_link_offer(
    mode: str, name: str, respx_mock: respx.MockRouter
) -> None:
    url, call = sign_ins()[name]
    c = make(mode)
    body = {"error": "conflict", "message": "An account exists.", "link_offer": OFFER}
    route = answer(respx_mock, "POST", url, 409, body)
    with pytest.raises(AuthzError) as raised:
        await run(call(c))
    error = raised.value
    assert error.link_offer is not None and error.link_offer.get_secret_value() == OFFER
    assert error.server_message == "An account exists."
    assert OFFER not in f"{error!s}{error!r}{vars(error)!r}{error.__cause__!r}"
    assert route.call_count == 1
    del body["link_offer"]
    answer(respx_mock, "POST", url, 409, body)
    with pytest.raises(AuthzError) as raised:
        await run(call(c))
    assert raised.value.link_offer is None


@pytest.mark.parametrize("mode", MODES)
async def test_the_binding_cookie_survives_the_sign_in_between(
    mode: str, respx_mock: respx.MockRouter
) -> None:
    c = make(mode)
    respx_mock.post(f"{API}/auth/federation/oidc/start").mock(
        return_value=httpx.Response(
            200,
            json={"authorize_url": "https://idp.example/a", "state": "s", "expires_in_secs": 60},
            headers=[("Set-Cookie", f"{BIND}=bind-1; Path=/; Secure; HttpOnly; SameSite=Lax")],
        )
    )
    answer(
        respx_mock,
        "POST",
        f"{API}/auth/federation/oidc/callback",
        409,
        {"error": "conflict", "message": "m", "link_offer": OFFER},
    )
    respx_mock.post(f"{API}/auth/login").mock(return_value=signed_in("a"))
    describe = answer(respx_mock, "POST", OFFERS, 200, DESCRIBED)
    accept = answer(respx_mock, "POST", f"{LINKS}/offer/complete", 200, RESULT)
    decline = answer(respx_mock, "POST", f"{OFFERS}/decline", 204)

    await run(c.sso_start(federation_config_id="f", redirect_uri="https://a/cb"))
    with pytest.raises(AuthzError) as raised:
        await run(c.sso_complete(state="s", code="c"))
    offer = raised.value.link_offer
    await run(c.get_provider_link_offer(offer=offer))
    await run(c.login("a@example.test", "pw"))
    await run(c.accept_provider_link_offer(offer=offer))
    await run(c.decline_provider_link_offer(offer=offer))
    for route in (describe, accept, decline):
        assert f"{BIND}=bind-1" in route.calls[0].request.headers.get("cookie", "")
    assert "axiam_access=" in accept.calls[0].request.headers["cookie"]
    assert accept.calls[0].request.headers["x-csrf-token"] == "csrf-a-1"


async def test_accepting_after_a_logout_sends_nothing(respx_mock: respx.MockRouter) -> None:
    c = await signed("sync", respx_mock)
    respx_mock.post(f"{API}/auth/logout").mock(return_value=httpx.Response(204))
    accept = answer(respx_mock, "POST", f"{LINKS}/offer/complete", 200, RESULT)
    c.logout()
    with pytest.raises(AuthError):
        c.accept_provider_link_offer(offer=OFFER)
    assert accept.call_count == 0


def test_the_public_names() -> None:
    for name in (
        "start_provider_link_step_up",
        "complete_provider_link_step_up",
        "start_provider_link_with_proof",
        "unlink_provider_with_proof",
        "get_provider_link_offer",
        "decline_provider_link_offer",
        "accept_provider_link_offer",
    ):
        assert inspect.signature(getattr(AxiamClient, name)) is not None
        assert inspect.iscoroutinefunction(getattr(AsyncAxiamClient, name))
