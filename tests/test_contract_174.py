"""CONTRACT 1.74 — step-up, lock reports, role sources, legacy link pair, §38 link flow.

Covers the generated-surface additions this round (§27.16, §5.2 rule 4) that the
per-operation conformance suite cannot see -- optional bodies, secret wrapping,
open enumerations -- and the §38.5 required tests for the browser link operations.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from axiam_sdk import AuthError, AuthzError, NetworkError
from axiam_sdk.management import models
from axiam_sdk.management._errors import NotFoundError
from tests.management_support import (
    BASE_URL,
    EXAMPLE_ID,
    expected_surface,
    mount_json,
    with_async_client,
    with_client,
)

PASSWORD = secrets.token_urlsafe(24)  # fixture secrets are generated per run, never literal
INVITE = secrets.token_urlsafe(24)
CODE = secrets.token_urlsafe(24)
STATE_TOKEN = secrets.token_urlsafe(16)
SECRETS = (PASSWORD, INVITE, CODE, STATE_TOKEN)
LINKS = "/api/v1/users/me/federation-links"
CONFIG_ID = "55555555-5555-4555-8555-555555555555"
LINK_ID = "66666666-6666-4666-8666-666666666666"

LINK = {
    "id": LINK_ID,
    "federation_config_id": CONFIG_ID,
    "provider_name": "Example",
    "provider_kind": "quantum_idp",
    "external_account": "alice@example.com",
    "external_email": "alice@example.com",
    "created_at": "2026-12-21T00:00:00Z",
}
ROLE = {
    "created_at": "2026-09-24T00:00:00Z",
    "description": "d",
    "id": "77777777-7777-4777-8777-777777777777",
    "is_global": False,
    "name": "r",
    "tenant_id": "33333333-3333-4333-8333-333333333333",
    "updated_at": "2026-09-24T00:00:00Z",
}
REPORT = {
    "id": EXAMPLE_ID,
    "tenant_id": "33333333-3333-4333-8333-333333333333",
    "user_id": EXAMPLE_ID,
    "change_id": EXAMPLE_ID,
    "old_email": "old@example.com",
    "new_email": "new@example.com",
    "changed_at": "2026-12-20T00:00:00Z",
    "reported_at": "2026-12-20T01:00:00Z",
    "status": "open",
    "previous_address_restored": False,
    "lock_incomplete": False,
}


def _json(request: httpx.Request) -> Any:
    return json.loads(request.content)


def _calls(route: respx.Route) -> list[httpx.Request]:
    return [call.request for call in route.calls]


# --------------------------------------------------------------------------
# Registry size
# --------------------------------------------------------------------------


def test_the_registry_declares_206_operations() -> None:
    assert len(expected_surface()) == 206


# --------------------------------------------------------------------------
# §27.16 (a) — users.list_roles role sources
# --------------------------------------------------------------------------


def test_list_roles_decodes_every_source_shape() -> None:
    group = "88888888-8888-4888-8888-888888888888"
    rows = [
        {"role": ROLE, "source": "direct"},
        {"role": ROLE, "source": "group", "group_id": group, "group_name": "Admins"},
        {"role": ROLE, "source": "group"},
        {"role": ROLE, "source": "delegated", "inherit": False},
    ]
    with with_client() as (router, client):
        mount_json(router, "GET", f"/api/v1/users/{EXAMPLE_ID}/roles", 200, rows)
        got = client.users.list_roles(EXAMPLE_ID)
    assert [r.source for r in got] == ["direct", "group", "group", "delegated"]
    assert (got[1].group_id, got[1].group_name) == (group, "Admins")
    assert (got[2].group_id, got[2].group_name) == (None, None)
    assert got[3].source == "delegated"  # an unknown source decodes openly
    assert [r.inherits for r in got] == [True, True, True, False]


# --------------------------------------------------------------------------
# §27.16 (b) — users.update current_password
# --------------------------------------------------------------------------


def test_update_sends_current_password_when_given_and_omits_it_otherwise() -> None:
    with with_client() as (router, client):
        route = router.put(f"{BASE_URL}/api/v1/users/{EXAMPLE_ID}").mock(
            return_value=httpx.Response(200, json={})
        )
        body = models.UpdateUserRequest(email="a@example.com", current_password=SecretStr(PASSWORD))
        assert PASSWORD not in f"{body!r}{body}{body.model_dump_json()}"
        try:
            client.users.update(EXAMPLE_ID, body)
        except Exception:  # the empty response body is not under test
            pass
        try:
            client.users.update(EXAMPLE_ID, models.UpdateUserRequest(email="a@example.com"))
        except Exception:
            pass
    sent = [_json(r) for r in _calls(route)]
    assert sent[0] == {"email": "a@example.com", "current_password": PASSWORD}
    assert sent[1] == {"email": "a@example.com"}


# --------------------------------------------------------------------------
# §27.16 (d) — the optional step-up body
# --------------------------------------------------------------------------

STEP_UP = [
    ("delete_mfa_method", "DELETE", f"/api/v1/users/{EXAMPLE_ID}/mfa-methods/m1", ("m1",)),
    ("reset_mfa", "POST", f"/api/v1/users/{EXAMPLE_ID}/reset-mfa", ()),
]


@pytest.mark.parametrize(("name", "method", "path", "extra"), STEP_UP)
def test_step_up_body_is_exact_with_a_password_and_absent_without(
    name: str, method: str, path: str, extra: tuple[str, ...]
) -> None:
    with with_client() as (router, client):
        route = mount_json(router, method, path, 204, None)
        op = getattr(client.users, name)
        op(EXAMPLE_ID, *extra)
        op(EXAMPLE_ID, *extra, current_password=SecretStr(PASSWORD))
        op(EXAMPLE_ID, *extra, current_password=PASSWORD)
    plain, wrapped, bare = _calls(route)
    assert plain.content == b"" and "content-type" not in plain.headers
    assert _json(wrapped) == {"current_password": PASSWORD}
    assert _json(bare) == {"current_password": PASSWORD}
    assert wrapped.headers["content-type"] == "application/json"


@pytest.mark.parametrize(("name", "method", "path", "extra"), STEP_UP)
async def test_step_up_body_async(
    name: str, method: str, path: str, extra: tuple[str, ...]
) -> None:
    async with with_async_client() as (router, client):
        route = mount_json(router, method, path, 204, None)
        op = getattr(client.users, name)
        await op(EXAMPLE_ID, *extra)
        await op(EXAMPLE_ID, *extra, current_password=SecretStr(PASSWORD))
    plain, wrapped = _calls(route)
    assert plain.content == b"" and "content-type" not in plain.headers
    assert _json(wrapped) == {"current_password": PASSWORD}


def test_a_refused_password_is_not_re_sent_by_the_refresh_guard() -> None:
    with with_client() as (router, client):
        route = mount_json(router, "POST", f"/api/v1/users/{EXAMPLE_ID}/reset-mfa", 401, {})
        refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(
            return_value=httpx.Response(200, json={})
        )
        with pytest.raises(AuthError):
            client.users.reset_mfa(EXAMPLE_ID, current_password=PASSWORD)
    assert len(_calls(route)) == 1
    assert not refresh.called


# --------------------------------------------------------------------------
# §27.16 (f) — the legacy OIDC link pair
# --------------------------------------------------------------------------


def test_oidc_authorize_wraps_the_password_and_decodes_state_and_callback_decodes_account() -> None:
    with with_client() as (router, client):
        authorize = mount_json(
            router,
            "POST",
            "/api/v1/federation/oidc/authorize",
            200,
            {"url": "https://idp.example/auth?state=s1", "state": "s1"},
        )
        callback = mount_json(
            router,
            "POST",
            "/api/v1/federation/oidc/callback",
            200,
            {
                "user_id": EXAMPLE_ID,
                "federation_link_id": LINK_ID,
                "newly_provisioned": False,
                "external_account": "alice@example.com",
            },
        )
        request = models.OidcAuthorizeRequest(
            config_id=CONFIG_ID,
            nonce="n",
            redirect_uri="https://app.example/cb",
            current_password=SecretStr(PASSWORD),
        )
        assert PASSWORD not in f"{request!r}{request.model_dump_json()}"
        out = client.federation.oidc_authorize(request)
        done = client.federation.oidc_callback(
            models.OidcCallbackRequest(
                code="c",
                config_id=CONFIG_ID,
                nonce="n",
                redirect_uri="https://app.example/cb",
                state=out.state,
            )
        )
    assert out.state == "s1"
    assert _json(_calls(authorize)[0])["current_password"] == PASSWORD
    assert done.external_account == "alice@example.com" and done.newly_provisioned is False
    assert callback.called


# --------------------------------------------------------------------------
# Lock reports
# --------------------------------------------------------------------------


def test_resolve_lock_report_sends_the_outcome_and_decodes_the_response() -> None:
    resolved = {**REPORT, "status": "resolved", "outcome": "restore_previous"}
    with with_client() as (router, client):
        route = mount_json(
            router,
            "POST",
            f"/api/v1/account-lock-reports/{EXAMPLE_ID}/unlock",
            200,
            {"report": resolved, "account_status": "Active", "password_reset_sent": True},
        )
        out = client.users.resolve_lock_report(
            EXAMPLE_ID, models.UnlockRequest(outcome="restore_previous", resolution_note="phoned")
        )
        assert out.report.status == "resolved" and out.password_reset_sent is True
        client.users.resolve_lock_report(EXAMPLE_ID, models.UnlockRequest(outcome="reject_report"))
    first, second = _calls(route)
    assert _json(first) == {"outcome": "restore_previous", "resolution_note": "phoned"}
    assert _json(second) == {"outcome": "reject_report"}


def test_unknown_lock_report_values_decode_openly() -> None:
    with with_client() as (router, client):
        mount_json(
            router,
            "GET",
            f"/api/v1/account-lock-reports/{EXAMPLE_ID}",
            200,
            {**REPORT, "status": "escalated", "outcome": "future_outcome"},
        )
        report = client.users.get_lock_report(EXAMPLE_ID)
    assert (report.status, report.outcome) == ("escalated", "future_outcome")


def test_list_lock_reports_filters_by_status() -> None:
    with with_client() as (router, client):
        route = mount_json(
            router,
            "GET",
            "/api/v1/account-lock-reports",
            200,
            {"items": [REPORT], "total": 1, "offset": 0, "limit": 50},
        )
        page = client.users.list_lock_reports(status="open")
    assert _calls(route)[0].url.params["status"] == "open"
    assert page.items[0].old_email == "old@example.com"


# --------------------------------------------------------------------------
# §5.2 rule 4 — mfa_confirm and webauthn_register_finish
# --------------------------------------------------------------------------


def test_mfa_confirm_sends_current_password_only_when_given() -> None:
    with with_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/auth/mfa/confirm", 200, {"mfa_enabled": True})
        assert client.mfa_confirm(totp_code="123456") is True
        client.mfa_confirm(totp_code="123456", current_password=SecretStr(PASSWORD))
    plain, with_password = _calls(route)
    assert _json(plain) == {"totp_code": "123456"}
    assert _json(with_password) == {"totp_code": "123456", "current_password": PASSWORD}


async def test_mfa_confirm_async() -> None:
    async with with_async_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/auth/mfa/confirm", 200, {"mfa_enabled": True})
        await client.mfa_confirm(totp_code="1")
        await client.mfa_confirm(totp_code="1", current_password=PASSWORD)
    assert [_json(r) for r in _calls(route)] == [
        {"totp_code": "1"},
        {"totp_code": "1", "current_password": PASSWORD},
    ]


def test_mfa_confirm_does_not_re_send_after_a_401() -> None:
    with with_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/auth/mfa/confirm", 401, {})
        refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(
            return_value=httpx.Response(200, json={})
        )
        with pytest.raises(AuthError):
            client.mfa_confirm(totp_code="1", current_password=PASSWORD)
    assert len(_calls(route)) == 1 and not refresh.called


CREDENTIAL = {
    "id": "cred-1",
    "name": "key",
    "credential_name": "key",
    "created_at": "2026-12-21T00:00:00Z",
}


def test_webauthn_register_finish_sends_current_password_only_when_given() -> None:
    with with_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/auth/webauthn/register/finish", 200, CREDENTIAL)
        for password in (None, SecretStr(PASSWORD)):
            try:
                client.webauthn_register_finish(
                    state_token=STATE_TOKEN,
                    credential_name="key",
                    response={"id": "x"},
                    current_password=password,
                )
            except Exception:  # the credential decode is not under test
                pass
    plain, with_password = (_json(r) for r in _calls(route))
    assert "current_password" not in plain
    assert with_password["current_password"] == PASSWORD


async def test_webauthn_register_finish_async() -> None:
    async with with_async_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/auth/webauthn/register/finish", 200, CREDENTIAL)
        try:
            await client.webauthn_register_finish(
                state_token=STATE_TOKEN,
                credential_name="key",
                response={"id": "x"},
                current_password=PASSWORD,
            )
        except Exception:
            pass
    assert _json(_calls(route)[0])["current_password"] == PASSWORD


# --------------------------------------------------------------------------
# §38.5 — browser link operations
# --------------------------------------------------------------------------

START = {
    "authorize_url": "https://idp.example/authorize?x=1",
    "state": "link-state",
    "expires_in_secs": 600,
}
BIND = "__Host-axiam_fed_bind"


def test_link_request_shapes() -> None:
    with with_client() as (router, client):
        listing = mount_json(router, "GET", LINKS, 200, {"links": [], "providers": []})
        start = mount_json(router, "POST", f"{LINKS}/start", 200, START)
        complete = mount_json(
            router, "POST", f"{LINKS}/complete", 200, {"link": LINK, "already_linked": False}
        )
        unlink = mount_json(router, "DELETE", f"{LINKS}/{LINK_ID}", 204, None)

        client.list_my_provider_links()
        client.start_provider_link(
            federation_config_id=CONFIG_ID,
            redirect_uri="https://app.example/cb?x=1",
            current_password=PASSWORD,
        )
        client.start_provider_link(
            federation_config_id=CONFIG_ID,
            redirect_uri="https://app.example/cb",
            current_password=SecretStr(PASSWORD),
            invitation_token=SecretStr(INVITE),
        )
        client.complete_provider_link(state="link-state", code=SecretStr(CODE))
        client.unlink_provider(link_id=LINK_ID, current_password=PASSWORD)

    assert listing.calls.call_count == 1 and not _calls(listing)[0].content
    plain, invited = (_json(r) for r in _calls(start))
    assert plain == {
        "federation_config_id": CONFIG_ID,
        "redirect_uri": "https://app.example/cb?x=1",  # verbatim
        "current_password": PASSWORD,
    }
    assert invited["invitation_token"] == INVITE
    assert _json(_calls(complete)[0]) == {"state": "link-state", "code": CODE}
    delete = _calls(unlink)[0]
    assert delete.headers["content-type"] == "application/json"
    assert _json(delete) == {"current_password": PASSWORD}


def test_link_start_and_complete_share_cookie_jar() -> None:
    with with_client() as (router, client):
        router.post(f"{BASE_URL}{LINKS}/start").mock(
            return_value=httpx.Response(
                200,
                json=START,
                headers=[("Set-Cookie", f"{BIND}=bind-value; Path=/; Secure; HttpOnly")],
            )
        )
        complete = mount_json(
            router, "POST", f"{LINKS}/complete", 200, {"link": LINK, "already_linked": False}
        )
        started = client.start_provider_link(
            federation_config_id=CONFIG_ID, redirect_uri="https://a/cb", current_password=PASSWORD
        )
        client.complete_provider_link(state=started.state, code=CODE)
    assert f"{BIND}=bind-value" in _calls(complete)[0].headers["cookie"]


async def test_link_start_and_complete_share_cookie_jar_async() -> None:
    async with with_async_client() as (router, client):
        router.post(f"{BASE_URL}{LINKS}/start").mock(
            return_value=httpx.Response(
                200,
                json=START,
                headers=[("Set-Cookie", f"{BIND}=bind-value; Path=/; Secure; HttpOnly")],
            )
        )
        complete = mount_json(
            router, "POST", f"{LINKS}/complete", 200, {"link": LINK, "already_linked": True}
        )
        started = await client.start_provider_link(
            federation_config_id=CONFIG_ID, redirect_uri="https://a/cb", current_password=PASSWORD
        )
        result = await client.complete_provider_link(state=started.state, code=CODE)
    assert f"{BIND}=bind-value" in _calls(complete)[0].headers["cookie"]
    assert result.already_linked is True


def test_link_result_decoded() -> None:
    provider = {
        "id": CONFIG_ID,
        "provider_name": "Example",
        "provider_kind": "future_kind",
        "protocol": "FuturePlex",
        "linkable_in_browser": True,
        "linkable_with_native_token": False,
    }
    with with_client() as (router, client):
        mount_json(router, "GET", LINKS, 200, {"links": [LINK], "providers": [provider]})
        done = mount_json(
            router, "POST", f"{LINKS}/complete", 200, {"link": LINK, "already_linked": False}
        )
        listing = client.list_my_provider_links()
        fresh = client.complete_provider_link(state="s", code=CODE)
        done.mock(return_value=httpx.Response(200, json={"link": LINK, "already_linked": True}))
        again = client.complete_provider_link(state="s", code=CODE)
    assert listing.links[0].external_account == "alice@example.com"
    assert listing.links[0].provider_kind == "quantum_idp"
    assert (listing.providers[0].protocol, listing.providers[0].provider_kind) == (
        "FuturePlex",
        "future_kind",
    )
    assert fresh.already_linked is False and fresh.link.external_account == "alice@example.com"
    assert again.already_linked is True and again.link.external_account == "alice@example.com"


STATUS_TO_ERROR: list[tuple[int, type[Exception]]] = [
    (400, NetworkError),
    (401, AuthError),
    (403, AuthzError),
    (404, NotFoundError),
    (409, AuthzError),
    (429, NetworkError),
]


def _link_calls(client: Any) -> list[Any]:
    return [
        lambda: client.list_my_provider_links(),
        lambda: client.start_provider_link(
            federation_config_id=CONFIG_ID,
            redirect_uri="https://a/cb",
            current_password=PASSWORD,
            invitation_token=INVITE,
        ),
        lambda: client.complete_provider_link(state="s", code=CODE),
        lambda: client.unlink_provider(link_id=LINK_ID, current_password=PASSWORD),
    ]


@pytest.mark.parametrize(("status", "error"), STATUS_TO_ERROR)
def test_link_errors_mapped_once(status: int, error: type[Exception]) -> None:
    with with_client() as (router, client):
        refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(
            return_value=httpx.Response(200, json={})
        )
        routes = [
            mount_json(router, "GET", LINKS, status, {"message": "refused"}),
            mount_json(router, "POST", f"{LINKS}/start", status, {"message": "refused"}),
            mount_json(router, "POST", f"{LINKS}/complete", status, {"message": "refused"}),
            mount_json(router, "DELETE", f"{LINKS}/{LINK_ID}", status, {"message": "refused"}),
        ]
        for index, (call, route) in enumerate(zip(_link_calls(client), routes, strict=True)):
            # Only the list, which carries no password or proof, enters the §9 guard.
            listing_refused = status == 401 and index == 0
            with pytest.raises(error) as raised:
                call()
            if status == 404:
                assert isinstance(raised.value, NotFoundError)
            assert len(_calls(route)) == (2 if listing_refused else 1), "no retry, no re-send"
        assert refresh.call_count == (1 if status == 401 else 0)


def test_link_secrets_not_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    rendered: list[str] = []
    with with_client() as (router, client):
        mount_json(router, "GET", LINKS, 200, {"links": [LINK], "providers": []})
        mount_json(router, "POST", f"{LINKS}/start", 200, START)
        mount_json(
            router, "POST", f"{LINKS}/complete", 200, {"link": LINK, "already_linked": False}
        )
        mount_json(router, "DELETE", f"{LINKS}/{LINK_ID}", 204, None)
        rendered.append(repr(client.list_my_provider_links()))
        rendered.append(
            repr(
                client.start_provider_link(
                    federation_config_id=CONFIG_ID,
                    redirect_uri="https://a/cb",
                    current_password=SecretStr(PASSWORD),
                    invitation_token=SecretStr(INVITE),
                )
            )
        )
        rendered.append(repr(client.complete_provider_link(state="s", code=SecretStr(CODE))))
        client.unlink_provider(link_id=LINK_ID, current_password=PASSWORD)

        for status in (400, 401, 403, 404, 409, 429):
            for method, path in (
                ("POST", f"{LINKS}/start"),
                ("POST", f"{LINKS}/complete"),
                ("DELETE", f"{LINKS}/{LINK_ID}"),
            ):
                mount_json(router, method, path, status, {"message": "refused"})
            for call in _link_calls(client)[1:]:
                with pytest.raises(Exception) as raised:  # noqa: PT011
                    call()
                rendered.append(f"{raised.value!s}{raised.value!r}{raised.value.__cause__!r}")
    text = caplog.text + "".join(rendered)
    for secret in SECRETS:
        assert secret not in text
