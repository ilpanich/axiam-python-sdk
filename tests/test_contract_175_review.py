"""Final review of contract 1.75: what a failed logout raises (§2), the
auto-paging walk against a server that clamps (§27.9), an unknown registration
token, and the tenant of a packaged callback handler (§12.8 rule 5)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import django
import httpx
import pytest
import respx
from django.conf import settings as django_settings
from django.test import RequestFactory
from fastapi import FastAPI
from fastapi.testclient import TestClient

from axiam_sdk import AsyncAxiamClient, AxiamClient, MemoryOidcStateStore, NetworkError
from axiam_sdk.django.oidc import oidc_login_views
from axiam_sdk.fastapi import oidc_login_router
from axiam_sdk.management import NotFoundError, PageRequest
from tests._oidc_testkit import BASE_URL, CLIENT_ID, discovery_document
from tests.management_support import EXAMPLE_ID, mount_json, with_async_client, with_client
from tests.test_session_matrix import Server, aclient, assert_holds_nothing, client

TOKENS = "/api/v1/oauth2-clients/registration-tokens"
REDIRECT_URI = "https://app.test/oidc/callback"
CONFIGURED = "66666666-6666-4666-8666-666666666666"

# ---------------------------------------------------------------- logout errors

TRANSPORT = [
    httpx.ConnectError("down"),
    httpx.ReadTimeout("slow"),
    httpx.RemoteProtocolError("cut"),
]


def _raising(exc: Exception) -> Any:
    def answer(request: httpx.Request) -> httpx.Response:
        raise exc

    return answer


@pytest.mark.parametrize("exc", TRANSPORT, ids=lambda e: type(e).__name__)
def test_a_logout_that_cannot_reach_the_server_is_a_network_error(
    respx_mock: respx.MockRouter, exc: Exception
) -> None:
    server = Server(respx_mock)
    server.logout.mock(side_effect=_raising(exc))
    c = client()
    c.login("a@x", "pw")
    with pytest.raises(NetworkError, match="logout"):
        c.logout()
    assert_holds_nothing(c)


@pytest.mark.parametrize("exc", TRANSPORT, ids=lambda e: type(e).__name__)
async def test_an_async_logout_that_cannot_reach_the_server_is_a_network_error(
    respx_mock: respx.MockRouter, exc: Exception
) -> None:
    server = Server(respx_mock)
    server.logout.mock(side_effect=_raising(exc))
    c = aclient()
    await c.login("a@x", "pw")
    with pytest.raises(NetworkError, match="logout"):
        await c.logout()
    assert_holds_nothing(c)


# ---------------------------------------------------------------- §27.9 walk


def _clamped(total: int, cap: int, offsets: list[int]) -> Any:
    def answer(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params.get("offset", "0"))
        offsets.append(offset)
        items = [
            {
                "id": f"{i:08d}-0000-4000-8000-000000000000",
                "tenant_id": EXAMPLE_ID,
                "username": f"u{i}",
                "email": f"u{i}@example.test",
                "email_verified": True,
                "failed_login_attempts": 0,
                "is_locked": False,
                "metadata": {},
                "mfa_enabled": False,
                "status": "Active",
                "created_at": "2026-12-27T00:00:00Z",
                "updated_at": "2026-12-27T00:00:00Z",
            }
            for i in range(offset, min(offset + cap, total))
        ]
        return httpx.Response(
            200, json={"items": items, "total": total, "offset": offset, "limit": cap}
        )

    return answer


def test_the_walk_advances_by_the_rows_received() -> None:
    offsets: list[int] = []
    with with_client() as (router, c):
        router.get(url__regex=r".*/api/v1/users(\?.*)?$").mock(
            side_effect=_clamped(450, 200, offsets)
        )
        rows = c.users.list_all(PageRequest(limit=500))
    assert offsets == [0, 200, 400]
    assert len({row.id for row in rows}) == len(rows) == 450


async def test_the_async_walk_advances_by_the_rows_received() -> None:
    offsets: list[int] = []
    async with with_async_client() as (router, c):
        router.get(url__regex=r".*/api/v1/users(\?.*)?$").mock(
            side_effect=_clamped(450, 200, offsets)
        )
        rows = await c.users.list_all(PageRequest(limit=500))
    assert offsets == [0, 200, 400]
    assert len({row.id for row in rows}) == len(rows) == 450


def test_an_unknown_registration_token_is_not_found() -> None:
    body = {"error": "not_found", "message": "Resource not found"}
    with with_client() as (router, c):
        mount_json(router, "DELETE", f"{TOKENS}/{EXAMPLE_ID}", 404, body)
        with pytest.raises(NotFoundError):
            c.oauth2_clients.revoke_registration_token(EXAMPLE_ID)


# ---------------------------------------------------------------- §12.8 rule 5


def _discovery(router: respx.MockRouter) -> respx.Route:
    router.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=discovery_document())
    )
    return router.post(url__startswith=f"{BASE_URL}/oauth2/token").mock(
        return_value=httpx.Response(400, json={"error": "invalid_grant"})
    )


class _Django:
    def __init__(self, slug: str, **options: Any) -> None:
        # At run time, not at import: a module that needs more settings configures first.
        if not django_settings.configured:
            django_settings.configure(DEBUG=True, USE_TZ=True)
            django.setup()
        self.client = AxiamClient(base_url=BASE_URL, tenant_slug=slug, client_id=CLIENT_ID)
        self.store = MemoryOidcStateStore()
        self.login_view, self.callback_view = oidc_login_views(
            self.client, redirect_uri=REDIRECT_URI, store=self.store, **options
        )

    def login(self) -> tuple[int, str, str, str]:
        response = self.login_view(RequestFactory().get("/oidc/login"))
        cookie = "; ".join(m.OutputString().split(";")[0] for m in response.cookies.values())
        return (
            response.status_code,
            response.headers.get("Location", ""),
            cookie,
            response.content.decode() if response.status_code >= 400 else "",
        )

    def callback(self, state: str, cookie: str) -> None:
        self.callback_view(
            RequestFactory().get(
                "/oidc/callback", {"state": state, "code": "c"}, HTTP_COOKIE=cookie
            )
        )


class _FastApi:
    def __init__(self, slug: str, **options: Any) -> None:
        self.client = AsyncAxiamClient(base_url=BASE_URL, tenant_slug=slug, client_id=CLIENT_ID)
        app = FastAPI()
        app.include_router(oidc_login_router(self.client, redirect_uri=REDIRECT_URI, **options))
        self.http = TestClient(app, follow_redirects=False)

    def login(self) -> tuple[int, str, str, str]:
        response = self.http.get("/login")
        cookie = "; ".join(h.split(";")[0] for h in response.headers.get_list("set-cookie"))
        return (
            response.status_code,
            response.headers.get("location", ""),
            cookie,
            response.text if response.status_code >= 400 else "",
        )

    def callback(self, state: str, cookie: str) -> None:
        self.http.get("/callback", params={"state": state, "code": "c"}, headers={"cookie": cookie})


GLUE = [_Django, _FastApi]


def _tenant_of_the_token_request(glue: Any, route: respx.Route) -> str:
    status, location, cookie, _ = glue.login()
    assert status == 302 or status == 307
    glue.callback(parse_qs(urlsplit(location).query)["state"][0], cookie)
    return str(route.calls.last.request.url.params["tenant_id"])


@pytest.mark.parametrize("make", GLUE)
def test_with_no_tenant_the_login_route_fails_before_the_redirect(
    respx_mock: respx.MockRouter, make: Any
) -> None:
    route = _discovery(respx_mock)
    glue = make("acme")
    status, location, _, body = glue.login()
    assert status == 500 and location == ""
    assert "tenant_id" in body
    assert route.call_count == 0


@pytest.mark.parametrize("make", GLUE)
def test_the_tenant_of_the_exchange(respx_mock: respx.MockRouter, make: Any) -> None:
    route = _discovery(respx_mock)
    # The option.
    assert _tenant_of_the_token_request(make("acme", tenant_id=EXAMPLE_ID), route) == EXAMPLE_ID
    # Else the client's configured tenant, when that is a UUID.
    assert _tenant_of_the_token_request(make(CONFIGURED), route) == CONFIGURED
    # Else what an earlier sign-in resolved.
    glue = make("acme")
    glue.client._resolved_tenant_id = EXAMPLE_ID
    assert _tenant_of_the_token_request(glue, route) == EXAMPLE_ID
