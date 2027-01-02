"""CONTRACT.md §27.4 rule 3: an organization or tenant id taken from the session goes out only
under that session's credentials."""

from __future__ import annotations

import base64
import inspect
import json
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient, _opaque, _send_mark
from tests._opaque_fake import FakeOpaqueLibrary

BASE_URL = "https://example.test"
API = f"{BASE_URL}/api/v1"
NAMED = str(uuid.UUID(int=77))
PAGE = {"items": [], "total": 0, "offset": 0, "limit": 50}


def org(who: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"org-{who}"))


def tenant(who: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"tenant-{who}"))


def token(who: str, number: int = 1) -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claims = {
        "sub": who,
        "tenant_id": tenant(who),
        "org_id": org(who),
        "jti": f"{who}-{number}",
        "exp": 9999999999,
    }
    return f"{part({'alg': 'EdDSA'})}.{part(claims)}.sig"


def session(who: str, number: int = 1) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "user": {"id": who, "tenant_id": tenant(who)},
            "session_id": who,
            "expires_in": 900,
        },
        headers=[
            ("set-cookie", f"axiam_access={token(who, number)}; Path=/"),
            ("set-cookie", f"axiam_refresh=r-{who}; Path=/api/v1/auth/refresh"),
            ("x-csrf-token", f"csrf-{who}"),
        ],
    )


class Server:
    """Signs in whoever the address names, and records every other request."""

    def __init__(self, router: respx.MockRouter) -> None:
        self.seen: list[httpx.Request] = []
        router.post(f"{API}/auth/login").mock(
            side_effect=lambda r: session(json.loads(r.content)["username_or_email"].split("@")[0])
        )
        self.refresh = router.post(f"{API}/auth/refresh").mock(
            side_effect=lambda r: session("a", 2)
        )
        router.post(f"{API}/auth/logout").mock(return_value=httpx.Response(204))
        router.route().mock(side_effect=self.answer)

    def answer(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return httpx.Response(200, json=PAGE)


async def settle(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


@pytest.fixture(params=[AxiamClient, AsyncAxiamClient], ids=["sync", "async"])
def make(request: pytest.FixtureRequest) -> Callable[..., Any]:
    def build(**kwargs: Any) -> Any:
        return request.param(
            base_url=BASE_URL, tenant_slug="acme", **{"org_slug": "acme", **kwargs}
        )

    return build


CALLS: dict[str, Callable[[Any], Any]] = {
    "org": lambda c: c.tenants.list(),
    "org, all pages": lambda c: c.tenants.list_all(),
    "tenant": lambda c: c.ssf.list_streams(),
    "tenant, write": lambda c: c.ssf.delete_stream(NAMED),
}


def sign_b_in(c: Any) -> None:
    """Another sign-in, adopted at once: what ``login`` does when its answer arrives."""
    with c._session.signing_in():
        ticket = _send_mark.signing_in.get()
        assert ticket is not None
        ticket.response = session("b")
        ticket.response.request = httpx.Request("POST", f"{API}/auth/login")
        c._absorb_session_cookies()


CHANGES: dict[str, Callable[[Any], None]] = {
    "sign-in": sign_b_in,
    "logout": lambda c: c._session.end(),
    "logout, sign-in": lambda c: (c._session.end(), sign_b_in(c)),
    "device sign-in": lambda c: c._session.adopt_bearer_credential(SecretStr(token("b"))),
}


def after_the_id_was_read(c: Any, change: Callable[[], None]) -> None:
    """Run ``change`` once, when the request path is entered with the path already built."""
    ensure_open = c._ensure_open

    def once() -> None:
        c._ensure_open = ensure_open
        change()
        ensure_open()

    c._ensure_open = once


def before_the_credentials(c: Any, change: Callable[[], None]) -> None:
    """Run ``change`` once, as the request is handed to the sender that adds the bearer."""
    apply = c._apply_acting_tenant

    def once(request: httpx.Request) -> None:
        c._apply_acting_tenant = apply
        change()
        apply(request)

    c._apply_acting_tenant = once


@pytest.mark.parametrize("seam", [after_the_id_was_read, before_the_credentials])
@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES)
@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS)
async def test_a_session_change_refuses_the_call(
    make: Any, call: Any, change: Any, seam: Any, respx_mock: respx.MockRouter
) -> None:
    server = Server(respx_mock)
    c = make()
    await settle(c.login("a@x", "pw"))
    seam(c, lambda: change(c))
    with pytest.raises(AuthError):
        await settle(call(c))
    assert [(r.url.path, r.headers.get("cookie")) for r in server.seen] == []


@pytest.mark.parametrize("seam", [after_the_id_was_read, before_the_credentials])
async def test_named_and_configured_ids_are_still_sent(
    make: Any, seam: Any, respx_mock: respx.MockRouter
) -> None:
    server = Server(respx_mock)
    for c, call in [
        (make(), lambda c: c.tenants.in_org(NAMED).list()),
        (make(), lambda c: c.ssf.for_tenant(NAMED).list_streams()),
        (make(org_id=NAMED, org_slug=None), lambda c: c.tenants.list()),
    ]:
        server.seen.clear()
        await settle(c.login("a@x", "pw"))
        seam(c, lambda c=c: sign_b_in(c))
        await settle(call(c))
        assert [NAMED in r.url.path for r in server.seen] == [True]


@pytest.mark.parametrize("call", CALLS.values(), ids=CALLS)
async def test_a_refresh_in_between_is_no_session_change(
    make: Any, call: Any, respx_mock: respx.MockRouter
) -> None:
    server = Server(respx_mock)
    c = make()
    await settle(c.login("a@x", "pw"))

    def renew() -> None:
        answer = session("a", 2)
        answer.request = httpx.Request("POST", f"{API}/auth/refresh")
        c._session.commit_refresh(c._session.credential_epoch, answer)
        c._handle_refresh_response(answer)

    after_the_id_was_read(c, renew)
    await settle(call(c))
    assert len(server.seen) == 1
    assert token("a", 2) in server.seen[0].headers["cookie"]


@pytest.mark.parametrize("change", ["device", "other handle"])
async def test_the_tenant_id_ends_with_its_session(
    make: Any, change: str, respx_mock: respx.MockRouter
) -> None:
    """A credential that names no tenant, and a sign-in on a handle that shares the session."""
    server = Server(respx_mock)
    c = make()
    await settle(c.login("a@x", "pw"))
    other = c.clear_acting_tenant() if change == "other handle" else c
    if change == "device":
        c._session.adopt_bearer_credential(SecretStr(token("b")))
    else:
        sign_b_in(other)
    try:
        await settle(c.ssf.list_streams())
    except Exception:  # noqa: BLE001 - refused, or sent with the current session's tenant
        pass
    assert [r for r in server.seen if tenant("a") in r.url.path] == []


async def test_the_own_enrolment_names_its_sessions_tenant(
    make: Any, monkeypatch: pytest.MonkeyPatch, respx_mock: respx.MockRouter
) -> None:
    server = Server(respx_mock)
    library = FakeOpaqueLibrary()
    monkeypatch.setattr(_opaque, "_lib", library)
    monkeypatch.setattr(_opaque, "_load_attempted", True)
    c = make()
    await settle(c.login("a@x", "pw"))
    after_the_id_was_read(c, lambda: sign_b_in(c))
    with pytest.raises(AuthError, match="session changed"):
        await settle(c.opaque_enrollment_for_self("pw"))
    assert server.seen == []
