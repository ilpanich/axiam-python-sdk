"""The session matrix (CONTRACT.md §9 rules 8-10, §17.1 rule 9, §18.1 rule 3): one client, users
``a`` then ``b``. Each test produces the order of events its row describes; the server's answers are
held and released by the test. An "old answer" is the answer to something sent under ``a``."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.cookiejar
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import grpc
import httpx
import pytest
import respx
from pydantic import SecretStr

from axiam_sdk import AsyncAxiamClient, AuthError, AxiamClient, NetworkError, _opaque
from axiam_sdk._ciba import CibaInitiateResponse
from axiam_sdk.grpc.client import AsyncAuthzGrpcClient, AuthzGrpcClient
from axiam_sdk.grpc.gen import authorization_pb2
from axiam_sdk.management.manifest._spec import ManagementManifest, PermissionSpec
from tests._opaque_fake import FakeOpaqueLibrary

BASE_URL = "https://example.test"
API = f"{BASE_URL}/api/v1"
TIMEOUT = 10
LIFETIME = 900


def token(who: str, number: int = 1) -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claims = {
        "sub": who,
        "tenant_id": "t-1",
        "org_id": "o-1",
        "jti": f"{who}-{number}",
        "exp": 9999999999,
    }
    return f"{part({'alg': 'EdDSA'})}.{part(claims)}.sig"


def cookies(who: str, number: int = 1) -> list[tuple[str, str]]:
    return [
        ("set-cookie", f"axiam_access={token(who, number)}; Path=/; Max-Age={LIFETIME}"),
        (
            "set-cookie",
            f"axiam_refresh=refresh-{who}-{number}; Path=/api/v1/auth/refresh; Max-Age=2592000",
        ),
        ("x-csrf-token", f"csrf-{who}-{number}"),
    ]


def signed_in(who: str, number: int = 1) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "user": {"id": who},
            "session_id": who,
            "expires_in": LIFETIME,
            "provisioned": False,
            "federation_link_id": "l-1",
            "user_id": who,
            "redirect_uri": f"{BASE_URL}/cb",
        },
        headers=cookies(who, number),
    )


#: What a server might answer a logout with, to clear the cookies it set.
CLEARING = [
    ("set-cookie", "axiam_access=; Path=/; Max-Age=0"),
    ("set-cookie", "axiam_refresh=; Path=/api/v1/auth/refresh; Max-Age=0"),
    ("set-cookie", "axiam_csrf=; Path=/; Max-Age=0"),
]


def cookie_of(request: httpx.Request) -> str:
    return request.headers.get("cookie", "")


class Gate:
    """Holds a respx answer until the test releases it, for threads and for coroutines."""

    def __init__(self, answer: Callable[[httpx.Request], Any]) -> None:
        self.answer = answer
        self.started, self.release = threading.Event(), threading.Event()

    def __call__(self, request: httpx.Request) -> Any:
        self.started.set()
        assert self.release.wait(TIMEOUT), "never released"
        return self.answer(request)


class AsyncGate:
    def __init__(self, answer: Callable[[httpx.Request], Any]) -> None:
        self.answer = answer
        self.started, self.release = asyncio.Event(), asyncio.Event()

    async def __call__(self, request: httpx.Request) -> Any:
        self.started.set()
        await asyncio.wait_for(self.release.wait(), TIMEOUT)
        return self.answer(request)


class Server:
    """Signs in whoever the e-mail address names, rotates sessions, and records every call."""

    def __init__(self, router: respx.MockRouter) -> None:
        self.router = router
        self.seen: list[tuple[str, str]] = []
        self.number = 1
        self.login = router.post(f"{API}/auth/login").mock(side_effect=self.answer_login)
        self.refresh = router.post(f"{API}/auth/refresh").mock(side_effect=self.answer_refresh)
        self.logout = router.post(f"{API}/auth/logout").mock(side_effect=self.answer_logout)
        self.check = router.post(f"{API}/authz/check").mock(side_effect=self.answer_check)

    def answer_login(self, request: httpx.Request) -> httpx.Response:
        return signed_in(json.loads(request.content)["username_or_email"].split("@")[0])

    def answer_refresh(self, request: httpx.Request) -> httpx.Response:
        sent = cookie_of(request).split("axiam_refresh=")[1].split(";")[0]
        self.seen.append(("refresh", sent))
        assert json.loads(request.content) == {"tenant_id": "t-1", "org_id": "o-1"}
        self.number += 1
        return signed_in(sent.split("-")[1], self.number)

    def answer_logout(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(("logout", json.loads(request.content)["session_id"]))
        if "axiam_access=" not in cookie_of(request):
            return httpx.Response(401)
        return httpx.Response(204)

    def answer_check(self, request: httpx.Request) -> httpx.Response:
        if "axiam_access=" not in cookie_of(request):
            return httpx.Response(401)
        return httpx.Response(200, json={"allowed": True})


def client(**kwargs: Any) -> AxiamClient:
    return AxiamClient(base_url=BASE_URL, tenant_slug="acme", org_slug="acme", **kwargs)


def aclient(**kwargs: Any) -> AsyncAxiamClient:
    return AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme", org_slug="acme", **kwargs)


def jar(c: Any) -> dict[str, str]:
    return {cookie.name: cookie.value for cookie in c._session._cookies.jar}


def assert_holds(c: Any, who: str, number: int = 1) -> None:
    assert jar(c) == {
        "axiam_access": token(who, number),
        "axiam_refresh": f"refresh-{who}-{number}",
    }
    assert c._session._get_csrf_token() == f"csrf-{who}-{number}"
    assert c._session.refresh_guard.cached_access_token() == token(who, number)
    assert c._session.refresh_guard.cached_refresh_token() == f"refresh-{who}-{number}"


def assert_holds_nothing(c: Any) -> None:
    assert jar(c) == {}
    assert c._session._get_csrf_token() is None
    assert c._session.refresh_guard.cached_access_token() is None
    assert c._session.refresh_guard.cached_refresh_token() is None
    assert c.resolved_org_id() is None


class Call:
    """A blocking SDK call on its own thread."""

    def __init__(self, target: Callable[[], Any]) -> None:
        self.result: Any = None
        self.error: BaseException | None = None

        def run() -> None:
            try:
                self.result = target()
            except BaseException as exc:  # noqa: BLE001 - the outcome under test
                self.error = exc

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def join(self) -> BaseException | None:
        self.thread.join(TIMEOUT)
        assert not self.thread.is_alive(), "the call never returned"
        return self.error


def expire_access_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    later = time.time() + LIFETIME + 1
    monkeypatch.setattr(http.cookiejar.time, "time", lambda: later)


# -- row 1 ------------------------------------------------------------------------------------


def test_row01_a_late_refresh_answer_changes_nothing_of_the_next_login(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = client()
    c.login("a@x", "pw")

    caller = Call(c.refresh)
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()

    assert isinstance(caller.join(), AuthError)
    assert_holds(c, "b")


async def test_row01_async_every_waiter_gets_the_authentication_error(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    callers = [asyncio.ensure_future(c.refresh()) for _ in range(3)]
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    await c.login("b@x", "pw")
    held.release.set()
    results = await asyncio.gather(*callers, return_exceptions=True)

    assert [type(r) for r in results] == [AuthError] * 3
    assert_holds(c, "b")


# -- row 2 ------------------------------------------------------------------------------------


def test_row02_a_refresh_not_yet_sent_never_carries_the_next_sessions_cookie(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    send = c._do_refresh_sync

    def after_another_login(*args: Any) -> Any:
        c.login("b@x", "pw")
        return send(*args)

    c._do_refresh_sync = after_another_login  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        c.refresh()

    assert server.refresh.call_count == 0
    assert_holds(c, "b")


async def test_row02_async_a_refresh_not_yet_sent_is_not_sent(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    send = c._do_refresh_async

    async def after_another_login(*args: Any) -> Any:
        await c.login("b@x", "pw")
        return await send(*args)

    c._do_refresh_async = after_another_login  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        await c.refresh()

    assert server.refresh.call_count == 0
    assert_holds(c, "b")


# -- row 3 ------------------------------------------------------------------------------------


@pytest.mark.parametrize("end", ["logout", "close"])
def test_row03_a_refresh_not_yet_sent_is_not_sent_after_the_end(
    respx_mock: respx.MockRouter, end: str
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    send = c._do_refresh_sync

    def after_the_end(*args: Any) -> Any:
        getattr(c, end)()
        return send(*args)

    c._do_refresh_sync = after_the_end  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        c.refresh()

    assert server.refresh.call_count == 0
    assert_holds_nothing(c)


@pytest.mark.parametrize("end", ["logout", "aclose"])
async def test_row03_async_a_refresh_in_flight_restores_nothing(
    respx_mock: respx.MockRouter, end: str
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    caller = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    ending = asyncio.ensure_future(getattr(c, end)())
    for _ in range(5):
        await asyncio.sleep(0)
    assert_holds_nothing(c)
    held.release.set()
    await ending
    with pytest.raises(AuthError):
        await caller

    assert_holds_nothing(c)
    assert server.refresh.call_count == 1


# -- rows 4 and 5 -----------------------------------------------------------------------------


def test_row04_an_old_401_is_neither_refreshed_nor_replayed(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(lambda request: httpx.Response(401))
    server.check.mock(side_effect=held)
    c = client()
    c.login("a@x", "pw")

    caller = Call(lambda: c.check_access("read", "r"))
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()

    assert isinstance(caller.join(), AuthError)
    assert server.check.call_count == 1
    assert server.refresh.call_count == 0
    assert_holds(c, "b")


async def test_row04_async_an_old_401_is_neither_refreshed_nor_replayed(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(lambda request: httpx.Response(401))
    server.check.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    caller = asyncio.ensure_future(c.check_access("read", "r"))
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    await c.login("b@x", "pw")
    held.release.set()

    with pytest.raises(AuthError):
        await caller
    assert server.check.call_count == 1
    assert server.refresh.call_count == 0


def test_row05_no_replay_when_a_login_completes_after_the_refresh(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.check.mock(side_effect=[httpx.Response(401)])
    c = client()
    c.login("a@x", "pw")
    refresh = c.refresh

    def then_another_login() -> None:
        refresh()
        c.login("b@x", "pw")

    c.refresh = then_another_login  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        c.check_access("read", "r")

    assert server.refresh.call_count == 1
    assert server.check.call_count == 1
    assert_holds(c, "b")


async def test_row05_async_no_replay_when_a_login_completes_after_the_refresh(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.check.mock(side_effect=[httpx.Response(401)])
    c = aclient()
    await c.login("a@x", "pw")
    refresh = c.refresh

    async def then_another_login() -> None:
        await refresh()
        await c.login("b@x", "pw")

    c.refresh = then_another_login  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        await c.check_access("read", "r")

    assert server.check.call_count == 1
    assert_holds(c, "b")


def test_row05_grpc_no_replay_when_a_login_completes_after_the_refresh(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    sent: list[Any] = []

    def check(wire: Any) -> Any:
        sent.append(wire)
        raise _Unauthenticated()

    def refresh_then_login() -> None:
        c.refresh()
        c.login("b@x", "pw")

    rpc = AuthzGrpcClient(
        "example.test:443", token_fn=lambda: "t", tenant_id="t-1", refresh_fn=refresh_then_login
    )
    rpc._stub = SimpleNamespace(CheckAccess=check)
    with pytest.raises(AuthError):
        rpc.check_access("u-1", "read", "r-1")

    assert len(sent) == 1
    assert server.refresh.call_count == 1


class _Unauthenticated(grpc.RpcError):
    def code(self) -> Any:
        return grpc.StatusCode.UNAUTHENTICATED

    def details(self) -> str:
        return "expired"


@pytest.mark.parametrize("call", ["check_access", "batch_check"])
def test_grpc_sends_nothing_after_logout(respx_mock: respx.MockRouter, call: str) -> None:
    Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    sent: list[Any] = []
    rpc = AuthzGrpcClient(
        "example.test:443",
        token_fn=c._session.refresh_guard.cached_access_token,
        tenant_id="t-1",
    )
    rpc._stub = SimpleNamespace(CheckAccess=sent.append, BatchCheckAccess=sent.append)
    c.logout()

    with pytest.raises(AuthError):
        if call == "check_access":
            rpc.check_access("u-1", "read", "r-1")
        else:
            rpc.batch_check([("u-1", "read", "r-1", None)])
    assert sent == []


@pytest.mark.parametrize("call", ["check_access", "batch_check"])
async def test_async_grpc_sends_nothing_after_logout(
    respx_mock: respx.MockRouter, call: str
) -> None:
    Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    sent: list[Any] = []

    async def record(wire: Any) -> Any:
        sent.append(wire)
        return SimpleNamespace()

    rpc = AsyncAuthzGrpcClient(
        "example.test:443",
        token_fn=c._session.refresh_guard.cached_access_token,
        tenant_id="t-1",
    )
    rpc._stub = SimpleNamespace(CheckAccess=record, BatchCheckAccess=record)
    await c.logout()

    with pytest.raises(AuthError):
        if call == "check_access":
            await rpc.check_access("u-1", "read", "r-1")
        else:
            await rpc.batch_check([("u-1", "read", "r-1", None)])
    assert sent == []
    await rpc.close()


# -- row 6 ------------------------------------------------------------------------------------

LOGOUT_ANSWERS = ["204", "204-clearing", "500", "timeout", "401"]


def logout_answer(kind: str) -> Callable[[httpx.Request], httpx.Response]:
    def answer(request: httpx.Request) -> httpx.Response:
        if kind == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        if kind == "204-clearing":
            return httpx.Response(204, headers=CLEARING)
        return httpx.Response(int(kind), headers=CLEARING if kind == "500" else [])

    return answer


@pytest.mark.parametrize("kind", LOGOUT_ANSWERS)
def test_row06_a_late_logout_answer_leaves_the_next_login_alone(
    respx_mock: respx.MockRouter, kind: str
) -> None:
    server = Server(respx_mock)
    held = Gate(logout_answer(kind))
    server.logout.mock(side_effect=held)
    if kind == "401":
        # The private refresh that follows carries a's detached cookie.
        server.refresh.mock(return_value=httpx.Response(401, headers=CLEARING))
    c = client()
    c.login("a@x", "pw")

    caller = Call(c.logout)
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()
    error = caller.join()

    assert (error is None) == (kind in ("204", "204-clearing"))
    assert_holds(c, "b")
    assert c.check_access("read", "r").allowed


@pytest.mark.parametrize("kind", ["204-clearing", "500", "timeout"])
async def test_row06_async_a_late_logout_answer_leaves_the_next_login_alone(
    respx_mock: respx.MockRouter, kind: str
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(logout_answer(kind))
    server.logout.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    caller = asyncio.ensure_future(c.logout())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    await c.login("b@x", "pw")
    held.release.set()
    with contextlib.suppress(Exception):
        await caller

    assert_holds(c, "b")
    assert (await c.check_access("read", "r")).allowed


async def test_row06_the_next_sessions_refresh_survives_the_late_logout_answer(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    logout = AsyncGate(server.answer_logout)
    refresh = AsyncGate(server.answer_refresh)
    server.logout.mock(side_effect=logout)
    server.refresh.mock(side_effect=refresh)
    c = aclient()
    await c.login("a@x", "pw")

    ending = asyncio.ensure_future(c.logout())
    await asyncio.wait_for(logout.started.wait(), TIMEOUT)
    await c.login("b@x", "pw")
    renewing = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(refresh.started.wait(), TIMEOUT)
    logout.release.set()
    await ending
    refresh.release.set()
    await renewing

    assert jar(c)["axiam_refresh"] == "refresh-b-2"


# -- row 7 ------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["204", "500", "timeout"])
def test_row07_logout_with_an_expired_access_cookie_clears_and_refuses(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    server = Server(respx_mock)
    server.logout.mock(side_effect=logout_answer(kind))
    c = client()
    c.login("a@x", "pw")
    expire_access_cookie(monkeypatch)

    with contextlib.suppress(Exception):
        c.logout()
    calls = len(respx_mock.calls)

    assert_holds_nothing(c)
    for operation in (
        lambda: c.check_access("read", "r"),
        lambda: c.batch_check([]),
        c.refresh,
        c.users.list,
        c.mfa_enroll,
        c.list_my_provider_links,
        c.resend_own_verification,
    ):
        with pytest.raises(AuthError):
            operation()
    assert len(respx_mock.calls) == calls


# -- row 8 ------------------------------------------------------------------------------------


@pytest.mark.parametrize("end", ["logout", "close"])
def test_row08_a_late_login_signs_nobody_in(respx_mock: respx.MockRouter, end: str) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    held = Gate(server.answer_login)
    server.login.mock(side_effect=held)

    caller = Call(lambda: c.login("b@x", "pw"))
    assert held.started.wait(TIMEOUT)
    getattr(c, end)()
    held.release.set()

    assert isinstance(caller.join(), AuthError)
    assert_holds_nothing(c)


@pytest.mark.parametrize("end", ["logout", "aclose"])
async def test_row08_async_a_late_login_signs_nobody_in(
    respx_mock: respx.MockRouter, end: str
) -> None:
    server = Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    held = AsyncGate(server.answer_login)
    server.login.mock(side_effect=held)

    caller = asyncio.ensure_future(c.login("b@x", "pw"))
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    await getattr(c, end)()
    held.release.set()

    with pytest.raises(AuthError):
        await caller
    assert_holds_nothing(c)


# -- row 9 ------------------------------------------------------------------------------------


BAD_LOGINS = {
    "undecodable": httpx.Response(200, content=b"<html>", headers=cookies("b")),
    "mfa": httpx.Response(202, json={"challenge_token": "c"}, headers=cookies("b")),
    "no-access-cookie": httpx.Response(
        200, json={"user": {"id": "b"}}, headers=[("x-csrf-token", "csrf-b-1")]
    ),
    "unreadable-token": httpx.Response(
        200, json={"user": {"id": "b"}}, headers=[("set-cookie", "axiam_access=junk; Path=/")]
    ),
}


@pytest.mark.parametrize("kind", list(BAD_LOGINS))
def test_row09_a_login_that_yields_no_session_leaves_the_first_one_whole(
    respx_mock: respx.MockRouter, kind: str
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    server.login.mock(side_effect=[BAD_LOGINS[kind]])

    with contextlib.suppress(Exception):
        c.login("b@x", "pw")

    assert_holds(c, "a")


# -- row 10 -----------------------------------------------------------------------------------


def stamped(status: int, body: Any) -> Callable[[httpx.Request], httpx.Response]:
    """An answer to something sent under ``a``, carrying cookies and a CSRF token."""
    return lambda request: httpx.Response(status, json=body, headers=cookies("a", 9))


LATE_CALLS: dict[str, tuple[str, str, Any, Callable[[Any], Any]]] = {
    "authz": ("POST", "/authz/check", {"allowed": True}, lambda c: c.check_access("r", "x")),
    "management": (
        "GET",
        "/users",
        {"items": [], "total": 0, "offset": 0, "limit": 20},
        lambda c: c.users.list(),
    ),
    "account": (
        "POST",
        "/users/me/resend-verification",
        None,
        lambda c: c.resend_own_verification(),
    ),
    "webauthn": (
        "POST",
        "/auth/webauthn/register/start",
        {"challenge": {}, "state_token": "s"},
        lambda c: c.webauthn_register_start(),
    ),
    "link": ("GET", "/users/me/federation-links", {}, lambda c: c.list_my_provider_links()),
}


@pytest.mark.parametrize("kind", list(LATE_CALLS))
def test_row10_a_late_answer_commits_no_cookie_and_no_csrf(
    respx_mock: respx.MockRouter, kind: str
) -> None:
    method, path, body, call = LATE_CALLS[kind]
    Server(respx_mock)
    held = Gate(stamped(204 if body is None else 200, body))
    respx_mock.route(method=method, url__regex=rf".*{path}.*").mock(side_effect=held)
    if kind == "authz":
        respx_mock.post(f"{API}/authz/check").mock(side_effect=held)
    c = client()
    c.login("a@x", "pw")

    caller = Call(lambda: call(c))
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()
    caller.join()

    assert_holds(c, "b")


def test_row10_an_answer_of_the_current_session_is_still_committed(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.check.mock(side_effect=stamped(200, {"allowed": True}))
    c = client()
    c.login("a@x", "pw")
    c.check_access("read", "r")

    assert jar(c)["axiam_access"] == token("a", 9)
    assert c._session._get_csrf_token() == "csrf-a-9"


# -- row 11 -----------------------------------------------------------------------------------


def decision_by_cookie(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"allowed": token("a") in cookie_of(request)})


async def test_row11_a_check_completing_during_a_login_does_not_answer_the_new_user(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.check.mock(side_effect=decision_by_cookie)
    c = aclient(decision_memo_ttl_ms=5000)
    await c.login("a@x", "pw")
    held = AsyncGate(server.answer_login)
    server.login.mock(side_effect=held)

    signing = asyncio.ensure_future(c.login("b@x", "pw"))
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    # a's check: sent and answered while b's login is on the wire.
    assert (await c.check_access("read", "r")).allowed
    held.release.set()
    await signing

    assert not (await c.check_access("read", "r")).allowed
    assert server.check.call_count == 2


def test_row11_a_check_completing_after_the_login_is_not_kept(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(decision_by_cookie)
    server.check.mock(side_effect=held)
    c = client(decision_memo_ttl_ms=5000)
    c.login("a@x", "pw")

    caller = Call(lambda: c.check_access("read", "r"))
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()
    caller.join()
    server.check.mock(side_effect=decision_by_cookie)

    assert not c.check_access("read", "r").allowed


async def test_row11_a_successful_refresh_clears_the_memo(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = aclient(decision_memo_ttl_ms=5000)
    await c.login("a@x", "pw")

    renewing = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    await c.check_access("read", "r")  # memoized while the refresh is on the wire
    held.release.set()
    await renewing
    await c.check_access("read", "r")

    assert server.check.call_count == 2


# -- row 12 -----------------------------------------------------------------------------------


def page(items: list[Any], total: int, offset: int = 0) -> httpx.Response:
    return httpx.Response(200, json={"items": items, "total": total, "offset": offset, "limit": 1})


def a_permission(n: int) -> dict[str, Any]:
    return {
        "action": f"doc:{n}",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "description": "d",
        "id": f"p-{n}",
        "tenant_id": "t-1",
    }


@pytest.mark.parametrize("change", ["login", "logout"])
def test_row12_list_all_stops_before_the_next_page(
    respx_mock: respx.MockRouter, change: str
) -> None:
    Server(respx_mock)
    c = client()
    c.login("a@x", "pw")

    def first_page(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("offset", "0") != "0":
            return page([a_permission(2)], 2, offset=1)
        if change == "login":
            c.login("b@x", "pw")
        else:
            c.logout()
        return page([a_permission(1)], 2)

    route = respx_mock.get(url__regex=rf"{API}/permissions.*").mock(side_effect=first_page)
    with pytest.raises(AuthError):
        c.permissions.list_all()
    assert route.call_count == 1


async def test_row12_async_list_all_stops_before_the_next_page(
    respx_mock: respx.MockRouter,
) -> None:
    Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")

    async def first_page(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("offset", "0") != "0":
            return page([a_permission(2)], 2, offset=1)
        await c.login("b@x", "pw")
        return page([a_permission(1)], 2)

    route = respx_mock.get(url__regex=rf"{API}/permissions.*").mock(side_effect=first_page)
    with pytest.raises(AuthError):
        await c.permissions.list_all()
    assert route.call_count == 1


MANIFEST = ManagementManifest(
    permissions=(
        PermissionSpec(key="one", action="doc:1", description="d"),
        PermissionSpec(key="two", action="doc:2", description="d"),
    )
)


def empty_reads(router: respx.MockRouter) -> respx.Route:
    return router.get(url__regex=rf"{API}/.*").mock(side_effect=lambda request: page([], 0))


def test_row12_plan_stops_before_the_next_read(respx_mock: respx.MockRouter) -> None:
    Server(respx_mock)
    c = client()
    c.login("a@x", "pw")

    def first_read(request: httpx.Request) -> httpx.Response:
        c.login("b@x", "pw")
        return page([], 0)

    reads = respx_mock.get(url__regex=rf"{API}/.*").mock(side_effect=first_read)
    with pytest.raises(AuthError):
        c.manifest.plan(MANIFEST)
    assert reads.call_count == 1


async def test_row12_async_plan_stops_before_the_next_read(
    respx_mock: respx.MockRouter,
) -> None:
    Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")

    async def first_read(request: httpx.Request) -> httpx.Response:
        await c.logout()
        return page([], 0)

    reads = respx_mock.get(url__regex=rf"{API}/.*").mock(side_effect=first_read)
    with pytest.raises(AuthError):
        await c.manifest.plan(MANIFEST)
    assert reads.call_count == 1


def test_row12_apply_stops_before_the_next_write(respx_mock: respx.MockRouter) -> None:
    Server(respx_mock)
    empty_reads(respx_mock)
    c = client()
    c.login("a@x", "pw")

    def first_write(request: httpx.Request) -> httpx.Response:
        c.login("b@x", "pw")
        return httpx.Response(201, json=a_permission(1))

    writes = respx_mock.post(f"{API}/permissions").mock(side_effect=first_write)
    report = c.manifest.apply(MANIFEST)

    assert writes.call_count == 1
    assert report.failure() is not None
    assert "session changed" in str(report.failure())


# Row 12, in-place tenant switch: cannot occur. `acting_tenant()` returns a new handle and
# leaves the one an operation runs on as it was.


# -- row 13 -----------------------------------------------------------------------------------

SIGN_INS = [
    "login",
    "verify_mfa",
    "login_opaque",
    "mfa_setup_confirm",
    "webauthn_setup_register_finish",
    "webauthn_authenticate_finish",
    "webauthn_discoverable_finish",
    "sso_complete",
    "sso_complete_oauth2",
    "sso_complete_handoff",
]

ANSWERS = {
    "response": {
        "id": "c",
        "rawId": "c",
        "type": "public-key",
        "response": {"clientDataJSON": "", "authenticatorData": "", "signature": ""},
    }
}


def sign_in_routes(router: respx.MockRouter, who: str) -> None:
    for path in (
        "mfa/verify",
        "mfa/setup/confirm",
        "opaque/login/finish",
        "webauthn/setup/register/finish",
        "federation/oidc/callback",
        "federation/oauth2/callback",
        "federation/handoff",
    ):
        router.post(f"{API}/auth/{path}").mock(side_effect=lambda request: signed_in(who))
    for path in ("webauthn/authenticate/finish", "webauthn/authenticate/discoverable/finish"):
        router.post(f"{API}/auth/{path}").mock(
            side_effect=lambda request: httpx.Response(
                200,
                json={
                    "access_token": token(who),
                    "refresh_token": f"refresh-{who}-1",
                    "session_id": who,
                    "expires_in": LIFETIME,
                },
                headers=cookies(who),
            )
        )
    router.post(f"{API}/auth/opaque/login/start").mock(
        return_value=httpx.Response(
            200,
            json={
                "ke2": "ke2-hex",
                "opaque_session": "s",
                "ksf": "argon2id",
                "memory_kib": 19456,
                "iterations": 2,
                "parallelism": 1,
                "mode": "required",
            },
        )
    )


def sign_in_call(c: Any, kind: str) -> Any:
    """The sign-in call of ``kind``; a coroutine on the async client."""
    calls: dict[str, Callable[[], Any]] = {
        "login": lambda: c.login("a@x", "pw"),
        "verify_mfa": lambda: c.verify_mfa("m", "123456"),
        "login_opaque": lambda: c.login_opaque("a@x", "pw"),
        "mfa_setup_confirm": lambda: c.mfa_setup_confirm(setup_token="s", totp_code="123456"),
        "webauthn_setup_register_finish": lambda: c.webauthn_setup_register_finish(
            setup_token="s", state_token="t", credential_name="n", response=ANSWERS["response"]
        ),
        "webauthn_authenticate_finish": lambda: c.webauthn_authenticate_finish(
            state_token="t", response=ANSWERS["response"]
        ),
        "webauthn_discoverable_finish": lambda: c.webauthn_discoverable_finish(
            state_token="t", response=ANSWERS["response"]
        ),
        "sso_complete": lambda: c.sso_complete(state="s", code="c"),
        "sso_complete_oauth2": lambda: c.sso_complete_oauth2(state="s", code="c"),
        "sso_complete_handoff": lambda: c.sso_complete_handoff(code="c"),
    }
    return calls[kind]()


@pytest.fixture
def opaque_library() -> Iterator[None]:
    _opaque._set_for_tests(FakeOpaqueLibrary())
    yield
    _opaque._reset_for_tests()


@pytest.mark.parametrize("kind", SIGN_INS)
def test_row13_refresh_after_the_access_cookie_expired(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    opaque_library: None,
    kind: str,
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    c = AxiamClient(base_url=BASE_URL, tenant_slug="acme")  # slug only: no org configured
    sign_in_call(c, kind)
    expire_access_cookie(monkeypatch)

    assert c.check_access("read", "r").allowed
    assert "axiam_access" not in cookie_of(server.check.calls[0].request)
    assert server.seen == [("refresh", "refresh-a-1")]


@pytest.mark.parametrize("kind", SIGN_INS)
async def test_row13_async_refresh_after_the_access_cookie_expired(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    opaque_library: None,
    kind: str,
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    c = AsyncAxiamClient(base_url=BASE_URL, tenant_slug="acme")
    await sign_in_call(c, kind)
    expire_access_cookie(monkeypatch)

    assert (await c.check_access("read", "r")).allowed
    assert server.seen == [("refresh", "refresh-a-1")]


@pytest.mark.parametrize("kind", [k for k in SIGN_INS if k != "login"])
def test_row08_every_sign_in_kind_is_refused_after_a_logout(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str
) -> None:
    Server(respx_mock)
    sign_in_routes(respx_mock, "b")
    c = client()
    c.login("a@x", "pw")
    rest = c._rest_send_sync
    bare = c._session._send_sync_credential_free

    def overtaken(send: Callable[[httpx.Request], httpx.Response]) -> Any:
        def run(request: httpx.Request) -> httpx.Response:
            response = send(request)
            if not request.url.path.endswith(("logout", "login/start")):
                c.logout()
            return response

        return run

    c._rest_send_sync = overtaken(rest)  # type: ignore[method-assign]
    c._session._send_sync_credential_free = overtaken(bare)  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        sign_in_call(c, kind)
    assert_holds_nothing(c)


# Device login (``POST /api/v1/auth/device``) has no case here: it issues no refresh token
# (§6.1 rule 6).


# -- §9 rule 10: a sign-in carries nothing of the session before it ----------------------------


def bound_to_provider(c: Any) -> None:
    """Add what a session with a federation start in progress also holds."""
    held = httpx.Cookies(c._session._cookies.jar)
    held.set("axiam_csrf", "previous", domain="example.test", path="/")
    held.set("axiam_fed_bind", "binding", domain="example.test", path="/")


def assert_bare(router: respx.MockRouter, before: int, kind: str) -> None:
    sent = [call.request for call in list(router.calls)[before:]]
    assert sent
    for request in sent:
        path = request.url.path
        assert "axiam_access" not in cookie_of(request), path
        assert "axiam_refresh" not in cookie_of(request), path
        assert "axiam_csrf" not in cookie_of(request), path
        assert "x-csrf-token" not in request.headers, path
        assert "authorization" not in request.headers, path
        # §24.1: the setup-token call carries no cookie at all.
        if kind != "webauthn_setup_register_finish":
            assert cookie_of(request) == "axiam_fed_bind=binding", path


@pytest.mark.parametrize("kind", SIGN_INS)
def test_a_sign_in_sends_nothing_of_the_previous_session(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str
) -> None:
    Server(respx_mock)
    sign_in_routes(respx_mock, "b")
    c = client()
    c.login("a@x", "pw")
    bound_to_provider(c)
    before = len(respx_mock.calls)
    sign_in_call(c, kind)
    assert_bare(respx_mock, before, kind)


@pytest.mark.parametrize("kind", SIGN_INS)
async def test_async_a_sign_in_sends_nothing_of_the_previous_session(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str
) -> None:
    Server(respx_mock)
    sign_in_routes(respx_mock, "b")
    c = aclient()
    await c.login("a@x", "pw")
    bound_to_provider(c)
    before = len(respx_mock.calls)
    await sign_in_call(c, kind)
    assert_bare(respx_mock, before, kind)


def test_a_sign_in_does_not_carry_an_adopted_bearer(respx_mock: respx.MockRouter) -> None:
    Server(respx_mock)
    c = client()
    c._session.adopt_bearer_credential(SecretStr("device-token"))
    bound_to_provider(c)
    before = len(respx_mock.calls)
    c.login("a@x", "pw")
    assert_bare(respx_mock, before, "login")


CHALLENGES = {
    "mfa": httpx.Response(202, json={"mfa_required": True, "challenge_token": "c"}),
    "setup": httpx.Response(403, json={"mfa_setup_required": True, "setup_token": "s"}),
}


@pytest.mark.parametrize("challenge", CHALLENGES)
@pytest.mark.parametrize("how", ["logout", "login"])
def test_a_late_challenge_is_refused(
    respx_mock: respx.MockRouter, how: str, challenge: str
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    held = Gate(lambda request: CHALLENGES[challenge])
    server.login.mock(side_effect=held)
    caller = Call(lambda: c.login("x@x", "pw"))
    assert held.started.wait(TIMEOUT)
    server.login.mock(side_effect=server.answer_login)
    if how == "logout":
        c.logout()
    else:
        c.login("b@x", "pw")
    held.release.set()
    assert isinstance(caller.join(), AuthError)


def test_login_opaque_surfaces_the_mfa_setup_branch(
    respx_mock: respx.MockRouter, opaque_library: None
) -> None:
    sign_in_routes(respx_mock, "a")
    respx_mock.post(f"{API}/auth/opaque/login/finish").mock(return_value=CHALLENGES["setup"])
    result = client().login_opaque("a@x", "pw")
    assert result.mfa_setup_required
    assert result.setup_token is not None
    assert result.setup_token.get_secret_value() == "s"


async def test_async_login_opaque_surfaces_the_mfa_setup_branch(
    respx_mock: respx.MockRouter, opaque_library: None
) -> None:
    sign_in_routes(respx_mock, "a")
    respx_mock.post(f"{API}/auth/opaque/login/finish").mock(return_value=CHALLENGES["setup"])
    assert (await aclient().login_opaque("a@x", "pw")).mfa_setup_required


# -- row 14 -----------------------------------------------------------------------------------


class Stalling:
    """A real HTTP server: ``/login`` answers; the paths in ``stall`` send their headers and then
    nothing (``silent``) or one byte at a time for ever (``trickle``)."""

    def __init__(self, stall: set[str], mode: str) -> None:
        self.stall, self.mode = stall, mode
        self.done = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                conn, _ = self.listener.accept()
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError), conn:
            data = conn.recv(65536)
            path = data.split(b" ")[1].decode()
            head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            if path.rsplit("/", 1)[1] in self.stall:
                conn.sendall(head + b"Content-Length: 100000\r\nConnection: close\r\n\r\n")
                while not self.done.wait(0.1):
                    if self.mode == "trickle":
                        conn.sendall(b" ")
                return
            body = b'{"user": {"id": "a"}}'
            head += "".join(f"{k}: {v}\r\n" for k, v in cookies("a")).encode()
            head += b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
            conn.sendall(head + body)

    def close(self) -> None:
        self.done.set()
        self.listener.close()


@pytest.fixture(params=["silent", "trickle"])
def stalled(request: pytest.FixtureRequest) -> Iterator[Callable[[str], Stalling]]:
    servers: list[Stalling] = []

    def start(path: str) -> Stalling:
        servers.append(Stalling({path}, request.param))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


SHORT = httpx.Timeout(0.4)


@pytest.mark.parametrize("operation", ["login", "refresh", "logout"])
def test_row14_a_stalled_body_runs_into_a_total_deadline(
    stalled: Callable[[str], Stalling], operation: str
) -> None:
    server = stalled(operation)
    c = AxiamClient(base_url=server.url, tenant_slug="acme", org_slug="acme", timeout=SHORT)
    if operation != "login":
        c.login("a@x", "pw")
    call: Callable[[], Any] = (
        (lambda: c.login("a@x", "pw")) if operation == "login" else getattr(c, operation)
    )
    callers = [Call(call) for _ in range(2 if operation == "refresh" else 1)]

    for caller in callers:
        assert caller.join() is not None
    if operation == "logout":
        assert_holds_nothing(c)


@pytest.mark.parametrize("operation", ["login", "refresh", "logout"])
async def test_row14_async_a_stalled_body_runs_into_a_total_deadline(
    stalled: Callable[[str], Stalling], operation: str
) -> None:
    server = stalled(operation)
    c = AsyncAxiamClient(base_url=server.url, tenant_slug="acme", org_slug="acme", timeout=SHORT)
    if operation != "login":
        await c.login("a@x", "pw")
    call = (lambda: c.login("a@x", "pw")) if operation == "login" else getattr(c, operation)

    results = await asyncio.wait_for(
        asyncio.gather(*[call() for _ in range(1)], return_exceptions=True), TIMEOUT
    )

    assert isinstance(results[0], Exception)
    if operation == "logout":
        assert_holds_nothing(c)


# -- row 15 (threads cannot be cancelled: the sync client has no such event) ------------------


async def test_row15_a_cancelled_login_leaves_one_session(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    held = AsyncGate(server.answer_login)
    server.login.mock(side_effect=held)

    signing = asyncio.ensure_future(c.login("b@x", "pw"))
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    signing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await signing

    assert_holds(c, "a")
    await c.refresh()
    assert_holds(c, "a", 2)


async def test_row15_a_cancelled_logout_leaves_no_session(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock)
    held = AsyncGate(server.answer_logout)
    server.logout.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    ending = asyncio.ensure_future(c.logout())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    ending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await ending

    assert_holds_nothing(c)


@pytest.mark.parametrize("cancel", ["leader", "waiter", "logout-waiting"])
async def test_row15_a_cancelled_caller_leaves_the_shared_refresh_running(
    respx_mock: respx.MockRouter, cancel: str
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")

    leader = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    waiter = asyncio.ensure_future(c.refresh())
    if cancel == "logout-waiting":
        ending = asyncio.ensure_future(c.logout())
        for _ in range(5):
            await asyncio.sleep(0)
        ending.cancel()
        held.release.set()
        with pytest.raises(asyncio.CancelledError):
            await ending
        with pytest.raises(AuthError):
            await leader
        assert_holds_nothing(c)
    else:
        await asyncio.sleep(0)
        gone, stays = (leader, waiter) if cancel == "leader" else (waiter, leader)
        gone.cancel()
        held.release.set()
        await stays
        assert_holds(c, "a", 2)
        await c.refresh()
        assert_holds(c, "a", 3)
    assert server.refresh.call_count == (1 if cancel == "logout-waiting" else 2)


# -- row 16 -----------------------------------------------------------------------------------


def test_row16_after_a_refused_refresh_each_call_asks_once(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.refresh.mock(return_value=httpx.Response(401))
    server.check.mock(return_value=httpx.Response(401))
    c = client()
    c.login("a@x", "pw")

    for expected in (1, 2):
        with pytest.raises(AuthError):
            c.check_access("read", "r")
        assert server.refresh.call_count == expected
        assert server.check.call_count == expected


def test_row16_after_a_superseded_refresh_the_next_one_is_new(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = client()
    c.login("a@x", "pw")
    caller = Call(c.refresh)
    assert held.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    held.release.set()
    caller.join()
    server.refresh.mock(side_effect=server.answer_refresh)

    c.refresh()

    assert server.seen[-1] == ("refresh", "refresh-b-1")
    assert jar(c)["axiam_refresh"].startswith("refresh-b-")


# -- row 17 -----------------------------------------------------------------------------------


def test_row17_an_expired_access_cookie_is_refreshed_privately_then_logged_out(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    expire_access_cookie(monkeypatch)
    committed: list[dict[str, str]] = []
    answer_logout = server.answer_logout

    def logout(request: httpx.Request) -> httpx.Response:
        committed.append(jar(c))
        assert token("a", 2) in cookie_of(request)
        assert request.headers["x-csrf-token"] == "csrf-a-2"
        return answer_logout(request)

    server.logout.mock(side_effect=logout)
    c.logout()

    assert server.seen == [("refresh", "refresh-a-1"), ("logout", "a-2")]
    assert committed == [{}]
    assert_holds_nothing(c)


async def test_row17_async_an_expired_access_cookie(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    expire_access_cookie(monkeypatch)

    await c.logout()

    assert server.seen == [("refresh", "refresh-a-1"), ("logout", "a-2")]
    assert_holds_nothing(c)


def test_row17_a_401_on_logout_is_refreshed_once(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock)
    server.logout.mock(side_effect=[httpx.Response(401), httpx.Response(401)])
    c = client()
    c.login("a@x", "pw")

    with pytest.raises(AuthError):
        c.logout()

    assert server.logout.call_count == 2
    assert server.refresh.call_count == 1
    assert_holds_nothing(c)


@pytest.mark.parametrize("status", [401, 500, "network"])
def test_row17_the_private_refresh_fails(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, status: Any
) -> None:
    server = Server(respx_mock)
    if status == "network":
        server.refresh.mock(side_effect=httpx.ConnectError("down"))
    else:
        server.refresh.mock(return_value=httpx.Response(status))
    c = client()
    c.login("a@x", "pw")
    expire_access_cookie(monkeypatch)

    # A 401 proves no more than a 500 does: the session may still be live.
    expected: type[Exception] = AuthError if status == 401 else Exception
    with pytest.raises(expected):
        c.logout()

    assert server.logout.call_count == 0
    assert server.refresh.call_count == 1
    assert_holds_nothing(c)


@pytest.mark.parametrize("status", [200, 401, 500])
async def test_row17_logout_uses_the_result_of_the_refresh_in_flight(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    server = Server(respx_mock)
    held = AsyncGate(
        server.answer_refresh if status == 200 else lambda request: httpx.Response(status)
    )
    server.refresh.mock(side_effect=held)
    c = aclient()
    await c.login("a@x", "pw")
    expire_access_cookie(monkeypatch)

    renewing = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    ending = asyncio.ensure_future(c.logout())
    for _ in range(5):
        await asyncio.sleep(0)
    assert server.logout.call_count == 0
    held.release.set()
    if status != 200:
        with pytest.raises(Exception):  # noqa: B017, PT011
            await ending
    else:
        await ending
    with pytest.raises(AuthError):
        await renewing

    assert server.refresh.call_count == 1
    assert server.seen == ([("refresh", "refresh-a-1"), ("logout", "a-2")] if status == 200 else [])
    assert_holds_nothing(c)


@pytest.mark.parametrize("answer", [204, 401])
@pytest.mark.parametrize("status", [401, 500, "network"])
async def test_row17_a_failed_refresh_in_flight_still_sends_the_logout_once(
    respx_mock: respx.MockRouter, status: Any, answer: int
) -> None:
    server = Server(respx_mock)

    def fail(request: httpx.Request) -> httpx.Response:
        if status == "network":
            raise httpx.ConnectError("down")
        return httpx.Response(status)

    held = AsyncGate(fail)
    server.refresh.mock(side_effect=held)
    sent: list[str] = []

    def log_out(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers["cookie"])
        return httpx.Response(answer)

    server.logout.mock(side_effect=log_out)
    c = aclient()
    await c.login("a@x", "pw")

    renewing = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(held.started.wait(), TIMEOUT)
    ending = asyncio.ensure_future(c.logout())
    for _ in range(5):
        await asyncio.sleep(0)
    held.release.set()
    if answer == 204:
        await ending
    else:
        with pytest.raises(Exception):  # noqa: B017, PT011
            await ending
    with pytest.raises(Exception):  # noqa: B017, PT011
        await renewing

    assert server.refresh.call_count == 1
    assert len(sent) == 1
    assert_holds_nothing(c)


@pytest.mark.parametrize("status", [200, 202])
def test_row17_only_a_204_is_success(respx_mock: respx.MockRouter, status: int) -> None:
    server = Server(respx_mock)
    server.logout.mock(return_value=httpx.Response(status))
    c = client()
    c.login("a@x", "pw")

    with pytest.raises(Exception):  # noqa: B017, PT011
        c.logout()

    assert_holds_nothing(c)


def test_row17_sync_logout_waits_for_the_refresh_in_flight(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=held)
    c = client()
    c.login("a@x", "pw")
    renewing = Call(c.refresh)
    assert held.started.wait(TIMEOUT)
    cleared = threading.Event()
    forget = c._session.forget_session

    def forget_then_say_so() -> None:
        forget()
        cleared.set()

    c._session.forget_session = forget_then_say_so  # type: ignore[method-assign]
    ending = Call(c.logout)
    cleared.wait(1)
    held.release.set()

    assert ending.join() is None
    assert isinstance(renewing.join(), AuthError)
    assert server.refresh.call_count == 1
    assert server.seen[-1] == ("logout", "a-2")
    assert_holds_nothing(c)


def test_the_resolved_organization_is_forgotten_on_every_handle(
    respx_mock: respx.MockRouter,
) -> None:
    Server(respx_mock)
    for end in ("logout", "close"):
        c = AxiamClient(base_url=BASE_URL, tenant_slug="acme")
        c.login("a@x", "pw")
        handle = c.clear_acting_tenant()
        assert handle.resolved_org_id() == "o-1"
        getattr(c, end)()
        assert c.resolved_org_id() is None
        assert handle.resolved_org_id() is None


# -- row 16, rule 6(d) as applied --------------------------------------------------------------


def test_row16_an_explicit_refresh_goes_to_the_wire_after_the_cookie_moved(
    respx_mock: respx.MockRouter,
) -> None:
    """An answer of the current session rotated the access cookie: a settled result, which is
    older than that cookie, serves neither an explicit refresh nor a 401 refusing it."""
    server = Server(respx_mock)
    server.check.mock(side_effect=stamped(200, {"allowed": True}))
    c = client()
    c.login("a@x", "pw")
    c.check_access("read", "r")
    c.refresh()

    assert server.refresh.call_count == 1


def test_row16_a_late_401_on_an_earlier_token_is_served_by_the_settled_refresh(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    held = Gate(lambda request: httpx.Response(401))
    answers = iter(["held", "ok"])
    server.check.mock(
        side_effect=lambda request: (
            held(request)
            if next(answers) == "held"
            else httpx.Response(200, json={"allowed": True})
        )
    )
    c = client()
    c.login("a@x", "pw")
    caller = Call(lambda: c.check_access("read", "r"))
    assert held.started.wait(TIMEOUT)
    c.refresh()
    held.release.set()

    assert caller.join() is None
    assert server.refresh.call_count == 1


# -- row 18 -----------------------------------------------------------------------------------


RETRIED: dict[str, tuple[str, str, Callable[[Any], Any]]] = {
    "authz": ("POST", "/authz/check", lambda c: c.check_access("read", "r")),
    "management": ("GET", "/users", lambda c: c.users.list()),
}


def while_waiting(monkeypatch: pytest.MonkeyPatch, change: Callable[[], Any]) -> None:
    """Run ``change`` in place of the retry policy's wait."""
    monkeypatch.setattr("axiam_sdk._retry.time", SimpleNamespace(sleep=lambda _: change()))


@pytest.mark.parametrize("operation", list(RETRIED))
# A transport failure on these two calls is not retried in this SDK (it surfaces as httpx's own
# error), so there is no wait for a session change to fall into; 429 and 503 are the cases.
@pytest.mark.parametrize("answer", ["429", "503"])
@pytest.mark.parametrize("end", ["login", "logout", "close"])
def test_row18_a_waiting_retry_is_abandoned(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    answer: str,
    end: str,
) -> None:
    method, path, call = RETRIED[operation]
    server = Server(respx_mock)
    route = respx_mock.route(method=method, url__regex=rf".*{path}.*")
    route = server.check if operation == "authz" else route
    route.mock(side_effect=[httpx.Response(int(answer))])
    c = client()
    c.login("a@x", "pw")
    change = (lambda: c.login("b@x", "pw")) if end == "login" else getattr(c, end)
    while_waiting(monkeypatch, change)

    with pytest.raises(AuthError):
        call(c)
    assert route.call_count == 1


@pytest.mark.parametrize("operation", list(RETRIED))
@pytest.mark.parametrize("end", ["login", "logout", "aclose"])
async def test_row18_async_a_waiting_retry_is_abandoned(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, operation: str, end: str
) -> None:
    method, path, call = RETRIED[operation]
    server = Server(respx_mock)
    route = respx_mock.route(method=method, url__regex=rf".*{path}.*")
    route = server.check if operation == "authz" else route
    route.mock(side_effect=[httpx.Response(503)])
    c = aclient()
    await c.login("a@x", "pw")

    async def change(_: float) -> None:
        if end == "login":
            await c.login("b@x", "pw")
        else:
            await getattr(c, end)()

    monkeypatch.setattr("axiam_sdk._retry.asyncio", SimpleNamespace(sleep=change))

    with pytest.raises(AuthError):
        await call(c)
    assert route.call_count == 1


def oidc_routes(router: respx.MockRouter) -> respx.Route:
    router.get(f"{BASE_URL}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": BASE_URL,
                "authorization_endpoint": f"{BASE_URL}/oauth2/authorize",
                "token_endpoint": f"{BASE_URL}/oauth2/token",
                "jwks_uri": f"{BASE_URL}/oauth2/jwks",
                "device_authorization_endpoint": f"{BASE_URL}/oauth2/device_authorization",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"],
                "userinfo_endpoint": f"{BASE_URL}/oauth2/userinfo",
                "revocation_endpoint": f"{BASE_URL}/oauth2/revoke",
                "introspection_endpoint": f"{BASE_URL}/oauth2/introspect",
                "scopes_supported": ["openid"],
                "token_endpoint_auth_methods_supported": ["none"],
                "claims_supported": ["sub"],
                "grant_types_supported": ["refresh_token"],
            },
        )
    )
    router.post(url__regex=rf"{BASE_URL}/oauth2/device_authorization.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "device_code": "d",
                "user_code": "u",
                "verification_uri": f"{BASE_URL}/device",
                "expires_in": 600,
                "interval": 1,
            },
        )
    )
    return router.post(url__regex=rf"{BASE_URL}/oauth2/token.*").mock(
        return_value=httpx.Response(400, json={"error": "authorization_pending"})
    )


def test_row18_a_device_poll_stops_when_the_client_is_closed(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    polls = oidc_routes(respx_mock)
    c = client(client_id="app")
    monkeypatch.setattr(
        "axiam_sdk._client.time",
        SimpleNamespace(sleep=lambda _: c.close(), time=time.time, monotonic=time.monotonic),
    )
    tenant = "00000000-0000-0000-0000-000000000001"

    with pytest.raises(AuthError):
        c.device_login(lambda _: None, tenant_id=tenant)
    assert polls.call_count == 0


# -- row 18: device grant and CIBA polls act for the session they began under -------------------

POLL_TENANT = "00000000-0000-0000-0000-000000000001"


def ciba_started() -> CibaInitiateResponse:
    return CibaInitiateResponse(
        auth_req_id=SecretStr("r"), expires_in=600, interval=1, received_at=time.time()
    )


def change_session(c: AxiamClient, change: str) -> None:
    if change == "login":
        c.login("b@example.test", "pw")
    elif change == "logout":
        c.logout()
    else:
        c.close()


async def change_session_async(c: AsyncAxiamClient, change: str) -> None:
    if change == "login":
        await c.login("b@example.test", "pw")
    elif change == "logout":
        await c.logout()
    else:
        await c.aclose()


@pytest.mark.parametrize("when", ["waiting", "answered"])
@pytest.mark.parametrize("change", ["login", "logout", "close"])
@pytest.mark.parametrize("kind", ["device", "ciba"])
def test_row18_a_poll_is_abandoned_on_a_session_change(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    change: str,
    when: str,
) -> None:
    Server(respx_mock)
    polls = oidc_routes(respx_mock)
    c = client(client_id="app", client_secret="s")
    c.login("a@example.test", "pw")
    done: list[bool] = []

    def once() -> None:
        if not done:
            done.append(True)
            change_session(c, change)

    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        assert len(waits) < 5, "the poll goes on"
        if when == "waiting":
            once()

    def answer(_: httpx.Request) -> httpx.Response:
        once()
        return httpx.Response(
            200, json={"access_token": "late", "token_type": "Bearer", "expires_in": 900}
        )

    if when == "answered":
        polls.mock(side_effect=answer)
    monkeypatch.setattr(
        "axiam_sdk._client.time",
        SimpleNamespace(sleep=sleep, time=time.time, monotonic=time.monotonic),
    )
    clock = SimpleNamespace(now=time.time, sleep=sleep)

    with pytest.raises(AuthError):
        if kind == "device":
            c.device_login(lambda _: None, tenant_id=POLL_TENANT)
        else:
            c.ciba_await(ciba_started(), tenant_id=POLL_TENANT, clock=clock)
    assert polls.call_count == (0 if when == "waiting" else 1)


@pytest.mark.parametrize("when", ["waiting", "answered"])
@pytest.mark.parametrize("change", ["login", "logout", "close"])
@pytest.mark.parametrize("kind", ["device", "ciba"])
async def test_row18_async_a_poll_is_abandoned_on_a_session_change(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    change: str,
    when: str,
) -> None:
    Server(respx_mock)
    polls = oidc_routes(respx_mock)
    c = AsyncAxiamClient(
        base_url=BASE_URL,
        tenant_slug="acme",
        org_slug="acme",
        client_id="app",
        client_secret="s",
    )
    await c.login("a@example.test", "pw")
    done: list[bool] = []

    async def once() -> None:
        if not done:
            done.append(True)
            await change_session_async(c, change)

    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        assert len(waits) < 5, "the poll goes on"
        if when == "waiting":
            await once()

    async def answer(_: httpx.Request) -> httpx.Response:
        await once()
        return httpx.Response(
            200, json={"access_token": "late", "token_type": "Bearer", "expires_in": 900}
        )

    if when == "answered":
        polls.mock(side_effect=answer)
    monkeypatch.setattr(
        "axiam_sdk._async_client.asyncio",
        SimpleNamespace(**{**vars(asyncio), "sleep": sleep}),
    )
    clock = SimpleNamespace(now=time.time, sleep=sleep)

    with pytest.raises(AuthError):
        if kind == "device":
            await c.device_login(lambda _: None, tenant_id=POLL_TENANT)
        else:
            await c.ciba_await(ciba_started(), tenant_id=POLL_TENANT, clock=clock)
    assert polls.call_count == (0 if when == "waiting" else 1)


# -- the epoch an answer is committed under is that of the cookies the request carried ----------


def a_page_that_sets_cookies(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"items": [], "total": 0}, headers=cookies("a", 9))


def test_row10_a_login_between_building_and_sending_a_request(
    respx_mock: respx.MockRouter,
) -> None:
    Server(respx_mock)
    respx_mock.get(f"{API}/auth/federation/providers").mock(side_effect=a_page_that_sets_cookies)
    c = client()
    c.login("a@x", "pw")
    send, pending = c._rest_send_sync, [True]

    def login_first(request: httpx.Request) -> httpx.Response:
        if pending:
            pending.clear()
            c.login("b@x", "pw")
        return send(request)

    c._rest_send_sync = login_first  # type: ignore[method-assign]
    with contextlib.suppress(Exception):
        c.sso_providers()

    assert_holds(c, "b")


async def test_row10_async_a_login_between_building_and_sending_a_request(
    respx_mock: respx.MockRouter,
) -> None:
    Server(respx_mock)
    respx_mock.get(f"{API}/auth/federation/providers").mock(side_effect=a_page_that_sets_cookies)
    c = aclient()
    await c.login("a@x", "pw")
    send, pending = c._rest_send_async, [True]

    async def login_first(request: httpx.Request) -> httpx.Response:
        if pending:
            pending.clear()
            await c.login("b@x", "pw")
        return await send(request)

    c._rest_send_async = login_first  # type: ignore[method-assign]
    with contextlib.suppress(Exception):
        await c.sso_providers()

    assert_holds(c, "b")


# -- the tenant of the signed-in account ------------------------------------------------------


def a_principal_login(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        json={"user": {"id": "a", "principal_tenant_id": "t-home"}, "session_id": "a"},
        headers=cookies("a"),
    )


def test_logout_forgets_the_tenant_of_the_account(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock)
    server.login.mock(side_effect=a_principal_login)
    c = client()
    c.login("a@x", "pw")
    assert c._principal_tenant_id == "t-home"
    c.logout()

    assert c._principal_tenant_id is None


def test_a_sign_in_naming_no_user_forgets_the_tenant_of_the_account(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.login.mock(side_effect=a_principal_login)
    sign_in_routes(respx_mock, "b")
    c = client()
    c.login("a@x", "pw")
    sign_in_call(c, "sso_complete_handoff")

    assert c._principal_tenant_id is None


# -- sign-ins are ordered by their start ------------------------------------------------------


@pytest.mark.parametrize("kind", SIGN_INS)
def test_a_sign_in_overtaken_by_a_later_login_is_not_adopted(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    c = client()
    rest, bare = c._rest_send_sync, c._session._send_sync_credential_free
    pending = [True]

    def overtaken(send: Callable[[httpx.Request], httpx.Response]) -> Any:
        def run(request: httpx.Request) -> httpx.Response:
            response = send(request)
            if pending and not request.url.path.endswith("login/start"):
                pending.clear()
                server.login.mock(side_effect=lambda r: signed_in("b"))
                # On its own thread: a login is its own sign-in, not part of the one held.
                assert Call(lambda: c.login("b@x", "pw")).join() is None
            return response

        return run

    c._rest_send_sync = overtaken(rest)  # type: ignore[method-assign]
    c._session._send_sync_credential_free = overtaken(bare)  # type: ignore[method-assign]
    with pytest.raises(AuthError):
        sign_in_call(c, kind)

    assert_holds(c, "b")


async def test_async_a_sign_in_overtaken_by_a_later_login_is_not_adopted(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    gate = AsyncGate(server.answer_login)
    server.login.mock(side_effect=gate)
    c = aclient()
    first = asyncio.ensure_future(c.login("a@x", "pw"))
    await gate.started.wait()
    server.login.mock(side_effect=server.answer_login)
    await c.login("b@x", "pw")
    gate.release.set()

    with pytest.raises(AuthError):
        await first
    assert_holds(c, "b")


def test_a_later_login_that_fails_blocks_nothing(respx_mock: respx.MockRouter) -> None:
    server = Server(respx_mock)
    gate = Gate(server.answer_login)
    server.login.mock(side_effect=gate)
    c = client()
    first = Call(lambda: c.login("a@x", "pw"))
    assert gate.started.wait(TIMEOUT)
    server.login.mock(return_value=httpx.Response(401))
    with pytest.raises(AuthError):
        c.login("b@x", "pw")
    gate.release.set()

    assert first.join() is None
    assert_holds(c, "a")


def test_a_logout_after_a_second_login_does_not_use_the_first_sessions_refresh(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    gate = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=gate)
    c = client()
    c.login("a@x", "pw")
    refreshing = Call(c.refresh)
    assert gate.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    c.logout()
    gate.release.set()
    refreshing.join()

    assert ("logout", "b-1") in server.seen


# -- row 24 (contract 1.77) -------------------------------------------------------------------
# The device-certificate sign-in is no B here: a logout of its token sends nothing (row 23).


def log_out_and_record(sent: list[httpx.Request]) -> Callable[[httpx.Request], httpx.Response]:
    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(204)

    return answer


def assert_one_logout_of_b(sent: list[httpx.Request]) -> None:
    assert len(sent) == 1
    assert f"axiam_access={token('b')}" in cookie_of(sent[0])
    assert sent[0].headers["x-csrf-token"] == "csrf-b-1"
    assert json.loads(sent[0].content)["session_id"] == "b-1"


@pytest.mark.parametrize("answered", ["during the logout", "after the logout"])
@pytest.mark.parametrize("kind", SIGN_INS)
def test_row24_logout_ends_the_session_that_is_current_when_it_is_called(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str, answered: str
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "b")
    refresh_of_a = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=refresh_of_a)
    sent: list[httpx.Request] = []
    logout = Gate(log_out_and_record(sent))
    server.logout.mock(side_effect=logout)
    c = client()
    c.login("a@x", "pw")
    refreshing = Call(c.refresh)
    assert refresh_of_a.started.wait(TIMEOUT)
    server.login.mock(side_effect=lambda request: signed_in("b"))
    sign_in_call(c, kind)

    ending = Call(c.logout)
    # It does not wait for A's refresh.
    assert logout.started.wait(TIMEOUT)
    if answered == "during the logout":
        refresh_of_a.release.set()
        assert isinstance(refreshing.join(), AuthError)
    logout.release.set()
    assert ending.join() is None
    refresh_of_a.release.set()
    assert isinstance(refreshing.join(), AuthError)

    assert_one_logout_of_b(sent)
    assert server.refresh.call_count == 1
    assert_holds_nothing(c)


@pytest.mark.parametrize("answered", ["during the logout", "after the logout"])
@pytest.mark.parametrize("kind", SIGN_INS)
async def test_row24_async_logout_ends_the_session_that_is_current_when_it_is_called(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str, answered: str
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "b")
    refresh_of_a = AsyncGate(server.answer_refresh)
    server.refresh.mock(side_effect=refresh_of_a)
    sent: list[httpx.Request] = []
    logout = AsyncGate(log_out_and_record(sent))
    server.logout.mock(side_effect=logout)
    c = aclient()
    await c.login("a@x", "pw")
    refreshing = asyncio.ensure_future(c.refresh())
    await asyncio.wait_for(refresh_of_a.started.wait(), TIMEOUT)
    server.login.mock(side_effect=lambda request: signed_in("b"))
    await sign_in_call(c, kind)

    ending = asyncio.ensure_future(c.logout())
    await asyncio.wait_for(logout.started.wait(), TIMEOUT)
    if answered == "during the logout":
        refresh_of_a.release.set()
        with pytest.raises(AuthError):
            await refreshing
    logout.release.set()
    await ending
    if answered == "after the logout":
        refresh_of_a.release.set()
        with pytest.raises(AuthError):
            await refreshing

    assert_one_logout_of_b(sent)
    assert server.refresh.call_count == 1
    assert_holds_nothing(c)


# -- row 25 (contract 1.77) -------------------------------------------------------------------
# `login_opaque` is the only sign-in here that sends more than one request. The two halves of a
# WebAuthn or an SSO sign-in are calls of the application, and each finish is a sign-in of its own
# that starts when it is called (§9 rule 10): one called after a logout signs in. After a close,
# neither sends anything.


def opaque_start(mode: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "ke2": "ke2-hex",
            "opaque_session": "s",
            "ksf": "argon2id",
            "memory_kib": 19456,
            "iterations": 2,
            "parallelism": 1,
            "mode": mode,
        },
    )


@pytest.fixture(params=["login/finish", "password fallback"])
def second_request(request: pytest.FixtureRequest) -> Iterator[str]:
    """What `login_opaque` sends after `login/start`; gives the `mode` of the answer."""
    library = FakeOpaqueLibrary()
    if request.param == "password fallback":
        library.fail.add("login_finish")
    _opaque._set_for_tests(library)
    yield "optional" if request.param == "password fallback" else "required"
    _opaque._reset_for_tests()


@pytest.mark.parametrize("change", ["logout", "close", "login"])
def test_row25_an_overtaken_login_opaque_sends_nothing_more(
    respx_mock: respx.MockRouter, second_request: str, change: str
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    start = Gate(lambda request: opaque_start(second_request))
    respx_mock.post(f"{API}/auth/opaque/login/start").mock(side_effect=start)
    c = client()
    signing_in = Call(lambda: c.login_opaque("a@x", "pw"))
    assert start.started.wait(TIMEOUT)
    if change == "logout":
        with pytest.raises(AuthError):  # nobody is signed in yet
            c.logout()
    elif change == "close":
        c.close()
    else:
        c.login("b@x", "pw")
    before = len(respx_mock.calls)
    start.release.set()

    # A closed client may say so in its own words.
    assert isinstance(
        signing_in.join(), (AuthError, NetworkError) if change == "close" else AuthError
    )
    # The held `login/start` is recorded once it is answered.
    assert [call.request.url.path for call in list(respx_mock.calls)[before:]] == [
        "/api/v1/auth/opaque/login/start"
    ]
    assert server.login.call_count == (1 if change == "login" else 0)
    if change == "login":
        assert_holds(c, "b")
    else:
        assert_holds_nothing(c)


@pytest.mark.parametrize("change", ["logout", "aclose", "login"])
async def test_row25_async_an_overtaken_login_opaque_sends_nothing_more(
    respx_mock: respx.MockRouter, second_request: str, change: str
) -> None:
    server = Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    start = AsyncGate(lambda request: opaque_start(second_request))
    respx_mock.post(f"{API}/auth/opaque/login/start").mock(side_effect=start)
    c = aclient()
    signing_in = asyncio.ensure_future(c.login_opaque("a@x", "pw"))
    await asyncio.wait_for(start.started.wait(), TIMEOUT)
    if change == "logout":
        with pytest.raises(AuthError):
            await c.logout()
    elif change == "aclose":
        await c.aclose()
    else:
        await c.login("b@x", "pw")
    before = len(respx_mock.calls)
    start.release.set()

    with pytest.raises((AuthError, NetworkError) if change == "aclose" else AuthError):
        await signing_in
    assert [call.request.url.path for call in list(respx_mock.calls)[before:]] == [
        "/api/v1/auth/opaque/login/start"
    ]
    assert server.login.call_count == (1 if change == "login" else 0)
    if change == "login":
        assert_holds(c, "b")
    else:
        assert_holds_nothing(c)


@pytest.mark.parametrize("used", [True, False])
@pytest.mark.parametrize("kind", SIGN_INS)
async def test_row25_a_closed_client_sends_no_sign_in(
    respx_mock: respx.MockRouter, opaque_library: None, kind: str, used: bool
) -> None:
    Server(respx_mock)
    sign_in_routes(respx_mock, "a")
    c, ac = client(), aclient()
    if used:
        c.login("a@x", "pw")
        await ac.login("a@x", "pw")
    c.close()
    await ac.aclose()
    before = len(respx_mock.calls)

    with pytest.raises(NetworkError, match="client is closed"):
        sign_in_call(c, kind)
    with pytest.raises(NetworkError, match="client is closed"):
        await sign_in_call(ac, kind)

    assert len(respx_mock.calls) == before
    assert_holds_nothing(c)
    assert_holds_nothing(ac)


# -- the gRPC rows ----------------------------------------------------------------------------
# Rows 2, 3, 8 and 10 to 15 and 17 have no case of their own here: the gRPC client holds no
# session. It takes the token and the refresh from the two functions it is given, which are the
# REST client's, and those rows are covered there.


def grpc_client(c: AxiamClient, check: Callable[[Any], Any]) -> AuthzGrpcClient:
    rpc = AuthzGrpcClient(
        "example.test:443",
        token_fn=c._session.refresh_guard.cached_access_token,
        tenant_id="t-1",
        refresh_fn=c.refresh,
    )
    rpc._stub = SimpleNamespace(CheckAccess=check)
    return rpc


class Rpc:
    """A ``CheckAccess`` that is refused ``refusals`` times, running ``during`` before each."""

    def __init__(self, refusals: int, *during: Callable[[], Any]) -> None:
        self.refusals, self.during, self.calls = refusals, list(during), 0

    def __call__(self, wire: Any) -> Any:
        self.calls += 1
        if self.during:
            self.during.pop(0)()
        if self.calls <= self.refusals:
            raise _Unauthenticated()
        return authorization_pb2.CheckAccessResponse(allowed=True)


def test_row01_grpc_a_late_refresh_answer_after_another_login(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    gate = Gate(server.answer_refresh)
    server.refresh.mock(side_effect=gate)
    c = client()
    c.login("a@x", "pw")
    check = Rpc(1)
    call = Call(lambda: grpc_client(c, check).check_access("u-1", "read", "r-1"))
    assert gate.started.wait(TIMEOUT)
    c.login("b@x", "pw")
    gate.release.set()

    assert isinstance(call.join(), AuthError)
    assert check.calls == 1
    assert_holds(c, "b")


def test_row04_grpc_a_late_unauthenticated_after_another_login(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    check = Rpc(1, lambda: c.login("b@x", "pw"))

    with pytest.raises(AuthError):
        grpc_client(c, check).check_access("u-1", "read", "r-1")
    assert check.calls == 1
    assert server.refresh.call_count == 0


def test_row16_grpc_a_refused_refresh_is_neither_retried_nor_reused(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    server.refresh.mock(return_value=httpx.Response(401))
    c = client()
    c.login("a@x", "pw")
    rpc = grpc_client(c, Rpc(9))

    for asked in (1, 2):
        with pytest.raises(AuthError):
            rpc.check_access("u-1", "read", "r-1")
        assert server.refresh.call_count == asked


def test_grpc_a_late_unauthenticated_after_a_refresh_asks_for_no_second_one(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = client()
    c.login("a@x", "pw")
    check = Rpc(1, c.refresh)
    grpc_client(c, check).check_access("u-1", "read", "r-1")

    assert check.calls == 2
    assert server.refresh.call_count == 1


async def test_async_grpc_a_late_unauthenticated_after_a_refresh_asks_for_no_second_one(
    respx_mock: respx.MockRouter,
) -> None:
    server = Server(respx_mock)
    c = aclient()
    await c.login("a@x", "pw")
    calls: list[Any] = []

    async def check(wire: Any) -> Any:
        calls.append(wire)
        if len(calls) == 1:
            await c.refresh()
            raise _Unauthenticated()
        return authorization_pb2.CheckAccessResponse(allowed=True)

    rpc = AsyncAuthzGrpcClient(
        "example.test:443",
        token_fn=c._session.refresh_guard.cached_access_token,
        tenant_id="t-1",
        refresh_fn=c.refresh,
    )
    rpc._stub = SimpleNamespace(CheckAccess=check)
    await rpc.check_access("u-1", "read", "r-1")

    assert len(calls) == 2
    assert server.refresh.call_count == 1
    await rpc.close()
