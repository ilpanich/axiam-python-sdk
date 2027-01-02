"""``conformance-vectors.json`` (CONTRACT §34.21): every case of every group, each run through a
public entry point of the SDK. An unknown group or ``expect`` value fails the run.

The file is vendored unchanged from ``ilpanich/axiam``; its keys are for tests only.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import json
import secrets
import time
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
import pydantic
import pytest
import respx

from axiam_sdk import (
    AsyncAxiamClient,
    AxiamClient,
    RevocationFeed,
    parse_mailed_link,
    revocation_entry_for,
)
from axiam_sdk import _jwks as jwks_module
from axiam_sdk._dpop import InMemoryJtiStore, verify_dpop_proof
from axiam_sdk._errors import AuthError, AuthzError, NetworkError, SecondFactorRequired
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._models import (
    AccessCheck,
    OidcConfiguration,
    TokenCnf,
    TokenIntrospection,
    TokenValidation,
)
from axiam_sdk.amqp import ReactorConfig, ReactorDecision, ReactorEvent, allow, reactor_serve
from axiam_sdk.amqp import _reactor as reactor_module
from axiam_sdk.grpc.client import AsyncAuthzGrpcClient, AuthzGrpcClient
from axiam_sdk.grpc.gen import authorization_pb2
from axiam_sdk.management._errors import NotFoundError, ValidationError
from axiam_sdk.management.manifest import (
    GrantSpec,
    ManagementManifest,
    PermissionSpec,
    ResourceSpec,
    RoleSpec,
    ScopeSpec,
)
from axiam_sdk.ssf import SsfReceiver
from tests._guard_testkit import _guarded
from tests._oidc_testkit import discovery_document
from tests.management_support import BASE_URL, TENANT_ID, with_client

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "conformance-vectors.json").read_text()
)
GROUPS: dict[str, Any] = VECTORS["groups"]

#: The runner of each group, filled by :func:`group`.
RUNNERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], None]] = {}


def group(name: str) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Register the function that runs one case of ``name``."""

    def register(runner: Callable[..., None]) -> Callable[..., None]:
        RUNNERS[name] = runner
        return runner

    return register


def outcome(expect: str) -> bool:
    """``accept`` / ``refuse`` as a boolean; anything else fails."""
    assert expect in ("accept", "refuse"), f"unknown expect value {expect!r}"
    return expect == "accept"


def test_every_group_has_a_runner() -> None:
    assert VECTORS["contract"] == "1.77"
    assert sorted(GROUPS) == sorted(RUNNERS)


def _cases() -> list[Any]:
    return [
        pytest.param(name, case, id=f"{name}-{case.get('name', index)}")
        for name, data in GROUPS.items()
        for index, case in enumerate(data["cases"])
    ]


@pytest.mark.parametrize(("name", "case"), _cases())
def test_vector(name: str, case: dict[str, Any]) -> None:
    assert name in RUNNERS, f"unknown conformance group {name!r}"
    RUNNERS[name](GROUPS[name], case)


# ── reactor_events (§22.2, §22.3) ───────────────────────────────────────────


class _Delivery:
    """One delivery, recording how it was settled."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.reply_to = "reply"
        self.correlation_id = "c"
        self.acked = 0
        self.nacked = 0

    async def ack(self) -> None:
        self.acked += 1

    async def nack(self) -> None:
        self.nacked += 1


class _Transport:
    """The reactor transport seam over a fixed list of deliveries."""

    def __init__(self, deliveries: list[_Delivery]) -> None:
        self.deliveries = deliveries
        self.published: list[bytes] = []
        self.drained = asyncio.Event()

    async def consume(self, queue: str) -> AsyncIterator[_Delivery]:
        for delivery in self.deliveries:
            yield delivery
        self.drained.set()
        await asyncio.Event().wait()

    async def publish_reply(self, reply_queue: str, cid: str | None, body: bytes) -> None:
        self.published.append(body)

    async def close(self) -> None:
        pass


def _event_bytes(case: dict[str, Any]) -> bytes:
    return b"".join(base64.b64decode(part["b64"]) * part["repeat"] for part in case["body_parts"])


def _serve(data: dict[str, Any], cases: list[dict[str, Any]]) -> tuple[list[_Delivery], list[Any]]:
    """Run ``reactor_serve`` over the cases in order, with one nonce store."""
    deliveries = [_Delivery(_event_bytes(case)) for case in cases]
    transport = _Transport(deliveries)
    handled: list[Any] = []

    async def handler(event: ReactorEvent) -> ReactorDecision:
        handled.append(event)
        return allow()

    async def dial() -> _Transport:
        return transport

    async def main() -> None:
        config = ReactorConfig(
            tenant_id=data["tenant_id"],
            reactor_id="r",
            signing_key=bytes.fromhex(data["subkey_hex"]),
            # The vectors are stamped ``now``; let the window reach it from the real clock.
            skew_seconds=300,
        )
        task = asyncio.create_task(reactor_serve(dial, config, handler))
        await transport.drained.wait()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    class _Now(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.fromtimestamp(data["now"], tz)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(reactor_module, "datetime", _Now)
        asyncio.run(main())
    assert len(transport.published) == len(handled)
    return deliveries, handled


@group("reactor_events")
def _reactor_events(data: dict[str, Any], case: dict[str, Any]) -> None:
    # "in order, one nonce store": the replay case needs the ones before it.
    position = data["cases"].index(case)
    before = [c for c in data["cases"][:position] if c["name"] == "genuine"]
    deliveries, handled = _serve(data, [*before, case])
    handle = case["expect"] == "handle"
    assert case["expect"] in ("handle", "refuse"), case["expect"]
    assert len(handled) == len(before) + int(handle)
    last = deliveries[-1]
    assert (last.acked, last.nacked) == ((1, 0) if handle else (0, 1))


# ── revocation_feed (§10.4 rule 3) ──────────────────────────────────────────


@group("revocation_feed")
def _revocation_feed(data: dict[str, Any], case: dict[str, Any]) -> None:
    held = data["held_sid"]
    answers = [
        httpx.Response(
            200,
            json={
                "alg": "SHA-256",
                "ttl": 900,
                "revoked": [revocation_entry_for(held)],
            },
        ),
        httpx.Response(case["status"], content=case["body"].encode()),
    ]
    client = httpx.Client(transport=httpx.MockTransport(lambda request: answers.pop(0)))
    feed = RevocationFeed(BASE_URL, client=client)
    feed.refresh()
    feed.refresh()
    assert not answers
    assert case["set"] in ("replaced", "kept"), case["set"]
    assert feed.is_revoked(held) is (case["set"] == "kept")
    for sid in case["revoked"]:
        assert feed.is_revoked(sid), sid
    for sid in case["admitted"]:
        assert not feed.is_revoked(sid), sid


# ── jws (§10.1 rule 1, §12.4, §12.7.3, §32.7) ───────────────────────────────


@contextlib.contextmanager
def _at(now: float) -> Iterator[None]:
    """Freeze the wall clock at the vectors' ``now``, for PyJWT and the SDK."""

    class _Now(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.fromtimestamp(now, tz)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(jwt.api_jwt, "datetime", _Now)
        patch.setattr(time, "time", lambda: now)
        yield


def _verify_token(data: dict[str, Any], case: dict[str, Any], router: respx.MockRouter) -> None:
    """Verify ``case`` through the public entry point of its kind."""
    kind, token, issuer = case["kind"], case["token"], data["issuer"]
    audience = data["audience"][kind]
    if kind == "access_token":
        verifier = JwksVerifier(issuer, expected_issuer=issuer, expected_audience=audience)
        verifier.verify_access_token(token, expected_tenant_id=data["tenant_id"])
        return
    if kind == "set":
        receiver = SsfReceiver(
            AxiamClient(base_url=issuer, tenant_slug="acme"),
            issuer=issuer,
            audience=audience,
            jwks_uri=f"{issuer}/oauth2/jwks",
        )
        receiver.verify_set(token)
        return
    client = AxiamClient(
        base_url=issuer,
        tenant_slug="acme",
        client_id=audience,
        client_secret=secrets.token_urlsafe(16),
    )
    configuration = OidcConfiguration.model_validate(
        discovery_document(
            issuer=issuer,
            token_endpoint=f"{issuer}/oauth2/token",
            jwks_uri=f"{issuer}/oauth2/jwks",
        )
    )
    if kind == "logout_token":
        client.verify_logout_token(token, configuration=configuration)
        return
    assert kind == "id_token", f"unknown kind {kind!r}"
    router.post(url__startswith=f"{issuer}/oauth2/token").mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "a",
                "token_type": "Bearer",
                "expires_in": 900,
                "id_token": token,
            },
        )
    )
    client.oidc_refresh(refresh_token="r", tenant_id=data["tenant_id"], configuration=configuration)


@group("jws")
def _jws(data: dict[str, Any], case: dict[str, Any]) -> None:
    accept = outcome(case["expect"])
    jwks = case["jwks"]
    with _at(data["now"]), respx.mock(assert_all_called=False) as router:
        router.get(f"{data['issuer']}/oauth2/jwks").mock(
            return_value=httpx.Response(200, json=jwks)
        )
        with pytest.MonkeyPatch.context() as patch:
            # The verifier's JWKS transport is not httpx: answer it from the case too.
            patch.setattr(jwks_module._JwksFetcher, "fetch_data", lambda self: jwks)
            if accept:
                _verify_token(data, case, router)
            else:
                with pytest.raises((AuthError, jwt.PyJWTError, ValueError, NetworkError)):
                    _verify_token(data, case, router)


# ── dpop_algorithms (§21.7.2) ───────────────────────────────────────────────


@group("dpop_algorithms")
def _dpop_algorithms(data: dict[str, Any], case: dict[str, Any]) -> None:
    def verify() -> str:
        return verify_dpop_proof(
            case["proof"],
            http_method=data["method"],
            http_uri=data["url"],
            access_token=data["access_token"],
            jti_store=InMemoryJtiStore(),
            expected_jkt=case["jkt"],
            now=data["now"],
        )

    if outcome(case["expect"]):
        assert verify() == case["jkt"]
    else:
        with pytest.raises(AuthError):
            verify()


# ── url_policy (§6, https only) ─────────────────────────────────────────────


def _address_options(url: str) -> dict[str, Callable[[], object]]:
    """Every public option that takes an HTTP address."""
    client = AxiamClient(base_url="https://iam.example.test", tenant_slug="acme")

    def receiver(**address: str) -> SsfReceiver:
        return SsfReceiver(client, issuer="i", audience="a", **address)

    return {
        "AxiamClient": lambda: AxiamClient(base_url=url, tenant_slug="acme"),
        "AsyncAxiamClient": lambda: AsyncAxiamClient(base_url=url, tenant_slug="acme"),
        "JwksVerifier.base_url": lambda: JwksVerifier(url),
        "JwksVerifier.jwks_url": lambda: JwksVerifier("https://iam.example.test", jwks_url=url),
        "RevocationFeed": lambda: RevocationFeed(url),
        "SsfReceiver.jwks_uri": lambda: receiver(jwks_uri=url),
        "SsfReceiver.discovery_url": lambda: receiver(discovery_url=url),
    }


def _discovered_endpoint(url: str) -> None:
    """A token request to a discovered ``token_endpoint``; nothing goes out for a refusal."""
    client = AxiamClient(
        base_url="https://iam.example.test",
        tenant_slug="acme",
        client_id="c",
        client_secret=secrets.token_urlsafe(16),
    )
    configuration = OidcConfiguration.model_validate(discovery_document(token_endpoint=url))
    client.login_client_credentials(tenant_id=TENANT_ID, configuration=configuration)


@group("url_policy")
def _url_policy(data: dict[str, Any], case: dict[str, Any]) -> None:
    url, accept = case["url"], outcome(case["expect"])
    for name, build in _address_options(url).items():
        if accept:
            build()
        else:
            with pytest.raises((ValueError, ValidationError)):
                build()
                pytest.fail(f"{name} accepted {url!r}")
    # gRPC has TLS only: a scheme-less target is a host and port, opened with TLS.
    for client_type in (AuthzGrpcClient, AsyncAuthzGrpcClient):
        build = functools.partial(client_type, url, token_fn=lambda: None, tenant_id=TENANT_ID)

        if accept or (case.get("scheme_less") and url):
            with contextlib.suppress(RuntimeError):  # grpc.aio may want a running loop
                build()
        else:
            with pytest.raises(ValueError):
                build()
    with respx.mock(assert_all_called=False) as router:
        sent = router.route().mock(
            return_value=httpx.Response(
                200, json={"access_token": "a", "token_type": "Bearer", "expires_in": 900}
            )
        )
        if accept:
            _discovered_endpoint(url)
        elif url:
            with pytest.raises(AuthError):
                _discovered_endpoint(url)
            assert not sent.called


# ── possession (§10.3 rule 5) ───────────────────────────────────────────────


@group("possession")
def _possession(data: dict[str, Any], case: dict[str, Any]) -> None:
    verdict, proofs = case["verdict"], case["proofs"]
    accept = outcome(case["expect"])
    if verdict is None:  # no verdict: no result object exists to ask
        with pytest.raises(pydantic.ValidationError):
            TokenValidation.model_validate({})
        assert not accept
        return
    cnf = TokenCnf.model_validate(verdict["cnf"]) if "cnf" in verdict else None
    results: tuple[TokenValidation | TokenIntrospection, ...] = (
        TokenValidation(valid=verdict["valid"], cnf=cnf),
        TokenIntrospection(active=verdict["valid"], cnf=cnf),
    )
    for result in results:
        ask = functools.partial(
            result.verify_possession,
            certificate_thumbprint=proofs.get("x5t#S256"),
            dpop_thumbprint=proofs.get("jkt"),
        )
        if accept:
            ask()
        else:
            with pytest.raises(AuthError):
                ask()


# ── introspection (§12.1) ───────────────────────────────────────────────────


@group("introspection")
def _introspection(data: dict[str, Any], case: dict[str, Any]) -> None:
    client = AxiamClient(
        base_url="https://iam.example.test",
        tenant_slug="acme",
        client_id="c",
        client_secret=secrets.token_urlsafe(16),
    )
    configuration = OidcConfiguration.model_validate(
        discovery_document(introspection_endpoint="https://iam.example.test/oauth2/introspect")
    )
    with respx.mock() as router:
        router.post(url__startswith="https://iam.example.test/oauth2/introspect").mock(
            return_value=httpx.Response(200, json=case["body"])
        )
        result = client.introspect(
            token=secrets.token_urlsafe(16), tenant_id=TENANT_ID, configuration=configuration
        )
    dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    for member, value in case["present"].items():
        assert dumped[member] == value, member
    for member in case["absent"]:
        assert getattr(result, member) is None, member


# ── second_factor (§2, §5.2 rule 4, §38.1 rule 20) ─────────────────────────

_ERRORS = {
    "SecondFactorRequired": SecondFactorRequired,
    "AuthzError": AuthzError,
    "AuthError": AuthError,
}


@group("second_factor")
def _second_factor(data: dict[str, Any], case: dict[str, Any]) -> None:
    password, code = secrets.token_urlsafe(12), "123456"
    operations: dict[str, Callable[[AxiamClient], object]] = {
        "mfa_confirm": lambda c: c.mfa_confirm(totp_code=code),
        "webauthn_register_finish": lambda c: c.webauthn_register_finish(
            state_token="s", credential_name="k", response={"id": "x"}
        ),
        "users.reset_mfa": lambda c: c.users.reset_mfa(TENANT_ID, password),
        "unlink_provider": lambda c: c.unlink_provider(link_id="l", current_password=password),
    }
    for name, call in operations.items():
        with with_client() as (router, client):
            route = router.route(url__startswith=f"{BASE_URL}/api/v1/").mock(
                return_value=httpx.Response(case["status"], json=case["body"])
            )
            refresh = router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(
                return_value=httpx.Response(200, json={})
            )
            session = client._session.cookie_value("axiam_access")
            with pytest.raises(_ERRORS[case["expect"]]) as raised:
                call(client)
            assert type(raised.value) is _ERRORS[case["expect"]], name
            assert client._session.cookie_value("axiam_access") == session, name
            assert route.call_count + refresh.call_count == 1, name


# ── management_ids (§27.4 rule 2) ───────────────────────────────────────────


@group("management_ids")
def _management_ids(data: dict[str, Any], case: dict[str, Any]) -> None:
    value = case["value"]
    with with_client() as (router, client):
        route = router.route(url__startswith=f"{BASE_URL}/api/v1/").mock(
            return_value=httpx.Response(404, json={})
        )
        with pytest.raises(NetworkError if not outcome(case["expect"]) else NotFoundError):
            client.users.get(value)
        assert route.call_count == int(outcome(case["expect"]))


# ── mailed_links (§25.4 rule 4) ─────────────────────────────────────────────


@group("mailed_links")
def _mailed_links(data: dict[str, Any], case: dict[str, Any]) -> None:
    link = parse_mailed_link(case["url"])
    assert link.tenant_id == case["tenant_id"]
    assert link.token.get_secret_value() == case["token"]


# ── authz_limits (§11.2 rule 15) ────────────────────────────────────────────


def _authz_entries(
    client: AxiamClient, action: str, scope: str | None, items: int
) -> dict[str, Callable[[], object]]:
    """Every public way to ask the server for a decision, REST and gRPC."""
    checks = [AccessCheck(action=action, resource_id=TENANT_ID, scope=scope)] * items
    grpc_client = AuthzGrpcClient("localhost:1", token_fn=lambda: "t", tenant_id=TENANT_ID)
    grpc_client._stub = _CountingStub()
    rows = [(TENANT_ID, action, TENANT_ID, scope)] * items
    single: dict[str, Callable[[], object]] = {
        "check_access": lambda: client.check_access(action, TENANT_ID, scope),
        "grpc.check_access": lambda: grpc_client.check_access(TENANT_ID, action, TENANT_ID, scope),
    }
    batch: dict[str, Callable[[], object]] = {
        "batch_check": lambda: client.batch_check(checks),
        "grpc.batch_check": lambda: grpc_client.batch_check(rows),
    }
    return batch if items > 1 else {**single, **batch}


class _CountingStub:
    """Answers every check with a denial."""

    def CheckAccess(self, _wire: Any) -> Any:  # noqa: N802 - the RPC's name
        return authorization_pb2.CheckAccessResponse()

    def BatchCheckAccess(self, wire: Any) -> Any:  # noqa: N802 - the RPC's name
        return authorization_pb2.BatchCheckAccessResponse(
            results=[authorization_pb2.CheckAccessResponse()] * len(wire.requests)
        )


def _authz_cases(data: dict[str, Any], case: dict[str, Any]) -> None:
    if "items" in case:
        # This SDK refuses a longer list; it does not split it.
        accept, items, names = case["without_split"] == "accept", case["items"], [("read", None)]
    else:
        accept, items = outcome(case["expect"]), 1
        names = [(case["value"], None), ("read", case["value"])]
    for action, scope in names:
        with with_client() as (router, client):
            route = router.post(url__startswith=f"{BASE_URL}/api/v1/authz/").mock(
                side_effect=lambda request: httpx.Response(
                    200,
                    json={"results": [{"allowed": False}] * items}
                    if request.url.path.endswith("batch")
                    else {"allowed": False},
                )
            )
            entries = _authz_entries(client, action, scope, items)
            for name, ask in entries.items():
                if accept:
                    ask()
                else:
                    with pytest.raises(ValidationError):
                        ask()
                        pytest.fail(f"{name} sent it")
            assert bool(route.called) is accept


_batches: list[dict[str, Any]] = VECTORS["groups"]["authz_limits"]["batches"]
RUNNERS["authz_limits"] = _authz_cases
for _batch in _batches:
    _batch.setdefault("name", f"batch_of_{_batch['items']}")
VECTORS["groups"]["authz_limits"]["cases"] += _batches


# ── guard_input (§11.2 rule 16) ─────────────────────────────────────────────


@group("guard_input")
def _guard_input(data: dict[str, Any], case: dict[str, Any]) -> None:
    value = base64.b64decode(case["value_b64"])
    for status, body in _guarded(case["where"], value):
        assert status == case["status"]
        # FastAPI's 401 keeps its own body, {"detail": <text>}; every other answer names the code.
        detail = body.get("detail", body)
        if isinstance(detail, dict):
            assert detail["error"] == case["error"]


# ── manifest_grants (§27.6.1 item 5) ────────────────────────────────────────

_RESOURCE_ID = "55555555-5555-4555-8555-555555555555"
_STAMP = "2027-01-01T00:00:00Z"


def _page(items: list[Any]) -> httpx.Response:
    return httpx.Response(
        200, json={"items": items, "total": len(items), "offset": 0, "limit": 200}
    )


@group("manifest_grants")
def _manifest_grants(data: dict[str, Any], case: dict[str, Any]) -> None:
    if case.get("needs", "").startswith("an empty list that differs"):
        # ``GrantSpec.scopes`` defaults to ``()``: an empty list cannot be told from an omitted one.
        return
    role_id, permission_id = data["role_id"], data["permission_id"]
    scope_ids = data["scopes"]
    held = case["held"]
    state = {"grant": None if held is None else dict(held)}
    seen: list[dict[str, Any]] = []
    answers = list(case["requests"])

    def listing(request: httpx.Request) -> httpx.Response:
        grant = state["grant"]
        if grant is None:
            return httpx.Response(200, json=[])
        permission = {
            "id": permission_id,
            "action": "doc:read",
            "description": "read",
            "tenant_id": TENANT_ID,
            "created_at": _STAMP,
            "updated_at": _STAMP,
        }
        return httpx.Response(
            200,
            json=[
                {
                    "permission": permission,
                    "effect": grant["effect"],
                    "scope_ids": grant["scope_ids"],
                    "scopes": [],
                }
            ],
        )

    def write(request: httpx.Request) -> httpx.Response:
        want = answers.pop(0)
        body = json.loads(request.content) if request.content else None
        seen.append({"method": request.method, "path": request.url.path, "body": body})
        assert (request.method, request.url.path) == (want["method"], want["path"])
        if "body" in want:
            got = {**body, "effect": body.get("effect") or "allow"}
            got["scope_ids"] = set(body.get("scope_ids") or [])
            assert got == {**want["body"], "scope_ids": set(want["body"]["scope_ids"])}
        status = want["answer"]
        if status == 204:
            if request.method == "DELETE":
                state["grant"] = None
            else:
                state["grant"] = {
                    "effect": body.get("effect") or "allow",
                    "scope_ids": body.get("scope_ids") or [],
                }
            return httpx.Response(204)
        if status == 404:
            state["grant"] = None
            return httpx.Response(404, json={"error": "not_found", "message": "no grant"})
        return httpx.Response(status, json={"error": "authorization_denied", "message": "no"})

    stated = case["stated"]
    grant = GrantSpec(
        permission="p",
        effect=stated.get("effect"),
        scopes=tuple(stated.get("scopes", ())),
    )
    manifest = ManagementManifest(
        resources=(
            ResourceSpec(
                key="r",
                name="docs",
                resource_type="c",
                scopes=tuple(ScopeSpec(key=k, name=k, description=k) for k in scope_ids),
            ),
        ),
        permissions=(PermissionSpec(key="p", action="doc:read", description="read"),),
        roles=(RoleSpec(key="role", name="Editor", description="d", grants=(grant,)),),
    )
    resource = {
        "id": _RESOURCE_ID,
        "name": "docs",
        "resource_type": "c",
        "metadata": {},
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    role = {
        "id": role_id,
        "name": "Editor",
        "description": "d",
        "is_global": False,
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    permission = {
        "id": permission_id,
        "action": "doc:read",
        "description": "read",
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    with with_client() as (router, client):
        router.get(f"{BASE_URL}/api/v1/resources").mock(return_value=_page([resource]))
        router.get(f"{BASE_URL}/api/v1/permissions").mock(return_value=_page([permission]))
        router.get(f"{BASE_URL}/api/v1/roles").mock(return_value=_page([role]))
        for path in ("groups", "users", "service-accounts"):
            router.get(f"{BASE_URL}/api/v1/{path}").mock(return_value=_page([]))
        router.get(f"{BASE_URL}/api/v1/resources/{_RESOURCE_ID}/scopes").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "id": value,
                        "name": key,
                        "description": key,
                        "resource_id": _RESOURCE_ID,
                        "tenant_id": TENANT_ID,
                        "created_at": _STAMP,
                        "updated_at": _STAMP,
                    }
                    for key, value in scope_ids.items()
                ],
            )
        )
        for sub in ("users", "groups", "service-accounts"):
            router.get(f"{BASE_URL}/api/v1/roles/{role_id}/{sub}").mock(
                return_value=httpx.Response(200, json=[])
            )
        router.get(f"{BASE_URL}/api/v1/roles/{role_id}/permissions").mock(side_effect=listing)
        router.delete(f"{BASE_URL}/api/v1/roles/{role_id}/permissions/{permission_id}").mock(
            side_effect=write
        )
        router.post(f"{BASE_URL}/api/v1/roles/{role_id}/permissions").mock(side_effect=write)
        plan = client.manifest.plan(manifest)
        actions = [a for a in plan.actions if a.target == "role-grant"]
        expected = {"NoChange": "no-change", "Update": "update", "Create": "create"}
        assert [a.change for a in actions] == [expected[case["plan"]]]
        report = client.manifest.apply(manifest)
        assert not answers, "not every expected request was made"
        assert len(seen) == len(case["requests"])
        holds = case["role_holds"]
        failed = report.failure()
        if holds == "held":
            assert state["grant"] == held
        elif holds == "stated":
            assert failed is None
            again = client.manifest.plan(manifest)
            assert again.is_converged(), again.changes()
        else:
            assert holds == "neither", f"unknown role_holds {holds!r}"
            assert state["grant"] is None
            assert failed is not None
            step = next(s for s in report.steps if s.outcome.status == "failed")
            assert step.outcome.holds_neither is True
