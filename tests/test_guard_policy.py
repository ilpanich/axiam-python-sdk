"""CONTRACT.md §10.1 "Rule 6 at start-up" and rule 14, §11.2 rule 12 (contract 1.75 draft).

A guard states its audience (or opts out by name), and a UMA permission token (RPT) is not a
sign-in unless the application accepts permission tokens.
"""

from __future__ import annotations

import time
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from axiam_sdk._errors import AuthError
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk.fastapi import (
    require_access,
    require_authenticated_user,
    require_role,
    require_scope,
)
from axiam_sdk.management._errors import ValidationError
from tests.test_fastapi_dependency import (
    _FakeJwksEndpoint,
    _make_ed25519_keypair_and_jwk,
    _sign_eddsa_token,
)

BASE = "https://axiam.example.test"
KID = "policy-kid"
RESOURCE = str(uuid.uuid4())
OTHER = str(uuid.uuid4())
KEY, JWK = _make_ed25519_keypair_and_jwk(KID)


def token(**claims: Any) -> str:
    body = {"sub": "user-1", "tenant_id": "acme", "aud": "axiam:user", "exp": time.time() + 3600}
    body.update(claims)
    return _sign_eddsa_token(KEY, KID, body)


def verifier(**options: Any) -> JwksVerifier:
    built = JwksVerifier(BASE, **options)
    _FakeJwksEndpoint([JWK]).bind(built)
    return built


def entry(resource: str = RESOURCE, scopes: tuple[str, ...] = ("read",), ttl: float = 300) -> dict:
    return {
        "resource_id": resource,
        "resource_scopes": list(scopes),
        "exp": int(time.time() + ttl),
    }


BEARER = "Authorization"


def bearer(value: str) -> dict[str, str]:
    return {BEARER: f"Bearer {value}"}


class Authz:
    """A stand-in authz client that records every check."""

    def __init__(self, allowed: bool = True) -> None:
        self.calls: list[tuple[str, str]] = []
        self.allowed = allowed

    async def check_access(self, action: str, resource_id: str, **_: Any) -> Any:
        self.calls.append((action, resource_id))
        return SimpleNamespace(allowed=self.allowed, reason_code=None)


NOT_CONFIGURED = [
    {},
    {"expected_audience": ""},
    {"expected_audience": []},
    {"expected_audience": [""]},
    {"expected_audience": ["axiam:user", " "]},
]
FACTORIES = {
    "require_authenticated_user": lambda v: require_authenticated_user(v, "acme"),
    "require_access": lambda v: require_access(v, "acme", Authz(), "read", resource_id=RESOURCE),
    "require_role": lambda v: require_role(v, "acme", "admin"),
    "require_scope": lambda v: require_scope(v, "acme", "read"),
}


@pytest.mark.parametrize("options", NOT_CONFIGURED, ids=str)
@pytest.mark.parametrize("factory", FACTORIES.values(), ids=FACTORIES.keys())
def test_a_guard_without_audience_or_opt_out_refuses_to_start(factory, options) -> None:
    with pytest.raises(ValidationError) as refused:
        factory(verifier(**options))
    assert "expected_audience" in str(refused.value)
    assert "accept_any_tenant_audience" in str(refused.value)


@pytest.mark.parametrize(
    "options",
    [
        {"expected_audience": "axiam:user", "accept_any_tenant_audience": True},
        {
            "accept_any_tenant_audience": True,
            "resource_metadata_url": "https://mcp.example.com/.well-known/x",
        },
    ],
    ids=["audience+opt-out", "opt-out+resource_metadata_url"],
)
def test_contradicting_options_are_refused(options) -> None:
    with pytest.raises(ValidationError) as refused:
        require_authenticated_user(verifier(**options), "acme")
    assert "accept_any_tenant_audience" in str(refused.value)


def test_the_opt_out_is_only_a_true_boolean() -> None:
    with pytest.raises(ValidationError):
        require_authenticated_user(verifier(accept_any_tenant_audience="false"), "acme")


@pytest.mark.parametrize("call", ["verify_access_token", "verify_with_proofs",
                                  "verify_sender_constrained"])  # fmt: skip
def test_a_public_verify_call_refuses_an_unconfigured_verifier(call) -> None:
    extra = {"presented_thumbprint": None} if call == "verify_sender_constrained" else {}
    with pytest.raises(ValidationError):
        getattr(verifier(), call)(token(), expected_tenant_id="acme", **extra)


def test_the_id_token_path_of_the_same_verifier_needs_no_audience() -> None:
    assert verifier().get_signing_key(token()) is not None


def test_one_of_several_audiences_is_admitted_and_a_third_is_not() -> None:
    built = verifier(expected_audience=["axiam:user", "axiam:m2m"])
    for audience in ("axiam:user", "axiam:m2m", ["x", "axiam:m2m"]):
        built.verify_access_token(token(aud=audience), expected_tenant_id="acme")
    with pytest.raises(AuthError):
        built.verify_access_token(token(aud="other"), expected_tenant_id="acme")


def test_the_opt_out_relaxes_the_audience_and_nothing_else() -> None:
    built = verifier(accept_any_tenant_audience=True)
    built.verify_access_token(token(aud="anything"), expected_tenant_id="acme")
    for claims in ({"tenant_id": "globex"}, {"exp": time.time() - 3600}):
        with pytest.raises(AuthError):
            built.verify_access_token(token(**claims), expected_tenant_id="acme")


@pytest.mark.parametrize("sub", ["", None, 7], ids=repr)
def test_the_verifier_refuses_an_empty_or_non_string_subject(sub) -> None:
    built = verifier(expected_audience="axiam:user")
    with pytest.raises(AuthError):
        built.verify_access_token(token(sub=sub), expected_tenant_id="acme")


# -- rule 14 and §11.2 rule 12 --------------------------------------------------

UNREADABLE = [None, "read", [{"resource_id": "nope", "resource_scopes": [], "exp": 1}],
              [{"resource_id": RESOURCE, "resource_scopes": "read", "exp": 1}],
              [{"resource_id": RESOURCE, "resource_scopes": [], "exp": True}],
              [{"resource_id": RESOURCE, "resource_scopes": []}]]  # fmt: skip
EVERY_SHAPE = [[entry()], [], *UNREADABLE]


def app(built: JwksVerifier, authz: Authz) -> TestClient:
    api = FastAPI()
    auth = require_authenticated_user(built, "acme")
    access = require_access(built, "acme", authz, "read", resource_param="rid")
    role = require_role(built, "acme", "admin")
    scope = require_scope(built, "acme", "admin")

    @api.get("/me")
    async def me(user=Depends(auth)):  # noqa: B008
        listed = user.permissions
        return {"rpt": listed is not None, "entries": [p.resource_id for p in listed or ()]}

    @api.get("/docs/{rid}")
    async def doc(rid: str, user=Depends(access)):  # noqa: B008
        return {}

    @api.get("/role")
    async def role_route(user=Depends(role)):  # noqa: B008
        return {}

    @api.get("/scope")
    async def scope_route(user=Depends(scope)):  # noqa: B008
        return {}

    return TestClient(api)


@pytest.mark.parametrize("permissions", EVERY_SHAPE, ids=repr)
@pytest.mark.parametrize(
    "options", [{"expected_audience": "axiam:user"}, {"accept_any_tenant_audience": True}], ids=str
)
def test_an_rpt_is_not_a_sign_in_by_default(permissions, options) -> None:
    response = app(verifier(**options), Authz()).get(
        "/me", headers=bearer(token(permissions=permissions))
    )
    assert response.status_code == 401


def rpt_app(authz: Authz | None = None) -> TestClient:
    built = verifier(expected_audience="axiam:user", accept_permission_tokens=True)
    return app(built, authz or Authz())


@pytest.mark.parametrize("permissions", UNREADABLE, ids=repr)
def test_opting_in_does_not_accept_an_unreadable_claim(permissions) -> None:
    response = rpt_app().get("/me", headers=bearer(token(permissions=permissions)))
    assert response.status_code == 401


def test_an_admitted_rpt_says_what_it_is() -> None:
    client = rpt_app()
    expired = entry(OTHER, ttl=-3600)
    for permissions, listed in (([entry(), expired], [RESOURCE]), ([], [])):
        response = client.get("/me", headers=bearer(token(permissions=permissions)))
        assert response.json() == {"rpt": True, "entries": listed}
    assert client.get("/me", headers=bearer(token())).json() == {"rpt": False, "entries": []}
    wrong_audience = token(permissions=[], aud="axiam:m2m")
    assert client.get("/me", headers=bearer(wrong_audience)).status_code == 401


@pytest.mark.parametrize("allowed, status", [(True, 200), (False, 403)])
def test_require_access_checks_a_covered_pair(allowed, status) -> None:
    authz = Authz(allowed)
    rpt = token(permissions=[entry(RESOURCE.upper())])
    response = rpt_app(authz).get(f"/docs/{RESOURCE}", headers=bearer(rpt))
    assert response.status_code == status
    assert authz.calls == [("read", RESOURCE)]


@pytest.mark.parametrize(
    "permissions",
    [[entry(scopes=("write",))], [entry(OTHER)], [entry(ttl=-3600)], []],
    ids=["action", "resource", "expired", "empty"],
)
def test_require_access_refuses_an_uncovered_pair_without_a_check(permissions) -> None:
    authz = Authz()
    response = rpt_app(authz).get(
        f"/docs/{RESOURCE}", headers=bearer(token(permissions=permissions))
    )
    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "authorization_denied"
    assert authz.calls == []


def test_require_role_and_require_scope_refuse_an_rpt() -> None:
    client = rpt_app()
    rpt = bearer(token(permissions=[entry()], roles=["admin"], scope="admin"))
    assert client.get("/role", headers=rpt).status_code == 403
    assert client.get("/scope", headers=rpt).status_code == 403


# -- Django ---------------------------------------------------------------------

from django.test import RequestFactory, override_settings  # noqa: E402

from axiam_sdk.django.decorators import require_access as dj_access  # noqa: E402
from axiam_sdk.django.decorators import require_auth as dj_auth  # noqa: E402
from axiam_sdk.django.decorators import require_role as dj_role  # noqa: E402
from axiam_sdk.django.decorators import require_scope as dj_scope  # noqa: E402
from axiam_sdk.django.middleware import AxiamAuthMiddleware  # noqa: E402
from tests.test_django_middleware import _FakeJwksEndpoint as _DjangoJwks  # noqa: E402

UNSET_DJANGO = {
    "AXIAM_EXPECTED_AUDIENCE": None,
    "AXIAM_ACCEPT_ANY_TENANT_AUDIENCE": False,
    "AXIAM_ACCEPT_PERMISSION_TOKENS": False,
}


def django_settings_with(**values: Any):
    return override_settings(**{**UNSET_DJANGO, **values})


def sync_response(_request: Any) -> None:
    return None


async def async_response(_request: Any) -> None:
    return None


@pytest.mark.parametrize("get_response", [sync_response, async_response], ids=["sync", "async"])
@pytest.mark.parametrize(
    "values",
    [
        {},
        {"AXIAM_EXPECTED_AUDIENCE": ""},
        {"AXIAM_EXPECTED_AUDIENCE": []},
        {"AXIAM_EXPECTED_AUDIENCE": [""]},
        {"AXIAM_EXPECTED_AUDIENCE": "axiam:user", "AXIAM_ACCEPT_ANY_TENANT_AUDIENCE": True},
    ],
    ids=str,
)
def test_the_django_middleware_refuses_to_start(get_response, values) -> None:
    with django_settings_with(**values), pytest.raises(ValidationError) as refused:
        AxiamAuthMiddleware(get_response)
    assert "AXIAM_EXPECTED_AUDIENCE" in str(refused.value)
    assert "AXIAM_ACCEPT_ANY_TENANT_AUDIENCE" in str(refused.value)


def django_request(rpt_claims: dict[str, Any], **values: Any):
    """One request through the middleware: (response or None, request)."""
    with django_settings_with(**values):
        middleware = AxiamAuthMiddleware(lambda request: None)
    _DjangoJwks([JWK]).bind(middleware._verifier)
    request = RequestFactory().get("/", headers=bearer(token(**rpt_claims)))
    return middleware(request), request


def test_django_refuses_an_rpt_by_default() -> None:
    response, _ = django_request({"permissions": []}, AXIAM_EXPECTED_AUDIENCE="axiam:user")
    assert response.status_code == 401


def test_django_helpers_treat_an_rpt_as_the_contract_says() -> None:
    claims = {"permissions": [entry()], "roles": ["admin"], "scope": "admin"}
    response, request = django_request(
        claims, AXIAM_EXPECTED_AUDIENCE=["axiam:user"], AXIAM_ACCEPT_PERMISSION_TOKENS=True
    )
    assert response is None
    assert [p.resource_id for p in request.axiam_user.permissions] == [RESOURCE]

    checks: list[str] = []

    def check_access(action: str, resource_id: str, **_: Any) -> Any:
        checks.append(resource_id)
        return SimpleNamespace(allowed=True, reason_code=None)

    client = SimpleNamespace(check_access=check_access)
    view = lambda request, **_: "ok"  # noqa: E731
    assert dj_auth(view)(request) == "ok"
    assert dj_role("admin")(view)(request).status_code == 403
    assert dj_scope("admin")(view)(request).status_code == 403
    assert dj_access(client, "read")(view)(request, pk=OTHER).status_code == 403
    assert checks == []
    assert dj_access(client, "read")(view)(request, pk=RESOURCE) == "ok"
    assert checks == [RESOURCE]
