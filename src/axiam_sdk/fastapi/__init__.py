"""FastAPI ``Depends(...)`` dependency-injection integration (D-09, CONTRACT.md §10/§11).

Verifies an AXIAM access token LOCALLY (no per-request round-trip to the
AXIAM server on a JWKS cache hit) via :class:`axiam_sdk._jwks.JwksVerifier`
and returns the authenticated identity (``user_id``, ``tenant_id``,
``roles``) for injection into a FastAPI route via ``Depends(...)``.

This module is a **dependency-only** integration (D-09) — there is
deliberately no ASGI-middleware variant. It is imported ONLY as
``axiam_sdk.fastapi`` (never from the top-level ``axiam_sdk/__init__.py``,
see Anti-Pattern/T-19-22) so that pure-REST/gRPC/AMQP consumers of
``axiam-sdk`` are never forced to install ``fastapi``.

Security-critical invariant — the CONTRACT.md §10.1 minimum local-verification
set: this dependency turns a token into an identity without asking the server,
so it MUST apply every §10.1 rule, and it does so through the single
:meth:`~axiam_sdk._jwks.JwksVerifier.verify_access_token` entry point —
EdDSA-pinned signature before key lookup, **required** numeric ``exp``, ``nbf``
when present, **required** ``tenant_id`` asserted against the configured
tenant, and ``iss``/``aud`` when the verifier is configured with an expected
value, all under a bounded, named clock skew. The signature-only primitive
(``verify_signature_only_unchecked``) is deliberately never called here: a
guard that checks the signature and stops is not a weaker guard, it is not a
guard.

Security-critical invariant — cross-tenant token replay defense (T-19-19,
§10.1 rule 4): the AXIAM JWKS is organization-wide, not tenant-scoped, so a
token that is signature-valid may still belong to a *different* tenant.
``tenant_id`` is required and asserted against ``configured_tenant`` before
any claim is trusted further — mirrors ``the Go SDK's middleware/nethttp.go``
lines 78-95.

Security-critical invariant — expiry (T-19-20, §10.1 rule 2): ``exp`` is
REQUIRED. A token carrying no ``exp`` at all is a permanent credential and is
rejected, not treated as "no expiry constraint" (the SEC-080 defect); so is a
non-numeric ``exp``.

Security-critical invariant — no token leakage (T-19-21): no raw token
value is ever included in any ``HTTPException`` detail.

CSRF (cookie double-submit, CONTRACT.md §3): a request authenticated via
the ``axiam_access`` COOKIE is not CSRF-immune the way a ``Authorization:
Bearer`` header request is — a cross-site attacker cannot set arbitrary
request headers, but a same-site cookie is attached to cross-site requests
automatically by the browser. For any cookie-sourced credential on a
state-changing method (anything other than GET/HEAD/OPTIONS), this
dependency additionally requires the ``X-CSRF-Token`` request header to be
present and equal (constant-time) to the ``axiam_csrf`` cookie value,
rejecting with 403 on mismatch/absence. This mirrors, locally, the same
double-submit check the AXIAM server performs on its own endpoints (§3) —
see also ``the Java SDK's .../AxiamAuthenticationFilter.java`` for the same
pattern applied to the Spring integration.

CONTRACT.md §11 — declarative authorization helpers: :func:`require_access`
and :func:`require_role` are an *additive* per-endpoint authorization layer
built strictly on top of the authentication pipeline above (shared via the
internal :func:`_authenticate` helper both :func:`require_authenticated_user`
and :func:`require_access` compose with — the §10 verification path, JWKS,
tenant check, CSRF, is never re-implemented or bypassed). ``require_access``
resolves a target resource UUID from the request (§11.3 precedence:
``resource_id`` literal, then ``resource_param`` path parameter, then a
``resolver`` callback), then calls :class:`~axiam_sdk.AsyncAxiamClient`'s
``check_access(...)`` with ``subject_id`` set to the *authenticated caller's*
``user_id`` (§11.2) — never this SDK client's own, typically
service-account, identity. Error mapping (§11.2, §2): unauthenticated -> 401
``authentication_failed``; denied or ``AuthzError`` -> 403
``authorization_denied``; missing/unparseable resource id -> 400
``invalid_request``; ``AuthError``/``NetworkError`` while calling the authz
endpoint (the SDK client could not obtain a decision) -> **fail closed** with
503 ``authz_unavailable``, per §11.2.5's "never allow on transport failure"
rule. No decision caching (§11.2.6) — every call is a fresh authz-endpoint
round-trip. Deny/error paths never log or echo the token (§11.2.8).
``require_role`` is a local, no-round-trip check against the already-
verified identity's ``roles`` (§11.2.9) — it is NOT a substitute for
``require_access``'s authoritative, resource-level server check.

CONTRACT.md §28 — MCP resource-server helpers (RFC 9728 + RFC 6750):
:func:`serve_protected_resource_metadata` registers the unauthenticated
metadata route; :func:`~axiam_sdk.protected_resource_metadata` and
:func:`~axiam_sdk.bearer_challenge` (re-exported from ``axiam_sdk``, since
they perform no I/O and depend on no framework) build the document and the
challenge value. Passing ``resource_metadata_url`` to :class:`JwksVerifier`
is what turns §28 on for every guard built from it — with it unset, every
guard in this module is byte-for-byte what it was before §28 existed.
Because this module is a **dependency-only** integration (D-09) with no
ASGI-middleware variant, there is no global guard to exempt the metadata
route from: a route registered via :func:`serve_protected_resource_metadata`
carries no ``Depends(...)`` at all, so it is unauthenticated by construction
rather than by an explicit path exemption — the ASGI-middleware exemption
CONTRACT.md §28.3 rule 2 describes applies to :mod:`axiam_sdk.django`, whose
``AxiamAuthMiddleware`` guards every request globally.
"""

from __future__ import annotations

import hmac
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import httpx
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from axiam_sdk._async_client import AsyncAxiamClient
from axiam_sdk._claims import (
    roles_from_claims,
    rpt_covers,
    rpt_permissions_from_claims,
    scopes_from_claims,
)
from axiam_sdk._errors import AuthError, AuthzError, NetworkError
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._mcp import (
    McpGuardChallenges,
    ProtectedResourceMetadata,
    challenge_for_401,
    challenge_for_403,
)
from axiam_sdk._models import OidcTokenSet, RequestedPermission, RptPermission
from axiam_sdk._oidc import UmaChallenger, uma_challenge_header
from axiam_sdk._oidc_binding import (
    BINDING_COOKIE_MAX_AGE_SECONDS,
    BindingCookieSpec,
    binding_cookie_spec,
    binding_matches,
    encode_redirect_location,
    new_binding,
    public_failure,
    resolve_return_to,
)
from axiam_sdk._oidc_state import MemoryOidcStateStore, OidcStateEntry, OidcStateStore
from axiam_sdk.management._errors import FieldError, ValidationError

#: Standardized "missing credentials" / "invalid or expired token" / tenant
#: mismatch failures all surface as 401 (CONTRACT.md §10, mirrors
#: nethttp.go's writeError(..., http.StatusUnauthorized, "authentication_failed", ...)).
_AUTH_FAILED_STATUS = 401

#: CSRF double-submit failures surface as 403 (CONTRACT.md §3), mirroring
#: the AXIAM server's own AuthorizationDenied -> "authorization_denied" (403)
#: mapping (crates/axiam-api-rest/src/error.rs) rather than 401.
_CSRF_FAILED_STATUS = 403

_CSRF_COOKIE_NAME = "axiam_csrf"
_CSRF_HEADER_NAME = "x-csrf-token"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: §11.2.5 error mapping for the declarative authorization helpers, layered
#: on top of the §10 statuses above.
_AUTHZ_DENIED_STATUS = 403
_INVALID_REQUEST_STATUS = 400
_AUTHZ_UNAVAILABLE_STATUS = 503


@dataclass(frozen=True)
class AxiamUser:
    """The authenticated identity injected by :func:`require_authenticated_user`.

    Mirrors the Go middleware's ``User`` struct (``user_id``, ``tenant_id``,
    ``roles``) — CONTRACT.md §10's minimum identity fields.

    ``roles`` is the token's ``roles`` claim and nothing else (contract 1.68,
    N15): empty when the token carries none (``roles_claim_present`` tells
    "no claim" from an explicit ``[]``), which makes :func:`require_role`
    refuse. The server emits ``roles`` only when the client requested — and is
    allowed — the ``roles`` scope, so an application using :func:`require_role`
    must request that scope. ``scopes`` is the token's granted ``scope`` claim,
    which :func:`require_scope` checks; it says what the *client* asked for, not
    what the user holds.
    """

    user_id: str
    tenant_id: str
    roles: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    #: ``True`` when the token carried a ``roles`` claim (possibly ``[]``: "no roles"),
    #: ``False`` when it carried none — "ask for the ``roles`` scope" (§11.2 rule 11 (b)).
    roles_claim_present: bool = False
    #: ``None`` for an ordinary token. For a UMA permission token (RPT, admitted only under
    #: ``accept_permission_tokens``) its unexpired entries, possibly none: reaching a handler then
    #: proves only that the token is genuine, so look at this list.
    permissions: tuple[RptPermission, ...] | None = None


@dataclass(frozen=True)
class _Credential:
    """A verified-candidate token plus whether it was sourced from the
    ``axiam_access`` cookie (as opposed to the ``Authorization`` header) —
    needed to decide whether the CSRF double-submit check applies."""

    value: str
    from_cookie: bool


def _mcp_headers(
    challenges: McpGuardChallenges | None, *, credential_presented: bool
) -> dict[str, str] | None:
    """§28.5 rule 4 — the ``WWW-Authenticate`` header every 401 this module's
    guards emit carries, when §28 is configured (``challenges`` is not
    ``None``). ``None`` (no header at all) when it is not — which is how
    §28 being off stays byte-for-byte identical to §28 being absent."""
    if challenges is None:
        return None
    return {"WWW-Authenticate": challenge_for_401(challenges, credential_presented)}


def _extract_token(request: Request, challenges: McpGuardChallenges | None) -> _Credential:
    """Extract the bearer token from ``Authorization: Bearer <token>``,
    falling back to the ``axiam_access`` session cookie.

    Ported 1:1 from ``the Go SDK's middleware/nethttp.go``'s ``extractToken``
    (lines 109-125): Bearer header first, cookie fallback second, standardized
    401 with no token value on failure — this exact ordering is a Shared
    Pattern (19-PATTERNS.md) also used by the Django middleware.

    Both failure branches below are "no credential" in CONTRACT.md §28.4's
    terms — RFC 6750 §3's "no authentication information at all" — so both
    carry the ``no_credential`` challenge vector, never ``invalid_token``: a
    header naming an unsupported scheme is not "authentication information",
    it is the absence of any this guard reads.
    """
    header = request.headers.get("authorization")
    if header:
        scheme, _, credentials = header.strip().partition(" ")
        if scheme.lower() == "bearer" and credentials.strip():
            return _Credential(credentials.strip(), from_cookie=False)
        raise HTTPException(
            status_code=_AUTH_FAILED_STATUS,
            detail="missing authentication credentials",
            headers=_mcp_headers(challenges, credential_presented=False),
        )

    cookie = request.cookies.get("axiam_access")
    if cookie:
        return _Credential(cookie, from_cookie=True)

    raise HTTPException(
        status_code=_AUTH_FAILED_STATUS,
        detail="missing authentication credentials",
        headers=_mcp_headers(challenges, credential_presented=False),
    )


def _assert_csrf_valid(request: Request) -> None:
    """Cookie double-submit check (CONTRACT.md §3): the ``X-CSRF-Token``
    request header must be present and equal, constant-time, to the
    ``axiam_csrf`` cookie value. Raises ``HTTPException`` 403 on
    mismatch/absence.

    Only called for cookie-sourced credentials on state-changing methods
    (see ``_dependency``) — a Bearer-header request is CSRF-immune by
    construction, since a cross-site attacker cannot set arbitrary request
    headers.
    """
    header = request.headers.get(_CSRF_HEADER_NAME)
    cookie = request.cookies.get(_CSRF_COOKIE_NAME)
    if not header or not cookie or not hmac.compare_digest(header.encode(), cookie.encode()):
        raise HTTPException(status_code=_CSRF_FAILED_STATUS, detail="CSRF validation failed")


async def _authenticate(
    request: Request,
    verifier: JwksVerifier,
    configured_tenant: str,
    challenges: McpGuardChallenges | None,
) -> AxiamUser:
    """The shared extract/CSRF/§10.1-verify authentication pipeline
    (CONTRACT.md §10) underlying both :func:`require_authenticated_user` and
    :func:`require_access` (CONTRACT.md §11.2.1: the declarative
    authorization helper MUST run strictly after, and never duplicate or
    bypass, this same verification path).

    1. Extracts the token (Authorization Bearer, else ``axiam_access`` cookie).
    2. When the credential is cookie-sourced AND the request method is
       state-changing (not GET/HEAD/OPTIONS), enforces the CSRF
       double-submit check (CONTRACT.md §3) before verification proceeds —
       raises ``HTTPException`` 403 on failure.
    3. Applies the COMPLETE CONTRACT.md §10.1 minimum local-verification set
       via ``verifier.verify_access_token(...)``: EdDSA-pinned signature
       (before key lookup), required numeric ``exp``, ``nbf`` when present,
       required ``tenant_id`` asserted against ``configured_tenant``,
       ``iss``/``aud`` when the verifier was configured with an expected
       value, all under the verifier's bounded, named clock skew — **and
       rule 9** (contract 1.51): a token carrying ``cnf`` (certificate- or
       DPoP-bound, e.g. from CONTRACT.md §6.1's device login) is refused
       here, since this entry point has no transport evidence to accept one
       with. The signature-only primitive is never used here.
    4. Returns :class:`AxiamUser` on success; raises ``HTTPException`` 401 on
       any authentication failure, never including the raw token value.

    ``challenges`` is CONTRACT.md §28.5's precomputed challenge set — built
    once by the calling guard factory, ``None`` when ``resource_metadata_url``
    is unset on ``verifier``. Every 401 this function raises carries the
    ``WWW-Authenticate`` header when it is not ``None`` (§28.5 rule 4): a
    credential was presented and rejected, so both 401s below are
    ``invalid_token`` — expired, wrong tenant, wrong audience, bad signature,
    a malformed claim, all indistinguishably, because every distinction a 401
    draws for an unauthenticated stranger is an oracle (CONTRACT.md §28.4).
    """
    credential = _extract_token(request, challenges)

    if credential.from_cookie and request.method.upper() not in _SAFE_METHODS:
        _assert_csrf_valid(request)

    token = credential.value

    try:
        # CONTRACT.md §10.1: a single call applying every rule. Any rule
        # violation — including a token with no ``exp`` at all, which the
        # previous ``exp``-if-present check accepted (SEC-080) — raises and
        # maps to the standardized 401 below, never a 500 and never a
        # silent accept.
        # The verifier is synchronous and may wait on a JWKS fetch (an unknown ``kid``, a cold
        # cache): it runs in a worker thread so the event loop is never blocked by it.
        claims = await run_in_threadpool(
            verifier.verify_access_token, token, expected_tenant_id=configured_tenant
        )
    except ValidationError as exc:
        # A verifier reconfigured after the guard was built: the server's fault, not the
        # caller's. The detail is for the operator.
        _LOGGER.error("axiam_sdk: the guard is misconfigured (%s)", exc)
        raise HTTPException(
            status_code=500,
            detail={"error": "internal_error", "message": "the server is misconfigured"},
        ) from exc
    except Exception as exc:
        # For the operator: the type and reason code only, never the token or a message.
        _LOGGER.info(
            "axiam_sdk: a token was refused (%s %s)",
            type(exc).__name__,
            getattr(exc, "reason", None) or "",
        )
        raise HTTPException(
            status_code=_AUTH_FAILED_STATUS,
            detail="invalid or expired token",
            headers=_mcp_headers(challenges, credential_presented=True),
        ) from exc

    tenant_id = claims["tenant_id"]

    # Contract 1.68 (N15, D-1): ``roles`` is the ``roles`` claim and nothing
    # else; the ``scope`` claim is exposed separately as ``scopes``. Both
    # degrade to an empty list for an absent, ``null`` or malformed claim
    # (CONTRACT.md §10: never a 500), so ``require_role`` fails closed.
    claimed_roles = roles_from_claims(claims)
    roles = claimed_roles or []
    scopes = scopes_from_claims(claims)

    subject = claims.get("sub")
    if not subject:
        raise HTTPException(
            status_code=_AUTH_FAILED_STATUS,
            detail="invalid or expired token",
            headers=_mcp_headers(challenges, credential_presented=True),
        )

    return AxiamUser(
        user_id=subject,
        tenant_id=tenant_id,
        roles=roles,
        scopes=scopes,
        roles_claim_present=claimed_roles is not None,
        permissions=rpt_permissions_from_claims(
            claims, now=time.time(), leeway=verifier._clock_skew_seconds
        ),
    )


def require_authenticated_user(
    verifier: JwksVerifier, configured_tenant: str
) -> Callable[[Request], Awaitable[AxiamUser]]:
    """Factory returning a ``Depends(...)``-compatible async dependency
    (mirrors the Go middleware's ``Middleware(verifier, configuredTenant,
    opts...)`` factory pattern, D-09).

    Usage::

        @app.get("/me")
        async def me(user: AxiamUser = Depends(require_authenticated_user(verifier, "acme"))):
            ...

    CONTRACT.md §10.1 rules 5-7 are configured on the ``verifier``, not here,
    so every guard built from the same verifier shares one policy::

        verifier = JwksVerifier(
            base_url,
            expected_issuer="https://axiam.example.com",   # optional, unset by default
            expected_audience=RECOMMENDED_RESOURCE_SERVER_AUDIENCE,  # optional
            clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS,  # bounded, named
            custom_ca="/etc/ssl/private-ca.pem",           # optional: private CA for the JWKS fetch
        )

    The returned dependency delegates to :func:`_authenticate` for the full
    extract/CSRF/§10.1-verify pipeline — see that function's docstring
    for the exact steps. Returns :class:`AxiamUser` on success; raises
    ``HTTPException`` 401 on any authentication failure, never including the
    raw token value.

    CONTRACT.md §28.5: every 401 this dependency raises carries a
    ``WWW-Authenticate`` challenge when ``verifier`` was built with
    ``resource_metadata_url`` set — precomputed here, at factory-construction
    time, from ``verifier.mcp_challenges(...)``.
    """
    challenges = verifier.mcp_challenges("require_authenticated_user")

    async def _dependency(request: Request) -> AxiamUser:
        """The actual ``Depends(...)``-injected coroutine — delegates
        entirely to :func:`_authenticate` (see :func:`require_authenticated_user`'s
        docstring for the pipeline it runs)."""
        return await _authenticate(request, verifier, configured_tenant, challenges)

    return _dependency


def _resolve_resource_id(
    request: Request,
    *,
    resource_id: str | None,
    resource_param: str | None,
    resolver: Callable[[Request], str] | None,
) -> str:
    """Resolve and validate the target resource UUID per CONTRACT.md
    §11.2.3's precedence order: a literal ``resource_id``, else the
    ``resource_param`` path parameter, else the ``resolver`` callback.

    A missing or unparseable resource value is a programming error surfaced
    as ``HTTPException`` 400 (§11.2.5) — never a silent allow, never a
    nil/empty-UUID fallback.
    """
    raw: object
    if resource_id is not None:
        raw = resource_id
    elif resource_param is not None:
        raw = request.path_params.get(resource_param)
        if raw is None:
            raise HTTPException(
                status_code=_INVALID_REQUEST_STATUS,
                detail={
                    "error": "invalid_request",
                    "message": f"missing path parameter {resource_param!r}",
                },
            )
    else:
        assert resolver is not None  # enforced by require_access at construction time
        try:
            raw = resolver(request)
        except Exception as exc:
            raise HTTPException(
                status_code=_INVALID_REQUEST_STATUS,
                detail={"error": "invalid_request", "message": "resource resolver failed"},
            ) from exc

    try:
        uuid.UUID(str(raw))
    except (ValueError, AttributeError, TypeError) as exc:
        raise HTTPException(
            status_code=_INVALID_REQUEST_STATUS,
            detail={"error": "invalid_request", "message": "resource id is not a valid UUID"},
        ) from exc
    return str(raw)


def require_access(
    verifier: JwksVerifier,
    configured_tenant: str,
    client: AsyncAxiamClient,
    action: str,
    *,
    resource_param: str | None = None,
    resource_id: str | None = None,
    resolver: Callable[[Request], str] | None = None,
    scope: str | None = None,
    uma_challenge: UmaChallenger | None = None,
) -> Callable[[Request], Awaitable[AxiamUser]]:
    """Factory returning a ``Depends(...)``-compatible async dependency that
    requires an AXIAM authorization check for ``action`` on a resource
    resolved from the request (CONTRACT.md §11).

    Composes with, and runs strictly after, the same authentication pipeline
    :func:`require_authenticated_user` uses (:func:`_authenticate` — never a
    separate/duplicated token-verification path, §11.2.1).

    Usage::

        @app.get("/docs/{doc_id}")
        async def get_doc(
            doc_id: str,
            user: AxiamUser = Depends(
                require_access(verifier, "acme", client, "read", resource_param="doc_id")
            ),
        ):
            ...

    Exactly one of ``resource_id`` (a literal UUID, for singleton resources),
    ``resource_param`` (a path parameter name), or ``resolver`` (a
    ``request -> str`` callback for anything else — body fields, headers,
    composite lookups) must be supplied (§11.2.3); this is validated eagerly
    at factory-construction time, not per-request.

    The returned dependency:

    1. Authenticates the request via :func:`_authenticate` (401 on failure).
    2. Resolves and validates the resource UUID (400 on a missing/unparseable
       value, §11.2.3).
    3. Calls ``client.check_access(action, resource_id, scope=scope,
       subject_id=<authenticated user_id>)`` — ``subject_id`` is always the
       *request's* authenticated caller, never this client's own (often
       service-account) identity (§11.2.2).
    4. Denied (``allowed=False`` or an ``AuthzError`` from the server, e.g. the
       client lacks ``authz:check_as``) -> ``HTTPException`` 403
       ``authorization_denied``.
    5. A transport failure (``AuthError``/``NetworkError`` — the SDK could not
       obtain a decision at all) -> **fail closed** with ``HTTPException`` 503
       ``authz_unavailable`` (§11.2.5) — never allow, never retry beyond the
       client's own bounded single-flight refresh.
    6. On success, returns the same :class:`AxiamUser` so the handler keeps
       the caller's identity (roles etc.) without a second lookup.

    No decision caching (§11.2.6): every call performs a fresh
    ``check_access`` round-trip. Deny/error paths never log or echo the raw
    token (§11.2.8).

    Pass ``uma_challenge`` (a :class:`~axiam_sdk.UmaChallenger`) and a denial
    also carries ``WWW-Authenticate: UMA`` with a freshly minted ticket for the
    action just refused (§20.3) — so a UMA-aware client learns where to obtain
    authority instead of only being told no. The 403 body is unchanged, so a
    client that does not speak UMA sees exactly what it saw before. It is
    opt-in, and minting failures do not escalate the denial; see
    :class:`~axiam_sdk.UmaChallenger` for why both matter.
    """
    resource_sources = [
        source for source in (resource_id, resource_param, resolver) if source is not None
    ]
    if len(resource_sources) != 1:
        raise ValueError(
            "require_access requires exactly one of resource_id, resource_param, or resolver"
        )

    # CONTRACT.md §28.5 rule 5: built here, from this route's own `scope`
    # argument, so a scope outside RFC 6750's syntax fails at route setup
    # rather than on the first denial.
    challenges = verifier.mcp_challenges("require_access", scope)

    async def _dependency(request: Request) -> AxiamUser:
        """The actual ``Depends(...)``-injected coroutine — authenticate,
        resolve the resource, then perform the authorization check (see
        :func:`require_access`'s docstring for the full pipeline)."""
        user = await _authenticate(request, verifier, configured_tenant, challenges)
        target_resource_id = _resolve_resource_id(
            request,
            resource_id=resource_id,
            resource_param=resource_param,
            resolver=resolver,
        )

        # §11.2 rule 13: with nobody to ask about, refuse without a call (an empty
        # `subject_id` must never reach the server).
        if not user.user_id:
            raise await _denied(action, target_resource_id, None, challenges, None)

        # §11.2 rule 12: an RPT reaches no further than its own permissions, and is not even
        # checked outside them.
        if user.permissions is not None and not rpt_covers(
            user.permissions, action, target_resource_id
        ):
            raise await _denied(action, target_resource_id, uma_challenge, challenges, None)

        try:
            result = await client.check_access(
                action, target_resource_id, scope=scope, subject_id=user.user_id
            )
        except AuthzError as exc:
            # A transport-produced denial carries no `reason_code` — never
            # eligible for the §28.5 rule 5 challenge (an unrecognised code
            # leaves the outcome alone, and an absent one is the same).
            raise await _denied(
                action, target_resource_id, uma_challenge, challenges, None
            ) from exc
        except (AuthError, NetworkError) as exc:
            # §11.2.5: fail closed — a transport failure while calling the
            # authz endpoint is "couldn't decide", never a silent allow.
            raise HTTPException(
                status_code=_AUTHZ_UNAVAILABLE_STATUS,
                detail={
                    "error": "authz_unavailable",
                    "message": "authorization service unavailable",
                },
            ) from exc

        if not result.allowed:
            raise await _denied(
                action, target_resource_id, uma_challenge, challenges, result.reason_code
            )
        return user

    return _dependency


async def _denied(
    action: str,
    resource_id: str,
    challenger: UmaChallenger | None,
    challenges: McpGuardChallenges | None,
    reason_code: str | None,
) -> HTTPException:
    """Build the 403, minting a §20.3 challenge when one was configured,
    else falling back to a CONTRACT.md §28.5 rule 5 challenge when this
    denial is a scope-named ``no_grant``.

    Only ever reached on a path that has already decided to refuse, so
    minting cannot change the outcome — at worst it fails and the caller
    gets the plain 403 they would have got anyway.

    Where a route carries both a §20.3 UMA challenger and a §28
    ``resource_metadata_url``, the UMA challenge wins: it is per-route
    opt-in and carries a live ticket for the exact authority just refused,
    where §28.5 rule 5's is the generic "ask for this scope" hint. The body
    is the unchanged §11.2.5 shape either way — ``insufficient_scope``
    appears only in the header, never in the body.
    """
    detail = {
        "error": "authorization_denied",
        "message": f"caller lacks permission for action {action!r}",
    }

    if challenger is not None:
        try:
            # §20.2: the UMA scope is the AXIAM *action*, which is what makes
            # the ticket ask for exactly the authority this check just
            # refused — and what keeps a deny rule vetoing the resulting RPT
            # the same way it vetoed the check.
            ticket = await challenger.client.uma_request_ticket(
                challenger.pat,
                [RequestedPermission(resource_id=resource_id, resource_scopes=[action])],
            )
        except Exception:  # noqa: BLE001 - see UmaChallenger's "failure is not escalation"
            # Deliberately broad and deliberately silent: any failure to mint
            # leaves the denial exactly as it was. Not logged either, because
            # a Protection API failure message can echo a credential and
            # §11.2.8 keeps those out of this path.
            ticket = None
        if ticket is not None:
            return HTTPException(
                status_code=_AUTHZ_DENIED_STATUS,
                detail=detail,
                # Additive: the body above is the unchanged §11.2.5 shape.
                headers={
                    "WWW-Authenticate": uma_challenge_header(
                        challenger.realm, challenger.as_uri, ticket
                    )
                },
            )

    mcp_challenge = challenge_for_403(challenges, reason_code)
    if mcp_challenge is not None:
        return HTTPException(
            status_code=_AUTHZ_DENIED_STATUS,
            detail=detail,
            headers={"WWW-Authenticate": mcp_challenge},
        )
    return HTTPException(status_code=_AUTHZ_DENIED_STATUS, detail=detail)


def require_role(
    verifier: JwksVerifier, configured_tenant: str, *roles: str
) -> Callable[[Request], Awaitable[AxiamUser]]:
    """Factory returning a ``Depends(...)``-compatible async dependency that
    requires the authenticated identity's verified ``roles`` to contain at
    least one of ``roles`` (CONTRACT.md §11).

    **Reads the token's** ``roles`` **claim only, and fails closed when it is
    absent** (contract 1.68, N15, D-1): the OAuth ``scope`` claim is never
    mapped onto roles — it names what the *client* asked for, not what the user
    holds. AXIAM emits ``roles`` (the names of the subject's global roles in
    the tenant) only when the client requested, and is allowed, the ``roles``
    scope, so the application must request that scope for this guard to admit
    anyone. To check granted OAuth scopes use :func:`require_scope`.

    A **local** check only — reads the claims already verified by
    :func:`_authenticate`; it never calls the AXIAM server. Cheaper but
    coarser than :func:`require_access`, and documented (§11.2.9) as NOT a
    substitute for the authoritative, resource-level check: role names are
    tenant-defined and callers should still gate any resource-specific
    action behind :func:`require_access`.

    Usage::

        @app.delete("/admin/reset")
        async def reset(user: AxiamUser = Depends(require_role(verifier, "acme", "admin"))):
            ...

    CONTRACT.md §28.5: this guard's own 401 carries the same challenge every
    other 401 does; a role failure (403) is not a scope failure, so it never
    carries one (§28.5 rule 5).
    """
    challenges = verifier.mcp_challenges("require_role")

    async def _dependency(request: Request) -> AxiamUser:
        """The actual ``Depends(...)``-injected coroutine — authenticate,
        then check the verified identity's roles locally (see
        :func:`require_role`'s docstring)."""
        user = await _authenticate(request, verifier, configured_tenant, challenges)
        if user.permissions is not None or not any(role in user.roles for role in roles):
            raise HTTPException(
                status_code=_AUTHZ_DENIED_STATUS,
                detail={
                    "error": "authorization_denied",
                    "message": "caller lacks a required role",
                },
            )
        return user

    return _dependency


def require_scope(
    verifier: JwksVerifier, configured_tenant: str, *scopes: str
) -> Callable[[Request], Awaitable[AxiamUser]]:
    """Factory returning a ``Depends(...)``-compatible async dependency that
    requires the verified token's granted ``scope`` to contain at least one of
    ``scopes`` (CONTRACT.md §11.2 rule 11, contract 1.68).

    The counterpart of :func:`require_role` for OAuth scopes: a **local** check
    on the already-verified ``scope`` claim, never a server call. A scope is
    what the *client* was granted, not something the user holds, so it
    authorizes the client's access to an API and nothing about the user's own
    roles.

    Usage::

        @app.get("/reports")
        async def reports(
            user: AxiamUser = Depends(require_scope(verifier, "acme", "reports:read")),
        ):
            ...
    """
    challenges = verifier.mcp_challenges("require_scope")

    async def _dependency(request: Request) -> AxiamUser:
        """Authenticate, then check the verified token's scopes locally."""
        user = await _authenticate(request, verifier, configured_tenant, challenges)
        if user.permissions is not None or not any(scope in user.scopes for scope in scopes):
            raise HTTPException(
                status_code=_AUTHZ_DENIED_STATUS,
                detail={
                    "error": "authorization_denied",
                    "message": "caller lacks a required scope",
                },
            )
        return user

    return _dependency


def serve_protected_resource_metadata(
    app: FastAPI | APIRouter,
    metadata: ProtectedResourceMetadata,
    verifier: JwksVerifier | None = None,
) -> ProtectedResourceMetadata:
    """``serve_protected_resource_metadata(app, metadata)`` (CONTRACT.md
    §28.3) — register the one ``GET`` route that serves the RFC 9728
    protected-resource metadata document, on the FastAPI application or
    router given, and return the same ``metadata`` value so a guard's
    ``resource_metadata_url`` can be fed from it.

    **The path is derived, not chosen, and exactly one route is
    registered.** The root form is not also registered for a resource that
    has a path: a deployment fronting two resources would then have two
    helpers competing for the same root path and registration order would
    decide the loser. A deployment fronting several resources calls this
    once per resource, and the derived paths cannot collide because each
    comes from its own resource.

    The response is ``200`` with ``Content-Type: application/json``, the
    document as its body, ``Cache-Control: public, max-age=3600`` and
    ``Access-Control-Allow-Origin: *`` — the last because an MCP client
    running in a browser cannot read the document without it, and it is
    safe precisely because the response is identical for every caller
    (§28.3 rule 4). It carries no ``Access-Control-Allow-Credentials``,
    which would be asking a browser to attach the caller's cookies to a
    request that has no use for them.

    **This module is a dependency-only integration (D-09) with no
    ASGI-middleware variant** (see the module docstring), so unlike the
    TypeScript/Express/Fastify and Django ports, there is no global guard
    for this route to be exempted from: the route this function registers
    carries no ``Depends(...)`` at all, so it answers without a credential
    by construction — §28.3 rule 2 is satisfied structurally rather than by
    an explicit path exemption.

    Args:
        app: A ``FastAPI`` application or an ``APIRouter``. Register on the
            application root: a router mounted under a prefix would serve
            the document at a path the derived URL does not name.
        metadata: The value :func:`~axiam_sdk.protected_resource_metadata`
            returned.
        verifier: Optionally, the :class:`JwksVerifier` guards on this
            application are built from. Passing it applies CONTRACT.md
            §28.5 rule 3: ``verifier.resource_metadata_url`` must equal
            ``metadata.metadata_url`` and ``verifier.expected_audience``
            must equal ``metadata.document.resource``, or this call raises
            — the document would otherwise announce one identifier while
            the guard checked ``aud`` against another, so every token the
            flow produced would be refused. Omit it where the verifier is
            configured in another process; nothing can be cross-checked
            there, and ``metadata.metadata_url`` is how both sides are
            configured from one constant instead.

    Returns:
        ``metadata``, unchanged — returned for symmetry with
        :func:`~axiam_sdk.protected_resource_metadata` and so the route
        registration reads as one expression when the caller does not need
        the value again.

    Raises:
        ValidationError: when ``verifier`` is given and either of §28.5
            rule 3's two comparisons fails.
    """
    if verifier is not None:
        if verifier.resource_metadata_url != metadata.metadata_url:
            raise ValidationError(
                "serve_protected_resource_metadata",
                400,
                f"resource_metadata_url: is {verifier.resource_metadata_url!r} but this "
                f"document is published at {metadata.metadata_url!r} — the challenge would "
                "point at a document that is not this resource server's (CONTRACT.md §28)",
                [
                    FieldError(
                        field="resource_metadata_url",
                        message="does not equal the document's metadata_url",
                    )
                ],
            )
        if set(verifier.expected_audiences) != {metadata.document.resource}:
            raise ValidationError(
                "serve_protected_resource_metadata",
                400,
                f"expected_audience: is {verifier.expected_audiences!r} but this document "
                f"announces {metadata.document.resource!r} — the document would announce one "
                "identifier while the guard checked aud against another, so every token the "
                "flow produced would be refused (CONTRACT.md §28)",
                [
                    FieldError(
                        field="expected_audience",
                        message="does not equal the document's resource",
                    )
                ],
            )

    # §28.3 rule 4: the response is identical for every caller, so there is
    # nothing per-request to build.
    body = metadata.document.to_dict()

    @app.get(metadata.metadata_path, include_in_schema=False)
    async def _protected_resource_metadata_route() -> JSONResponse:
        """The unauthenticated route serving the document (§28.3 rules 1-4)."""
        return JSONResponse(
            body,
            headers={
                "Cache-Control": "public, max-age=3600",
                "Access-Control-Allow-Origin": "*",
            },
        )

    return metadata


#: §12 login-glue HTTP status mapping (port-brief-addendum item 19,
#: CONTRACT.md §12) — framework-handler behavior, not contract-specified.
_OIDC_INVALID_REQUEST_STATUS = 400
_OIDC_AUTH_FAILED_STATUS = 401
_OIDC_UNAVAILABLE_STATUS = 503
_OIDC_SERVER_ERROR_STATUS = 500
_OIDC_NO_TENANT_MESSAGE = "sign-in is not configured: set tenant_id to the tenant UUID"

_LOGGER = logging.getLogger("axiam_sdk")


def _error_response(status_code: int, detail: dict[str, str]) -> JSONResponse:
    """An error response in the shape ``HTTPException(status_code, detail)``
    produces (``{"detail": ...}``), returned rather than raised so the caller
    can still attach the binding-cookie clearing."""
    return JSONResponse({"detail": detail}, status_code=status_code)


def _set_binding_cookie(
    response: Response, spec: BindingCookieSpec, value: str, max_age: int
) -> None:
    """Set (or, with an empty ``value`` and ``max_age=0``, clear) the binding
    cookie: ``HttpOnly``, ``SameSite=Lax``, ``Path=/``, no ``Domain``, and
    ``Secure`` unless the plain-HTTP loopback fallback name is in use."""
    response.set_cookie(
        spec.name,
        value,
        max_age=max_age,
        path="/",
        secure=spec.secure,
        httponly=True,
        samesite="lax",
    )


def _oidc_unavailable_detail(message: str) -> dict[str, str]:
    """Standardized 503 ``{"error": "oidc_unavailable", ...}`` body
    (port-brief-addendum item 19)."""
    return {"error": "oidc_unavailable", "message": message}


def _oidc_auth_failed_detail(message: str) -> dict[str, str]:
    """Standardized 401 ``{"error": "authentication_failed", ...}`` body
    (port-brief-addendum item 19)."""
    return {"error": "authentication_failed", "message": message}


def oidc_login_router(
    client: AsyncAxiamClient,
    *,
    redirect_uri: str,
    store: OidcStateStore | None = None,
    scope: str | list[str] | None = None,
    tenant_id: str | None = None,
    login_path: str = "/login",
    callback_path: str = "/callback",
    success_redirect: str | None = None,
    on_success: Callable[[OidcTokenSet, OidcStateEntry], Awaitable[None]] | None = None,
    on_success_request: Callable[[OidcTokenSet, OidcStateEntry, Request], Awaitable[None]]
    | None = None,
    allow_return_to: Callable[[str], bool] | None = None,
) -> APIRouter:
    """Build a two-route "Login with AXIAM" :class:`~fastapi.APIRouter`
    (CONTRACT.md §12): ``GET {login_path}`` starts the authorization-code +
    PKCE flow and redirects the browser to AXIAM's authorization endpoint;
    ``GET {callback_path}`` completes it.

    Delegates entirely to the shared §12 core already on ``client``
    (``oidc_discover``/``oidc_begin``/``oidc_exchange``, CONTRACT.md §12.3
    rule 1's stateless-by-default operations) and to the existing session
    cookie machinery in ``_session.py`` — this factory adds no token
    handling of its own beyond parking the ``state``/``nonce``/
    ``code_verifier`` triple in ``store`` between the two requests (the
    SDK itself is stateless; a redirect flow's two HTTP requests need
    somewhere to keep that triple, since only ``state`` survives the round
    trip through the IdP).

    Args:
        client: The :class:`~axiam_sdk.AsyncAxiamClient` driving the flow —
            already configured with ``client_id``/``client_secret``.
        redirect_uri: The relying party's own callback URL — must be the
            public URL of ``callback_path`` and is replayed verbatim on the
            token exchange.
        store: Where in-flight login state is parked. Defaults to a fresh
            :class:`~axiam_sdk.MemoryOidcStateStore` (single-process only —
            supply a shared store for a multi-instance deployment).
        scope: Requested scope; ``openid`` is added automatically when
            absent (§12.1 rule 4).
        tenant_id: Tenant UUID for the token endpoint's required
            ``tenant_id`` query parameter (CONTRACT.md §12.3 rule 4).
            When omitted: the client's configured ``tenant_slug`` when that is a
            UUID, else the tenant an earlier ``login()`` resolved. With none of
            these, both routes answer 500 naming this setting, before the user
            is sent to sign in (CONTRACT.md §12.8 rule 5).
        login_path: The login-redirect route path, relative to the router.
        callback_path: The callback route path, relative to the router.
        success_redirect: Where to send the browser after a successful
            login. Falls back to the ``return_to`` query parameter captured
            at login time **when it is a same-origin relative path** (see
            ``allow_return_to``), then to a JSON summary.
        on_success: Called with the validated token set and the consumed
            state entry once the exchange succeeds — the hook where an
            application establishes its OWN session (sign a cookie, write a
            session row, ...). The SDK deliberately does not do this: what a
            session means is the application's decision.
        on_success_request: As ``on_success``, with the Starlette ``Request``
            that completed the sign-in as a third argument, so the application
            creates its session on that request without reaching for ambient
            context (CONTRACT.md §12.8 rule 2; ``on_success`` keeps its
            two-argument signature). When both are given, ``on_success`` runs
            first. Either runs only after the browser binding and the §12.4
            checks have both succeeded.
        allow_return_to: Optional predicate that may **widen** the
            ``return_to`` rule (CONTRACT.md §12.8 rule 3) — e.g. an allowlist
            of the application's other origins. Consulted, when the entry is
            stored and again before redirecting, only for a value the default
            rule (a single leading ``/``; no ``//`` or ``/\\`` prefix; no
            backslash or control character) refuses; a predicate that raises
            accepts nothing. There is no default predicate.

    **Browser binding (CONTRACT.md §12.8 rule 1, contract 1.68).** The login
    route sets a ``__Host-axiam_oidc_bind`` cookie (``HttpOnly; Secure;
    SameSite=Lax; Path=/``; ``axiam_oidc_bind`` without ``Secure`` on an
    ``http://localhost`` ``redirect_uri``) and the callback completes only for
    the browser that presents it; every callback response clears it. The
    ``OidcStateStore`` you supply MUST persist ``OidcStateEntry.binding_digest``.

    Returns:
        An :class:`~fastapi.APIRouter` with the two routes, ready to
        ``app.include_router(...)``.
    """
    state_store: OidcStateStore = store if store is not None else MemoryOidcStateStore()
    cookie_spec = binding_cookie_spec(redirect_uri)
    router = APIRouter()

    def _no_tenant() -> JSONResponse:
        """§12.8 rule 5: fail before the sign-in, naming the setting to fill in."""
        _LOGGER.error("axiam_sdk: %s", _OIDC_NO_TENANT_MESSAGE)
        return _error_response(
            _OIDC_SERVER_ERROR_STATUS,
            {"error": "server_error", "message": _OIDC_NO_TENANT_MESSAGE},
        )

    @router.get(login_path, response_model=None)
    async def login(return_to: str | None = None) -> Response:
        """Step 1 — build the authorization request, park its state, and
        redirect the browser (CONTRACT.md §12.1 ``oidc_begin``)."""
        if client._callback_tenant_id(tenant_id) is None:
            return _no_tenant()
        try:
            configuration = await client.oidc_discover()
            request = await client.oidc_begin(
                configuration=configuration, redirect_uri=redirect_uri, scope=scope
            )
        except (AuthError, NetworkError, httpx.HTTPError) as exc:
            # A login route that cannot reach AXIAM must fail closed with
            # 503 rather than redirect the browser somewhere half-built.
            # `httpx.HTTPError` covers a raw transport failure (connection
            # refused, timeout, DNS, TLS) that this SDK's transport layer
            # does not itself wrap into `NetworkError`.
            raise HTTPException(
                status_code=_OIDC_UNAVAILABLE_STATUS,
                detail=_oidc_unavailable_detail("could not start the OIDC login flow"),
            ) from exc

        # A new binding for every login; a cookie this request presents is never reused.
        binding_value, digest = new_binding()
        state_store.save(
            OidcStateEntry(
                state=request.state,
                nonce=request.nonce,
                code_verifier=request.code_verifier,
                redirect_uri=redirect_uri,
                return_to=resolve_return_to(return_to, allow_return_to),
                binding_digest=digest,
            )
        )
        response = RedirectResponse(url=request.url, status_code=302)
        _set_binding_cookie(response, cookie_spec, binding_value, BINDING_COOKIE_MAX_AGE_SECONDS)
        return response

    @router.get(callback_path)
    async def callback(
        request: Request,
        state: str | None = None,
        code: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> Response:
        """Step 2 — validate the callback, consume the stored state, check
        the browser binding, exchange the code, and respond (CONTRACT.md
        §12.1 ``oidc_exchange``, §12.8).

        Failure mapping (port-brief-addendum item 19): IdP returned
        ``error=...`` -> 401; ``state``/``code`` missing -> 400; ``state``
        unknown/expired/already-used, or no matching binding cookie -> the
        same uniform 401; any §12.4 ID-token failure or ``OAuthProtocolError``
        -> 401; a transport failure -> 503; an unexpected failure (the state
        store is down, an ``on_success*`` hook raised) -> a generic 500 with no
        detail. Every response clears the binding cookie, so the error bodies
        are returned (in ``HTTPException``'s ``{"detail": ...}`` shape) rather
        than raised: **an application ``exception_handler`` therefore does not
        see these errors** (CONTRACT.md §12.8 rule 1 (d) puts the cookie clear
        first).
        """
        try:
            response = await _complete(request, state, code, error, error_description)
        except Exception as exc:  # noqa: BLE001 -- see below: the cookie is cleared on EVERY outcome
            # §12.8 rule 1 (d): the state is already consumed by now, and the browser's binding
            # cookie must not outlive it. An exception that left this function would reach
            # Starlette's error handling with no way to attach a header, so an unexpected
            # failure (the state store is down, ``on_success`` raised, a bug) is answered here
            # with a generic 500 that clears the cookie. Only the exception's type is logged,
            # never its message. This is the documented deviation from propagating to the
            # application's exception handlers (README, "Login glue").
            _LOGGER.error(
                "axiam_sdk: the OIDC login callback failed unexpectedly (%s)",
                type(exc).__qualname__,
            )
            response = _error_response(
                _OIDC_SERVER_ERROR_STATUS,
                {"error": "server_error", "message": "the login callback failed"},
            )
        _set_binding_cookie(response, cookie_spec, "", 0)
        return response

    async def _complete(
        request: Request,
        state: str | None,
        code: str | None,
        error: str | None,
        error_description: str | None,
    ) -> Response:
        """The callback proper; :func:`callback` clears the binding cookie on
        whatever this returns."""
        if error:
            # Both are query parameters anyone can write into a link: logged, not echoed.
            _LOGGER.info(
                "axiam_sdk: the sign-in was refused at authorization (%r %r)",
                error,
                error_description,
            )
            return _error_response(
                _OIDC_AUTH_FAILED_STATUS, _oidc_auth_failed_detail(public_failure(error))
            )
        if not state or not code:
            return _error_response(
                _OIDC_INVALID_REQUEST_STATUS,
                {
                    "error": "invalid_request",
                    "message": "callback is missing the state or code query parameter",
                },
            )

        # Single-use consume (§12.3 rule 1): a replayed callback finds nothing.
        # ALWAYS before the binding comparison (§12.8 rule 1 (c)): the state is
        # spent whatever happens next, so a refused callback cannot be retried.
        entry = state_store.consume(state)
        if entry is None or not binding_matches(
            entry.binding_digest, request.cookies.get(cookie_spec.name)
        ):
            # One answer for "unknown state" and "wrong browser", so the
            # refusal does not say which check failed. No token request, no
            # success callback.
            return _error_response(
                _OIDC_AUTH_FAILED_STATUS,
                _oidc_auth_failed_detail("unknown, expired, or already-used login state"),
            )

        exchange_tenant = client._callback_tenant_id(tenant_id)
        if exchange_tenant is None:
            return _no_tenant()

        try:
            tokens = await client.oidc_exchange(
                code=code,
                code_verifier=entry.code_verifier,
                redirect_uri=entry.redirect_uri,
                nonce=entry.nonce,
                tenant_id=exchange_tenant,
            )
        except (NetworkError, httpx.HTTPError):
            return _error_response(
                _OIDC_UNAVAILABLE_STATUS,
                _oidc_unavailable_detail("the AXIAM token endpoint is unreachable"),
            )
        except AuthError as exc:
            # AuthError (including OAuthProtocolError and every §12.4 reason
            # code): a login that cannot be proven is a failed login.
            _LOGGER.info("axiam_sdk: the code exchange failed (%r)", exc.message)
            return _error_response(
                _OIDC_AUTH_FAILED_STATUS,
                _oidc_auth_failed_detail(public_failure(getattr(exc, "error", None))),
            )

        if on_success is not None:
            await on_success(tokens, entry)
        if on_success_request is not None:
            await on_success_request(tokens, entry, request)

        # Checked again here (§12.8 rule 3): the store may be the integrator's
        # and the entry older glue's.
        destination = success_redirect or resolve_return_to(entry.return_to, allow_return_to)
        if destination:
            # Decision 7: the adapter writes the percent-encoded form, itself, at this point --
            # not left to RedirectResponse, whose quoting keeps a stray ``%`` and encodes ``^``
            # and ``|``.
            return Response(
                status_code=302, headers={"location": encode_redirect_location(destination)}
            )

        body: dict[str, object] = {"authenticated": True, "expires_in": tokens.expires_in}
        if tokens.id_claims is not None:
            body["sub"] = tokens.id_claims.sub
        return JSONResponse(body)

    return router


__all__ = [
    "AsyncAxiamClient",
    "AxiamUser",
    "JwksVerifier",
    "oidc_login_router",
    "require_access",
    "require_authenticated_user",
    "require_role",
    "require_scope",
    "serve_protected_resource_metadata",
]
