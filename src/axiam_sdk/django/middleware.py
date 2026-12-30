"""Django middleware attaching ``request.axiam_user`` (D-10, CONTRACT.md §10).

Primary target sync-WSGI, but declares Django's ``sync_capable``/
``async_capable`` flags (and marks itself a coroutine function via
``asgiref.sync.markcoroutinefunction`` when wrapping an async
``get_response``) so it also works under ASGI without Django forcing an
unnecessary sync<->async adaptation shim.

This module is imported ONLY as ``axiam_sdk.django.middleware`` (never from
the top-level ``axiam_sdk/__init__.py``), so pure-REST/gRPC/AMQP consumers
of ``axiam-sdk`` are never forced to install ``django``.

Security-critical invariant — the CONTRACT.md §10.1 minimum local-verification
set: this middleware turns a token into an identity without asking the server,
so it MUST apply every §10.1 rule, and it does so through the single
:meth:`~axiam_sdk._jwks.JwksVerifier.verify_access_token` entry point —
EdDSA-pinned signature before key lookup, **required** numeric ``exp``, ``nbf``
when present, **required** ``tenant_id`` asserted against the configured
tenant, and ``iss``/``aud`` when configured with an expected value, all under
a bounded, named clock skew. The signature-only primitive
(``verify_signature_only_unchecked``) is deliberately never called here.

Security-critical invariant — cross-tenant token replay defense (T-19-19,
§10.1 rule 4): the AXIAM JWKS is organization-wide, not tenant-scoped, so a
token that is signature-valid may still belong to a *different* tenant.
``tenant_id`` is required and asserted against ``AXIAM_TENANT_SLUG`` before
any claim is trusted further — mirrors ``the Go SDK's middleware/nethttp.go``
lines 78-95.

Security-critical invariant — expiry (T-19-20, §10.1 rule 2): ``exp`` is
REQUIRED. A token carrying no ``exp`` at all is a permanent credential and is
rejected, not treated as "no expiry constraint" (the SEC-080 defect); so is a
non-numeric ``exp``.

Security-critical invariant — no token leakage (T-19-21): no raw token
value is ever included in any response body.

CSRF (cookie double-submit, CONTRACT.md §3): a request authenticated via
the ``axiam_access`` COOKIE is not CSRF-immune the way a ``Authorization:
Bearer`` header request is — a cross-site attacker cannot set arbitrary
request headers, but a same-site cookie is attached to cross-site requests
automatically by the browser. For any cookie-sourced credential on a
state-changing method (anything other than GET/HEAD/OPTIONS), ``_authenticate``
additionally requires the ``X-CSRF-Token`` request header to be present and
equal (constant-time) to the ``axiam_csrf`` cookie value, rejecting with
403 on mismatch/absence. This mirrors, locally, the same double-submit
check the AXIAM server performs on its own endpoints (§3) — see also
``the Java SDK's .../AxiamAuthenticationFilter.java`` for the same pattern
applied to the Spring integration.
"""

from __future__ import annotations

import hmac
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

from axiam_sdk._claims import roles_from_claims, rpt_permissions_from_claims, scopes_from_claims
from axiam_sdk._jwks import DEFAULT_CLOCK_SKEW_SECONDS, JwksVerifier
from axiam_sdk._mcp import McpGuardChallenges, challenge_for_401, is_metadata_document_request
from axiam_sdk._models import RptPermission
from axiam_sdk.management._errors import ValidationError

_LOGGER = logging.getLogger("axiam_sdk")

#: Standardized 401 JSON error body shape (CONTRACT.md §10), no raw token
#: value ever included — mirrors nethttp.go's errorBody{Error, Message}.
_AUTH_FAILED_STATUS = 401

#: CSRF double-submit failures surface as 403 (CONTRACT.md §3), mirroring
#: the AXIAM server's own AuthorizationDenied -> "authorization_denied" (403)
#: mapping (crates/axiam-api-rest/src/error.rs) rather than 401.
_CSRF_FAILED_STATUS = 403

_CSRF_COOKIE_NAME = "axiam_csrf"
_CSRF_HEADER_NAME = "X-CSRF-Token"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class AxiamUser:
    """The authenticated identity attached to ``request.axiam_user``.

    Deliberately a separate definition from ``axiam_sdk.fastapi.AxiamUser``
    (same shape: ``user_id``, ``tenant_id``, ``roles``) rather than a shared
    import — the django and fastapi integration modules MUST stay mutually
    independent optional extras (importing one must never pull in the
    other's framework dependency).
    """

    user_id: str
    tenant_id: str
    roles: list[str] = field(default_factory=list)
    #: The token's granted ``scope`` values (contract 1.68, N15) — what the
    #: *client* asked for, never mapped onto ``roles``; checked by
    #: ``require_scope``.
    scopes: list[str] = field(default_factory=list)
    #: ``True`` when the token carried a ``roles`` claim (possibly ``[]``: "no roles"),
    #: ``False`` when it carried none — "ask for the ``roles`` scope" (§11.2 rule 11 (b)).
    roles_claim_present: bool = False
    #: ``None`` for an ordinary token. For a UMA permission token (RPT, admitted only under
    #: ``AXIAM_ACCEPT_PERMISSION_TOKENS``) its unexpired entries, possibly none: reaching a view
    #: then proves only that the token is genuine, so look at this list.
    permissions: tuple[RptPermission, ...] | None = None


@dataclass(frozen=True)
class _Credential:
    """A verified-candidate token plus whether it was sourced from the
    ``axiam_access`` cookie (as opposed to the ``Authorization`` header) —
    needed to decide whether the CSRF double-submit check applies."""

    value: str
    from_cookie: bool


def _extract_token(request: HttpRequest) -> _Credential | None:
    """Extract the bearer token from ``Authorization: Bearer <token>``,
    falling back to the ``axiam_access`` session cookie.

    Ported 1:1 from ``the Go SDK's middleware/nethttp.go``'s ``extractToken``
    (lines 109-125): Bearer header first, cookie fallback second — this
    exact ordering is a Shared Pattern (19-PATTERNS.md) also used by the
    FastAPI dependency.
    """
    header: str = request.headers.get("Authorization", "")
    if header:
        scheme, _, credentials = header.strip().partition(" ")
        if scheme.lower() == "bearer" and credentials.strip():
            return _Credential(str(credentials.strip()), from_cookie=False)
        return None

    cookie: str | None = request.COOKIES.get("axiam_access")
    if cookie:
        return _Credential(cookie, from_cookie=True)
    return None


def _is_csrf_valid(request: HttpRequest) -> bool:
    """Cookie double-submit check (CONTRACT.md §3): the ``X-CSRF-Token``
    request header must be present and equal, constant-time, to the
    ``axiam_csrf`` cookie value.

    Only consulted for cookie-sourced credentials on state-changing methods
    (see ``_authenticate``) — a Bearer-header request is CSRF-immune by
    construction, since a cross-site attacker cannot set arbitrary request
    headers.
    """
    header = request.headers.get(_CSRF_HEADER_NAME, "")
    cookie = request.COOKIES.get(_CSRF_COOKIE_NAME, "")
    if not header or not cookie:
        return False
    # Encoded bytes: ``compare_digest`` on two ``str`` raises TypeError for a
    # non-ASCII character, which would turn a refusal into a 500.
    return hmac.compare_digest(header.encode(), cookie.encode())


class _MalformedClaims(Exception):
    """Raised by :func:`_build_user` when a signature-valid token carries a
    malformed claim shape (e.g. ``scope: null``, missing ``sub``), so the
    caller can degrade it to a standardized 401 rather than an unhandled 500
    (WR-02, CONTRACT.md §10)."""


def _build_user(claims: dict[str, Any], leeway: float = 0.0) -> AxiamUser:
    """Build the :class:`AxiamUser` attached to ``request.axiam_user`` from
    verified token claims.

    Args:
        claims: The decoded, signature-verified access token claims.
        leeway: The verifier's clock skew, applied to each RPT entry's ``exp``.

    Returns:
        An ``AxiamUser`` with ``user_id`` from ``sub``, ``tenant_id`` from
        ``tenant_id``, ``roles`` from the ``roles`` claim only (empty when it
        is absent, ``null`` or malformed) and ``scopes`` split from the
        space-delimited ``scope`` claim (contract 1.68, N15).

    Raises:
        _MalformedClaims: if ``sub`` or ``tenant_id`` is missing, so the
            caller can degrade to a standardized 401 instead of an
            unhandled 500 (WR-02).
    """
    # Contract 1.68 (N15, D-1): ``roles`` is the ``roles`` claim and nothing
    # else; the ``scope`` claim is exposed separately as ``scopes``. Both
    # degrade to an empty list for an absent, ``null`` or malformed claim
    # (WR-02: never a 500), so ``require_role`` fails closed.
    claimed_roles = roles_from_claims(claims)
    roles = claimed_roles or []
    scopes = scopes_from_claims(claims)
    subject = claims.get("sub")
    tenant_id = claims.get("tenant_id")
    if not subject or not tenant_id:
        raise _MalformedClaims("access token is missing sub/tenant_id")
    return AxiamUser(
        user_id=subject,
        tenant_id=tenant_id,
        roles=roles,
        scopes=scopes,
        roles_claim_present=claimed_roles is not None,
        permissions=rpt_permissions_from_claims(claims, now=time.time(), leeway=leeway),
    )


def _error_response(
    message: str,
    challenges: McpGuardChallenges | None = None,
    *,
    credential_presented: bool = False,
) -> JsonResponse:
    """Standardized 401 ``{"error": "authentication_failed", "message":
    ...}`` JSON body (CONTRACT.md §10) — ``message`` must never contain a
    raw token value (T-19-21).

    ``challenges`` is CONTRACT.md §28.5's precomputed challenge set (``None``
    when ``resource_metadata_url`` is unset on the middleware's verifier);
    when given, the response also carries the ``WWW-Authenticate`` header
    §28.5 rule 4 requires on every 401 — ``credential_presented`` selects
    between the ``invalid_token`` vector and the no-``error`` vector §28.4
    fixes for "no authentication information at all".
    """
    response = JsonResponse(
        {"error": "authentication_failed", "message": message}, status=_AUTH_FAILED_STATUS
    )
    if challenges is not None:
        response["WWW-Authenticate"] = challenge_for_401(challenges, credential_presented)
    return response


def _csrf_error_response(message: str) -> JsonResponse:
    """Standardized 403 JSON error body for CSRF double-submit failures
    (CONTRACT.md §3) — mirrors the AXIAM server's own AuthorizationDenied ->
    ``"authorization_denied"`` (403) error-code mapping
    (crates/axiam-api-rest/src/error.rs), same body shape as
    :func:`_error_response`."""
    return JsonResponse(
        {"error": "authorization_denied", "message": message}, status=_CSRF_FAILED_STATUS
    )


class AxiamAuthMiddleware:
    """Django middleware verifying AXIAM access tokens locally and attaching
    ``request.axiam_user`` on success (D-10).

    Register in ``settings.py``::

        MIDDLEWARE = [..., "axiam_sdk.django.middleware.AxiamAuthMiddleware"]

    The verifier and configured tenant are resolved from Django settings at
    construction time:
      - ``AXIAM_JWKS_BASE_URL`` — the AXIAM server base URL (passed to
        :class:`~axiam_sdk._jwks.JwksVerifier`).
      - ``AXIAM_TENANT_SLUG`` — the configured tenant this deployment serves;
        enforced against every token's ``tenant_id`` claim (T-19-19).
      - ``AXIAM_EXPECTED_ISSUER`` — *optional*, unset by default. When set,
        every token's ``iss`` claim must equal it (CONTRACT.md §10.1 rule 5,
        conditional: no configuration means no check). Never defaulted to a
        guessed issuer.
      - ``AXIAM_EXPECTED_AUDIENCE`` — a string or a list: every token's ``aud``
        claim must contain one of the values (§10.1 rule 6). **Required unless**
        ``AXIAM_ACCEPT_ANY_TENANT_AUDIENCE`` is set: with neither, or with a
        blank value, the middleware raises ``ValidationError`` when Django loads
        it. A user-facing resource server sets ``"axiam:user"``, one serving
        machines ``"axiam:m2m"``.
      - ``AXIAM_ACCEPT_ANY_TENANT_AUDIENCE`` — ``False`` by default. ``True``
        admits a token of this tenant whatever it was issued for; every other
        rule still applies. Cannot be combined with an expected audience or
        ``AXIAM_RESOURCE_METADATA_URL``.
      - ``AXIAM_ACCEPT_PERMISSION_TOKENS`` — ``False`` by default. ``True`` is
        for a UMA resource server: a permission token (RPT) is admitted and
        ``request.axiam_user.permissions`` lists what it names (§10.1 rule 14).
      - ``AXIAM_CLOCK_SKEW_SECONDS`` — *optional*, defaults to the
        RECOMMENDED :data:`~axiam_sdk._jwks.DEFAULT_CLOCK_SKEW_SECONDS`
        (60 s) and bounded by
        :data:`~axiam_sdk._jwks.MAX_CLOCK_SKEW_SECONDS` (§10.1 rule 7).
      - ``AXIAM_CUSTOM_CA`` — *optional*, unset by default. A private CA (bundle
        path, CA directory, inline PEM or a strict ``ssl.SSLContext``) trusted for the JWKS
        fetch, as the REST client's ``custom_ca`` (CONTRACT.md §6); server verification stays on.
      - ``AXIAM_RESOURCE_METADATA_URL`` — *optional*, unset by default
        (CONTRACT.md §28.5). Setting it is what turns §28 on: every 401 this
        middleware emits then carries a ``WWW-Authenticate`` challenge, and
        a ``GET``/``HEAD`` of the derived metadata path is exempted from
        authentication (§28.3 rule 2) — register the document itself with
        :func:`axiam_sdk.django.mcp.serve_protected_resource_metadata`.
        REQUIRES ``AXIAM_EXPECTED_AUDIENCE`` to also be set; with
        ``AXIAM_RESOURCE_METADATA_URL`` unset, this middleware behaves
        byte-for-byte as it did before §28 existed.

    Declares ``sync_capable``/``async_capable`` per Django's "Marking
    middleware as async-capable" contract, so it runs correctly whether
    ``get_response`` is the sync WSGI chain (primary target) or an async
    ASGI chain.
    """

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Any) -> None:
        """Construct the middleware for Django's standard one-arg
        middleware-factory protocol.

        Args:
            get_response: The next callable in the middleware chain (sync or
                coroutine function); marked as a coroutine function itself
                via ``markcoroutinefunction`` when ``get_response`` is async,
                per Django's async-capable middleware contract.

        Raises:
            ValueError: if ``settings.AXIAM_JWKS_BASE_URL`` or
                ``settings.AXIAM_TENANT_SLUG`` is not configured, or if
                ``settings.AXIAM_CLOCK_SKEW_SECONDS`` is outside the bound
                CONTRACT.md §10.1 rule 7 places on it.
            ValidationError: if the audience settings do not satisfy CONTRACT.md §10.1
                "Rule 6 at start-up".
        """
        self.get_response = get_response
        if iscoroutinefunction(self.get_response):
            markcoroutinefunction(self)

        base_url = getattr(settings, "AXIAM_JWKS_BASE_URL", None)
        if not base_url:
            raise ValueError(
                "AxiamAuthMiddleware requires settings.AXIAM_JWKS_BASE_URL to be configured"
            )
        self._configured_tenant = getattr(settings, "AXIAM_TENANT_SLUG", None)
        if not self._configured_tenant:
            raise ValueError(
                "AxiamAuthMiddleware requires settings.AXIAM_TENANT_SLUG to be configured"
            )
        # CONTRACT.md §10.1 rules 5-7: the issuer is optional; an audience or the opt-out is
        # required (`mcp_challenges` below refuses to start without). Neither is ever given a
        # guessed default. The skew is bounded by JwksVerifier itself.
        self._verifier = JwksVerifier(
            base_url,
            expected_issuer=getattr(settings, "AXIAM_EXPECTED_ISSUER", None),
            expected_audience=getattr(settings, "AXIAM_EXPECTED_AUDIENCE", None),
            accept_any_tenant_audience=getattr(settings, "AXIAM_ACCEPT_ANY_TENANT_AUDIENCE", False),
            accept_permission_tokens=getattr(settings, "AXIAM_ACCEPT_PERMISSION_TOKENS", False),
            clock_skew_seconds=getattr(
                settings, "AXIAM_CLOCK_SKEW_SECONDS", DEFAULT_CLOCK_SKEW_SECONDS
            ),
            # CONTRACT.md §28.5 — validated here, at middleware-construction
            # time (JwksVerifier's own constructor refuses a
            # resource_metadata_url with no expected_audience), and
            # precomputed once below rather than per request.
            resource_metadata_url=getattr(settings, "AXIAM_RESOURCE_METADATA_URL", None),
            # CONTRACT.md §6: a private CA for the JWKS fetch, as the REST client's custom_ca.
            custom_ca=getattr(settings, "AXIAM_CUSTOM_CA", None),
        )
        self._mcp_challenges = self._verifier.mcp_challenges("AxiamAuthMiddleware")

    def __call__(self, request: HttpRequest) -> Any:
        """Dispatch to the sync or async call path depending on whether the
        wrapped ``get_response`` is a coroutine function — Django invokes
        this same ``__call__`` regardless of chain type."""
        if iscoroutinefunction(self.get_response):
            return self.__acall__(request)
        return self._sync_call(request)

    def _sync_call(self, request: HttpRequest) -> HttpResponse:
        """Synchronous request path: authenticate, then either short-circuit
        with the auth/CSRF error response or forward to ``get_response``."""
        error = self._authenticate(request)
        if error is not None:
            return error
        return self.get_response(request)

    async def __acall__(self, request: HttpRequest) -> HttpResponse:
        """Async twin of :meth:`_sync_call`, awaiting ``get_response``."""
        # ``_authenticate`` may wait on a JWKS fetch: a worker thread keeps the event loop free.
        error = await sync_to_async(self._authenticate, thread_sensitive=False)(request)
        if error is not None:
            return error
        return await self.get_response(request)

    def _authenticate(self, request: HttpRequest) -> JsonResponse | None:
        """Run the full authentication + CSRF pipeline for one request.

        Extracts the credential (Bearer header, else ``axiam_access``
        cookie); for a cookie-sourced credential on a state-changing method,
        enforces the CSRF double-submit check (§3) first. Then applies the
        COMPLETE CONTRACT.md §10.1 minimum local-verification set via
        :meth:`~axiam_sdk._jwks.JwksVerifier.verify_access_token` — signature
        (EdDSA-pinned before key lookup), required numeric ``exp``, ``nbf``
        when present, required ``tenant_id`` matched against the configured
        tenant (T-19-19/T-19-20), ``iss``/``aud`` when configured, and rule 9
        (contract 1.51): a token carrying ``cnf`` is refused here, since this
        entry point has no transport evidence to accept a bound one with —
        before attaching ``request.axiam_user``.

        Returns:
            ``None`` on success (``request.axiam_user`` has been set, or the
            request is CONTRACT.md §28.3's exempted metadata-document GET/HEAD),
            or a standardized 401/403 :class:`~django.http.JsonResponse` on
            any failure — never propagating the raw token value (T-19-21).
        """
        # CONTRACT.md §28.3 rule 2: the metadata document MUST answer without
        # a credential, and this middleware guards every request globally —
        # so the exemption is here, explicit, and derived from the one path
        # AXIAM_RESOURCE_METADATA_URL names. A no-op (returns False) when §28
        # is not configured.
        if is_metadata_document_request(self._mcp_challenges, request.method, request.path):
            return None

        credential = _extract_token(request)
        if not credential:
            # §28.4: no credential is not a bad credential, so the challenge
            # names no error code (RFC 6750 §3).
            return _error_response(
                "missing authentication credentials",
                self._mcp_challenges,
                credential_presented=False,
            )

        if credential.from_cookie and request.method.upper() not in _SAFE_METHODS:
            if not _is_csrf_valid(request):
                return _csrf_error_response("CSRF validation failed")

        token = credential.value

        try:
            # CONTRACT.md §10.1: a single call applying every rule. Any rule
            # violation — including a token with no ``exp`` at all, which the
            # previous ``exp``-if-present check accepted (SEC-080) — degrades
            # to the standardized 401 below, never a 500 and never a silent
            # accept.
            claims = self._verifier.verify_access_token(
                token, expected_tenant_id=self._configured_tenant
            )
        except ValidationError as exc:
            # A verifier reconfigured after Django loaded the middleware: the server's fault,
            # not the caller's. The detail is for the operator.
            _LOGGER.error("axiam_sdk: the guard is misconfigured (%s)", exc)
            return JsonResponse(
                {"error": "internal_error", "message": "the server is misconfigured"},
                status=500,
            )
        except Exception as exc:
            # For the operator: the type and reason code only, never the token or a message.
            _LOGGER.info(
                "axiam_sdk: a token was refused (%s %s)",
                type(exc).__name__,
                getattr(exc, "reason", None) or "",
            )
            # §28.4: a credential was presented and rejected. Expired, wrong
            # tenant, wrong audience, bad signature — all `invalid_token`,
            # indistinguishably.
            return _error_response(
                "invalid or expired token", self._mcp_challenges, credential_presented=True
            )

        # WR-02: a malformed-but-signed claim shape (e.g. scope: null) must
        # degrade to the standardized 401, never an unhandled 500.
        try:
            request.axiam_user = _build_user(claims, self._verifier._clock_skew_seconds)
        except _MalformedClaims:
            return _error_response(
                "invalid or expired token", self._mcp_challenges, credential_presented=True
            )
        return None


__all__ = ["AxiamAuthMiddleware"]
