"""Django view decorators layering CONTRACT.md §11 declarative authorization
on top of ``request.axiam_user`` (D-10 continuation).

:func:`require_auth`, :func:`require_access`, and :func:`require_role` are an
*additive* per-view authorization layer built strictly on top of
:class:`~axiam_sdk.django.middleware.AxiamAuthMiddleware` — they read
``request.axiam_user`` (set by that middleware on a successfully verified
request) and never perform their own token extraction/verification, so the
§10 verification path (JWKS, tenant check, §3 CSRF) is never duplicated or
bypassed. If ``request.axiam_user`` is absent — the middleware is not
installed, or the request failed authentication and the middleware already
short-circuited before reaching this view — every decorator here responds
401 ``authentication_failed`` with a message hinting that the middleware may
not be installed.

This module is imported ONLY as ``axiam_sdk.django.decorators`` (never from
the top-level ``axiam_sdk/__init__.py``), so pure-REST/gRPC/AMQP consumers of
``axiam-sdk`` are never forced to install ``django`` (mirrors
``axiam_sdk.django.middleware``'s own import discipline).

Security-critical invariant — subject propagation (CONTRACT.md §11.2.2):
:func:`require_access` calls the sync :class:`~axiam_sdk.AxiamClient`'s
``check_access(...)`` with ``subject_id`` set to the *authenticated
request's* ``user_id`` — never this client's own (often service-account)
identity. Omitting ``subject_id`` would check the service account's own
permissions instead of the end user's.

Security-critical invariant — no token leakage: no raw token value is ever
included in any response body here (``request.axiam_user`` carries no token
material — see :class:`~axiam_sdk.django.middleware.AxiamUser` — and
``check_access`` failures are mapped to static messages only).

Async views (CONTRACT.md §11, decision recorded in the SDK auth-helpers
plan §6): the authorization pipeline itself (reading ``request.axiam_user``,
resolving the resource, calling the sync ``AxiamClient``) is always run
synchronously — mirroring how ``AxiamAuthMiddleware._authenticate`` is
itself fully sync regardless of dispatch mode — and only the call *into* the
wrapped view is conditionally awaited, via
``asgiref.sync.iscoroutinefunction``, when the view itself is a coroutine
function.
"""

from __future__ import annotations

import functools
import uuid
from collections.abc import Callable
from typing import Any, TypeVar

from asgiref.sync import iscoroutinefunction
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

from axiam_sdk._claims import rpt_covers
from axiam_sdk._client import AxiamClient
from axiam_sdk._errors import AuthError, AuthzError, NetworkError
from axiam_sdk._jwks import expected_audiences
from axiam_sdk._mcp import (
    McpGuardChallenges,
    challenge_for_401,
    challenge_for_403,
    mcp_guard_challenges,
)
from axiam_sdk._models import RequestedPermission
from axiam_sdk._oidc import UmaChallenger, uma_challenge_header
from axiam_sdk.django.middleware import AxiamUser, _extract_token

#: Standardized 401 JSON error body shape (CONTRACT.md §10/§11) — mirrors
#: ``axiam_sdk.django.middleware``'s own ``_error_response`` shape.
_AUTH_FAILED_STATUS = 401

#: §11.2.5 error mapping for the declarative authorization helpers.
_AUTHZ_DENIED_STATUS = 403
_INVALID_REQUEST_STATUS = 400
_AUTHZ_UNAVAILABLE_STATUS = 503

_View = TypeVar("_View", bound=Callable[..., Any])


def _settings_mcp_challenges(operation: str, scope: str | None = None) -> McpGuardChallenges | None:
    """CONTRACT.md §28.5 — this module's decorators have no verifier object
    of their own (they read only ``request.axiam_user``, already verified by
    :class:`~axiam_sdk.django.middleware.AxiamAuthMiddleware`), so they build
    their §28 challenges straight from the same two Django settings the
    middleware itself reads: ``AXIAM_RESOURCE_METADATA_URL`` and
    ``AXIAM_EXPECTED_AUDIENCE``. ``None`` when §28 is not configured, which
    is how it stays byte-for-byte off."""
    return mcp_guard_challenges(
        expected_audiences(getattr(settings, "AXIAM_EXPECTED_AUDIENCE", None)),
        getattr(settings, "AXIAM_RESOURCE_METADATA_URL", None),
        operation,
        scope,
    )


def _missing_middleware_response(
    request: HttpRequest, challenges: McpGuardChallenges | None
) -> JsonResponse:
    """Standardized 401 JSON response for a view guarded by one of this
    module's decorators when ``request.axiam_user`` is absent — either
    :class:`~axiam_sdk.django.middleware.AxiamAuthMiddleware` is not
    installed, or the request never passed its authentication check.

    CONTRACT.md §28.5 rule 4: every 401 this module's decorators emit
    carries the ``WWW-Authenticate`` challenge, when configured — this is
    "§11's require_auth/authentication_failed 401" rule 4 names. Re-extracts
    credential presence from ``request`` independently of whatever the
    middleware already decided, exactly as the middleware's own 401 does.
    """
    response = JsonResponse(
        {
            "error": "authentication_failed",
            "message": (
                "request.axiam_user is not set — is "
                "axiam_sdk.django.middleware.AxiamAuthMiddleware installed?"
            ),
        },
        status=_AUTH_FAILED_STATUS,
    )
    if challenges is not None:
        credential_presented = _extract_token(request) is not None
        response["WWW-Authenticate"] = challenge_for_401(challenges, credential_presented)
    return response


def _authenticated_user(request: HttpRequest) -> AxiamUser | None:
    """Read ``request.axiam_user`` (set by ``AxiamAuthMiddleware``) without
    raising — ``None`` when absent, so callers can degrade to
    :func:`_missing_middleware_response` (CONTRACT.md §11.2.1: never a
    separate/duplicated authentication path)."""
    user = getattr(request, "axiam_user", None)
    return user if isinstance(user, AxiamUser) else None


def _wrap(view: _View, guard: Callable[..., HttpResponse | None]) -> _View:
    """Wrap ``view`` so ``guard(request, *args, **kwargs)`` runs first; a
    non-``None`` return short-circuits with that response, otherwise the
    original ``view`` is called (awaited when ``view`` is a coroutine
    function, per this module's async-view dispatch decision, see module
    docstring)."""
    if iscoroutinefunction(view):

        @functools.wraps(view)
        async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            """Async dispatch path: run the (sync) guard, then await the
            wrapped coroutine view if it passed."""
            error = guard(request, *args, **kwargs)
            if error is not None:
                return error
            return await view(request, *args, **kwargs)

        return async_wrapper  # type: ignore[return-value]

    @functools.wraps(view)
    def sync_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
        """Sync dispatch path: run the guard, then call the wrapped view if
        it passed."""
        error = guard(request, *args, **kwargs)
        if error is not None:
            return error
        return view(request, *args, **kwargs)

    return sync_wrapper  # type: ignore[return-value]


def require_auth(view: _View) -> _View:
    """View decorator requiring an authenticated AXIAM identity
    (CONTRACT.md §11) — pure sugar over
    :class:`~axiam_sdk.django.middleware.AxiamAuthMiddleware` for call sites
    that want the requirement spelled out per-view. Responds 401
    ``authentication_failed`` when ``request.axiam_user`` is absent.

    Usage::

        @require_auth
        def my_view(request):
            user = request.axiam_user
            ...
    """

    challenges = _settings_mcp_challenges("require_auth")

    def _guard(request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse | None:
        """Return the standardized 401 response when unauthenticated, else
        ``None`` to let the view proceed."""
        if _authenticated_user(request) is None:
            return _missing_middleware_response(request, challenges)
        return None

    return _wrap(view, _guard)


def _denied(
    action: str,
    resource_id: str,
    challenger: UmaChallenger | None,
    challenges: McpGuardChallenges | None,
    reason_code: str | None,
) -> JsonResponse:
    """Build the 403, minting a §20.3 challenge when one was configured,
    else falling back to a CONTRACT.md §28.5 rule 5 challenge when this
    denial is a scope-named ``no_grant``.

    Only ever reached on a path that has already decided to refuse, so
    minting cannot change the outcome — at worst it fails and the caller
    gets the plain 403 they would have got anyway.

    Where both a §20.3 UMA challenger and §28 are configured, the UMA
    challenge wins: it is per-view opt-in and carries a live ticket for the
    exact authority just refused, where §28.5 rule 5's is the generic "ask
    for this scope" hint. The body is the unchanged §11.2.5 shape either
    way — ``insufficient_scope`` appears only in the header, never in the
    body.
    """
    response = JsonResponse(
        {
            "error": "authorization_denied",
            "message": f"caller lacks permission for action {action!r}",
        },
        status=_AUTHZ_DENIED_STATUS,
    )

    if challenger is not None:
        try:
            # §20.2: the UMA scope is the AXIAM *action*, which is what makes
            # the ticket ask for exactly the authority this check just
            # refused — and what keeps a deny rule vetoing the resulting RPT
            # the same way it vetoed the check.
            ticket = challenger.client.uma_request_ticket(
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
            # Additive: the body above is the unchanged §11.2.5 shape.
            response["WWW-Authenticate"] = uma_challenge_header(
                challenger.realm, challenger.as_uri, ticket
            )
            return response

    mcp_challenge = challenge_for_403(challenges, reason_code)
    if mcp_challenge is not None:
        response["WWW-Authenticate"] = mcp_challenge
    return response


def require_access(
    client: AxiamClient,
    action: str,
    *,
    resource_param: str = "pk",
    scope: str | None = None,
    uma_challenge: UmaChallenger | None = None,
) -> Callable[[_View], _View]:
    """View decorator factory requiring an AXIAM authorization check for
    ``action`` on a resource resolved from the view's keyword arguments
    (CONTRACT.md §11).

    Usage::

        @require_access(client, "documents:read", resource_param="doc_id")
        def get_document(request, doc_id):
            ...

    ``resource_param`` (default ``"pk"``, Django's own singular-object
    convention) names the view kwarg — typically a captured URL path
    converter, e.g. ``path("documents/<uuid:doc_id>/", ...)`` — carrying the
    resource UUID (CONTRACT.md §11.2.3). A missing or unparseable value is a
    programming error surfaced as 400 ``invalid_request`` — never a silent
    allow, never a nil/empty-UUID fallback.

    The check is made with ``subject_id`` set to the *authenticated
    request's* ``user_id`` (CONTRACT.md §11.2.2) — never this ``client``'s
    own (often service-account) identity. Denied (``allowed=False`` or an
    ``AuthzError`` from the server, e.g. the client lacks
    ``authz:check_as``) responds 403 ``authorization_denied``. A transport
    failure (``AuthError``/``NetworkError`` — the SDK could not obtain a
    decision at all) **fails closed** with 503 ``authz_unavailable``
    (CONTRACT.md §11.2.5) — never allow, never retry beyond the client's own
    bounded refresh. No decision caching (§11.2.6): every request performs a
    fresh ``check_access`` call.

    Pass ``uma_challenge`` (a :class:`~axiam_sdk.UmaChallenger` holding the
    **sync** client) and a denial also carries ``WWW-Authenticate: UMA`` with a
    freshly minted ticket for the action just refused (§20.3) — so a UMA-aware
    client learns where to obtain authority instead of only being told no. The
    403 body is unchanged, so a client that does not speak UMA sees exactly what
    it saw before. It is opt-in, and minting failures do not escalate the
    denial; see :class:`~axiam_sdk.UmaChallenger` for why both matter.
    """

    # CONTRACT.md §28.5 rule 5: built here, from this decorator's own
    # `scope` argument, so a scope outside RFC 6750's syntax fails at
    # decoration time rather than on the first denial.
    challenges = _settings_mcp_challenges("require_access", scope)

    def decorator(view: _View) -> _View:
        """Bind ``action``/``resource_param``/``scope`` to a guard wrapping
        ``view`` (see :func:`require_access`'s docstring for the pipeline)."""

        def _guard(request: HttpRequest, *_args: Any, **kwargs: Any) -> HttpResponse | None:
            """Authenticate, resolve + validate the resource id, then
            perform the authorization check — returns a JSON error response
            on any failure, or ``None`` to let the view proceed."""
            user = _authenticated_user(request)
            if user is None:
                return _missing_middleware_response(request, challenges)

            raw = kwargs.get(resource_param)
            try:
                uuid.UUID(str(raw))
            except (ValueError, AttributeError, TypeError):
                return JsonResponse(
                    {
                        "error": "invalid_request",
                        "message": f"missing or invalid resource id for {resource_param!r}",
                    },
                    status=_INVALID_REQUEST_STATUS,
                )
            resource_id = str(raw)

            # §11.2 rule 13: with nobody to ask about, refuse without a call (an empty
            # `subject_id` must never reach the server).
            if not user.user_id:
                return _denied(action, resource_id, None, challenges, None)

            # §11.2 rule 12: an RPT reaches no further than its own permissions, and is not
            # even checked outside them.
            if user.permissions is not None and not rpt_covers(
                user.permissions, action, resource_id
            ):
                return _denied(action, resource_id, uma_challenge, challenges, None)

            try:
                result = client.check_access(
                    action, resource_id, scope=scope, subject_id=user.user_id
                )
            except AuthzError:
                # A transport-produced denial carries no `reason_code` —
                # never eligible for the §28.5 rule 5 challenge.
                return _denied(action, resource_id, uma_challenge, challenges, None)
            except (AuthError, NetworkError):
                # §11.2.5: fail closed — a transport failure while calling
                # the authz endpoint is "couldn't decide", never a silent
                # allow.
                return JsonResponse(
                    {
                        "error": "authz_unavailable",
                        "message": "authorization service unavailable",
                    },
                    status=_AUTHZ_UNAVAILABLE_STATUS,
                )

            if not result.allowed:
                return _denied(action, resource_id, uma_challenge, challenges, result.reason_code)
            return None

        return _wrap(view, _guard)

    return decorator


def require_role(*roles: str) -> Callable[[_View], _View]:
    """View decorator factory requiring the authenticated identity's
    verified ``roles`` to contain at least one of ``roles`` (CONTRACT.md
    §11).

    **Reads the token's** ``roles`` **claim only, and fails closed when it is
    absent** (contract 1.68, N15, D-1): the OAuth ``scope`` claim is never
    mapped onto roles — it names what the *client* asked for, not what the user
    holds. AXIAM emits ``roles`` only when the client requested, and is
    allowed, the ``roles`` scope, so the application must request that scope
    for this guard to admit anyone. To check granted OAuth scopes use
    :func:`require_scope`.

    A **local** check only — reads ``request.axiam_user.roles`` already
    attached by the middleware; it never calls the AXIAM server. Cheaper but
    coarser than :func:`require_access`, and documented (§11.2.9) as NOT a
    substitute for the authoritative, resource-level check: role names are
    tenant-defined and callers should still gate any resource-specific
    action behind :func:`require_access`.

    Usage::

        @require_role("admin", "auditor")
        def reset_view(request):
            ...

    CONTRACT.md §28.5: this decorator's own 401 carries the same challenge
    every other 401 does; a role failure (403) is not a scope failure, so it
    never carries one (§28.5 rule 5).
    """

    challenges = _settings_mcp_challenges("require_role")

    def decorator(view: _View) -> _View:
        """Bind ``roles`` to a guard wrapping ``view`` (see
        :func:`require_role`'s docstring for the pipeline)."""

        def _guard(request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse | None:
            """Return a 403/401 JSON response on failure, else ``None`` to
            let the view proceed."""
            user = _authenticated_user(request)
            if user is None:
                return _missing_middleware_response(request, challenges)
            if user.permissions is not None or not any(role in user.roles for role in roles):
                return JsonResponse(
                    {
                        "error": "authorization_denied",
                        "message": "caller lacks a required role",
                    },
                    status=_AUTHZ_DENIED_STATUS,
                )
            return None

        return _wrap(view, _guard)

    return decorator


def require_scope(*scopes: str) -> Callable[[_View], _View]:
    """View decorator factory requiring the verified token's granted ``scope``
    to contain at least one of ``scopes`` (CONTRACT.md §11.2 rule 11, contract
    1.68).

    The counterpart of :func:`require_role` for OAuth scopes: a **local** check
    on ``request.axiam_user.scopes`` already attached by the middleware. A
    scope is what the *client* was granted, not something the user holds.

    Usage::

        @require_scope("reports:read")
        def reports_view(request):
            ...
    """

    challenges = _settings_mcp_challenges("require_scope")

    def decorator(view: _View) -> _View:
        """Bind ``scopes`` to a guard wrapping ``view``."""

        def _guard(request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse | None:
            """Return a 403/401 JSON response on failure, else ``None`` to
            let the view proceed."""
            user = _authenticated_user(request)
            if user is None:
                return _missing_middleware_response(request, challenges)
            if user.permissions is not None or not any(scope in user.scopes for scope in scopes):
                return JsonResponse(
                    {
                        "error": "authorization_denied",
                        "message": "caller lacks a required scope",
                    },
                    status=_AUTHZ_DENIED_STATUS,
                )
            return None

        return _wrap(view, _guard)

    return decorator


__all__ = ["require_access", "require_auth", "require_role", "require_scope"]
