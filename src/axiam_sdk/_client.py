"""Sync AxiamClient — the AXIAM SDK's sync REST surface (D-01/D-19, SC#1).

``AxiamClient`` exposes sync ``login``/``verify_mfa``/``refresh``/``logout``/
``check_access``/``can``/``batch_check`` methods only. The async twins live on
the dedicated :class:`~axiam_sdk.AsyncAxiamClient` (see ``_async_client.py``,
SDK-Q08) — NOT as ``async_*`` methods on this class. Both classes share the
``_AxiamClientBase`` construction/body-building/response-parsing logic defined
below (one ``_Session``: cookie jar, CSRF state, tenant/org context, refresh
guard); only the transport (sync vs. async httpx client) and the single-flight
refresh-guard call differ. Mirrors ``the Go SDK's client.go`` + ``the Go SDK's login.go``
+ ``the Go SDK's authz.go``, adapted to Python's sync+async duality.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import functools
import inspect
import json
import logging
import ssl
import time
from collections.abc import Callable, Generator, Sequence
from typing import TYPE_CHECKING, Any, TypeVar, cast

import httpx
from pydantic import SecretStr

from axiam_sdk import _send_mark
from axiam_sdk._account import MfaEnrollment, PasswordResetContext, _AccountMixin
from axiam_sdk._authz_limits import require_within_limits
from axiam_sdk._ciba import (
    CIBA_SLOW_DOWN_INCREMENT_SECONDS,
    DEFAULT_CIBA_INTERVAL_SECONDS,
    CibaClock,
    CibaDelivery,
    CibaInitiateResponse,
    CibaRequestSigner,
    SystemCibaClock,
    ciba_poll_error,
    initiate_form,
    initiate_members,
    initiate_response,
    local_expiry,
    mark_terminal,
    poll_form,
    poll_step,
)
from axiam_sdk._decision_memo import DecisionMemo, memo_key
from axiam_sdk._decode import decode, reads_answer
from axiam_sdk._errors import (
    AuthError,
    AuthzError,
    NetworkError,
    error_from_http_status,
    error_from_oauth2_response,
    network_error_from_transport,
)
from axiam_sdk._federation_links import (
    FederationLinkResult,
    LinkProof,
    MyProviderLinks,
    ProviderLinkOffer,
    ProviderLinkStart,
    ProviderLinkStepUp,
    _FederationLinksMixin,
    callback_members,
)
from axiam_sdk._models import (
    AccessCheck,
    AccessResult,
    AuthorizationRequest,
    BatchCheckResult,
    DeviceAuthorization,
    DeviceToken,
    ExchangedToken,
    FederationProviderList,
    IntrospectionResult,
    LoginResult,
    OidcConfiguration,
    OidcTokenSet,
    PushedAuthorizationRequest,
    RequestedPermission,
    RequestingPartyToken,
    ResourceSet,
    SsoCompleteResult,
    SsoStartResult,
    VerifiedLogoutToken,
)
from axiam_sdk._oidc import (
    _UUID_RE,
    DISCOVERY_PATH,
    SSO_CALLBACK_PATH,
    SSO_HANDOFF_PATH,
    SSO_OAUTH2_CALLBACK_PATH,
    SSO_OAUTH2_START_PATH,
    SSO_PROVIDERS_PATH,
    SSO_START_PATH,
    PollSchedule,
    _expose_secret,
    _OidcMixin,
    _refresh_flight_key,
)
from axiam_sdk._pq_tls import (
    PostQuantumKexAvailability,
    grpc_offers_hybrid,
    offers_hybrid_first,
)
from axiam_sdk._registration import (
    ClientRegistration,
    check_registration_uri,
    decode_registration,
    registration_error,
    registration_request,
)
from axiam_sdk._retry import retry_sync, status_is_retryable
from axiam_sdk._second_factor import SecondFactorProof, proof_members
from axiam_sdk._session import _Detached, _Session
from axiam_sdk._telemetry import TelemetryDispatcher, TelemetryHook
from axiam_sdk._webauthn import (
    WebauthnChallenge,
    WebauthnCredential,
    WebauthnLoginResult,
    WebauthnWorkspace,
    _WebauthnMixin,
)
from axiam_sdk.management.ops import ManagementNamespaces

if TYPE_CHECKING:  # pragma: no cover - typing only
    # Imported for types only. At runtime `_opaque` is imported inside the two
    # methods that use it, so an installation without `libaxiam_opaque_ffi`
    # neither pays for the ctypes machinery nor fails at import.
    from axiam_sdk._opaque import LoginExchange, OpaqueLoginStart

LOGIN_PATH = "/api/v1/auth/login"
OPAQUE_REGISTER_START_PATH = "/api/v1/auth/opaque/register/start"
OPAQUE_LOGIN_START_PATH = "/api/v1/auth/opaque/login/start"
OPAQUE_LOGIN_FINISH_PATH = "/api/v1/auth/opaque/login/finish"
MFA_VERIFY_PATH = "/api/v1/auth/mfa/verify"
REFRESH_PATH = "/api/v1/auth/refresh"
LOGOUT_PATH = "/api/v1/auth/logout"
DEVICE_AUTH_PATH = "/api/v1/auth/device"
CHECK_PATH = "/api/v1/authz/check"
BATCH_CHECK_PATH = "/api/v1/authz/check/batch"

ACCESS_COOKIE = "axiam_access"
#: Request extension recording the credential epoch a request was sent under (§9 rule 8).
EPOCH_EXTENSION = _send_mark.EPOCH_EXTENSION
#: Request extension recording the access token that was current when it was sent (§9 rule 6(d)).
TOKEN_EXTENSION = "axiam_access_token"
REFRESH_COOKIE = "axiam_refresh"

#: The header an organization-level principal names its acting tenant in —
#: CONTRACT.md §5.2 rule 1 (contract 1.51). Distinct from ``X-Tenant-ID``
#: (§5 rule 2), which the server does not read as an acting-tenant switch.
ACTING_TENANT_HEADER = "X-Axiam-Tenant"


def _validate_acting_tenant(tenant_id: str) -> str:
    """CONTRACT.md §5.2 rule 1: refuse a non-UUID acting tenant client-side,
    with **no** wire call.

    The server parses ``X-Axiam-Tenant`` as a UUID and silently ignores a
    value that does not parse — the request then acts on the caller's own
    tenant and succeeds, reporting success about the wrong tenant. This is
    the same client-side refusal §27.4 rule 2 uses for a non-UUID path
    identifier, applied to the header instead.

    Raises:
        NetworkError: if ``tenant_id`` is not a UUID.
    """
    if not _UUID_RE.match(tenant_id):
        raise NetworkError(
            f"acting_tenant: {tenant_id!r} is not a UUID. The server silently ignores an "
            f"X-Axiam-Tenant value that does not parse and answers for the caller's own "
            f"tenant instead, reporting success about the wrong tenant — so this is refused "
            f"client-side, with no wire call (CONTRACT.md §5.2 rule 1)."
        )
    return tenant_id


@dataclasses.dataclass(frozen=True)
class _PrincipalScope:
    """What the last completed login reported about the principal's reach —
    CONTRACT.md §5.2 and §5.2.3. Held only to gate
    :meth:`_AxiamClientBase.acting_tenant`; not part of the public API.
    """

    organization_level: bool
    reachable_tenant_ids: tuple[str, ...] | None


def _principal_scope(user: dict[str, Any]) -> dict[str, Any]:
    """The CONTRACT.md §5.2.2/§5.2.3 scope fields, read off a login response.

    Kept beside the mapper rather than inline because the fallback is the whole
    point and is easy to lose in a constructor call: §5.2.2 rule 1 says an
    absent ``principal_tenant_id`` means *equal to the acting tenant*, not
    unknown. A server older than contract 1.34 omits it and cannot switch the
    acting tenant either, so reading ``tenant_id`` there is not a guess — it is
    the only value the field could have had.
    """
    tenant_id = user.get("tenant_id")
    reachable = user.get("reachable_tenant_ids")
    return {
        "principal_tenant_id": user.get("principal_tenant_id") or tenant_id,
        "principal_tenant_slug": user.get("principal_tenant_slug"),
        "org_id": user.get("org_id"),
        # A tuple, and `None` rather than `()` when absent: an empty collection
        # would read as "reaches nothing", which is the opposite of what an
        # omitted field means here (§5.2.3 — absent is unrestricted).
        "reachable_tenant_ids": tuple(reachable) if reachable else None,
    }


def _decode_unverified_claims(token: str) -> dict[str, Any]:
    """Base64url-decode a JWT's payload segment WITHOUT verifying its
    signature — signature verification is the JWKS/middleware concern
    (``_jwks.py``, ``fastapi``/``django`` integrations), not this
    org_id/tenant_id-resolution helper. Mirrors Go's
    ``decodeUnverifiedClaims``."""
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError(f"malformed access token: expected 3 segments, got {len(parts)}")
    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload + padding)
        claims: Any = json.loads(decoded)
    except (ValueError, json.JSONDecodeError):
        # SDK-10: never interpolate the decoder's exception into the message —
        # a ValueError/JSONDecodeError can echo back the decoded payload
        # segment (non-secret but sensitive claims) into logs/exceptions. Keep
        # the message static and content-free.
        raise AuthError("failed to decode access token claims") from None
    # IN-02: json.loads succeeds for any valid JSON, including arrays/scalars.
    # The function's own signature promises a dict; every caller does
    # ``.get(...)`` on the result, which would raise AttributeError on a
    # non-object payload. Validate the shape here so a malformed token
    # surfaces a clean AuthError, mirroring the isinstance(..., dict) checks
    # already in _jwks.py and amqp/_hmac.py.
    if not isinstance(claims, dict):
        raise AuthError("access token payload is not a JSON object")
    return claims


_Method = TypeVar("_Method", bound=Callable[..., Any])


def changes_credentials(method: _Method) -> _Method:
    """Mark an operation that signs in: the session takes its answer in one step, and not at all
    after a logout or close (CONTRACT.md §9 rule 10)."""
    if inspect.iscoroutinefunction(method):

        @functools.wraps(method)
        async def run_async(self: Any, *args: Any, **kwargs: Any) -> Any:
            """``method`` as one sign-in of the session."""
            with self._session.signing_in():
                return await method(self, *args, **kwargs)

        return cast(_Method, run_async)

    @functools.wraps(method)
    def run(self: Any, *args: Any, **kwargs: Any) -> Any:
        """``method`` as one sign-in of the session."""
        with self._session.signing_in():
            return method(self, *args, **kwargs)

    return cast(_Method, run)


class _AxiamClientBase(_OidcMixin, _WebauthnMixin, _AccountMixin, _FederationLinksMixin):
    """Shared construction + body-building/response-parsing logic for both
    :class:`AxiamClient` (sync) and :class:`~axiam_sdk._async_client.AsyncAxiamClient`
    (async, SDK-Q08). Not part of the public API (leading underscore) — holds
    no transport-specific (sync vs. async httpx client) code itself; each
    concrete subclass supplies its own ``login``/``verify_mfa``/``refresh``/
    ``logout``/``check_access``/``can``/``batch_check`` using the helpers here.

    Also mixes in :class:`~axiam_sdk._oidc._OidcMixin` (CONTRACT.md §12):
    the shared, transport-agnostic half of the nine OIDC/SSO relying-party
    operations (``oidc_discover``, ``oidc_begin``, ``oidc_exchange``,
    ``oidc_refresh``, ``login_client_credentials``, ``introspect``,
    ``revoke``, ``sso_start``, ``sso_complete``) — see ``_oidc.py``.
    """

    def __init__(
        self,
        *,
        base_url: str,
        tenant_slug: str,
        org_slug: str | None = None,
        org_id: str | None = None,
        custom_ca: str | bytes | ssl.SSLContext | None = None,
        client_cert: str | bytes | None = None,
        client_key: str | bytes | None = None,
        timeout: httpx.Timeout | None = None,
        logger: logging.Logger | None = None,
        client_id: str | None = None,
        client_secret: str | SecretStr | None = None,
        oidc_discovery_ttl_seconds: float | None = None,
        oidc_clock_skew_sec: float | None = None,
        retry_enabled: bool = True,
        decision_memo_ttl_ms: float = 0.0,
        telemetry_hook: TelemetryHook | None = None,
        acting_tenant: str | None = None,
    ) -> None:
        """Construct the shared client state (CONTRACT.md §5/§6/§6.1/§7/§12).

        ``tenant_slug`` is required — AXIAM is multi-tenant with no default
        tenant; omitting it is an ``AuthError`` at construction time, never a
        silent fallback (§5). ``org_slug``/``org_id`` are mutually exclusive
        and optional here — the real org UUID is usually only known after a
        successful login/refresh resolves it from the access token's
        ``org_id`` claim (Pitfall 3, see :meth:`resolved_org_id`). ``custom_ca``
        is the sole *server*-trust override permitted by §6 — a PEM-encoded CA
        bundle (file path, CA directory, or inline PEM as ``str`` or ``bytes``), or an
        ``ssl.SSLContext`` with
        ``verify_mode=CERT_REQUIRED``, ``check_hostname=True`` and
        ``minimum_version=TLSv1_3`` (§6.3); never a boolean, and any
        other value is a ``ValueError``.

        ``client_cert``/``client_key`` opt this client into **mutual TLS**
        (CONTRACT.md §6.1): a PEM certificate chain plus its PEM private key
        (each ``str`` or ``bytes``), presented for client authentication on
        the REST transport. They must be supplied together. Presenting a
        client certificate never relaxes server verification (§6.1 rule 2),
        and the private key is secret — it is loaded straight into the TLS
        stack, never logged, stored as a public attribute, or exposed via a
        getter (§6.1 rule 3 / §7). ``timeout`` overrides the default httpx
        connect/read timeouts. ``logger`` is injectable (D-15); a silent
        :func:`_null_logger` is used when omitted.

        ``client_id``/``client_secret`` configure this client as an OIDC
        relying party (CONTRACT.md §12): ``client_id`` is required by every
        §12 operation except ``oidc_discover`` (T1 reference judgment call
        #21 — it comes from client configuration, never a per-call
        argument), and ``client_secret`` (accepted wrapped or bare) opts
        into confidential-client behavior, required by ``introspect``,
        ``revoke``, and ``login_client_credentials`` (§12.1 note 4). Both
        are optional here so a pure REST/gRPC/AMQP consumer that never uses
        §12 is not forced to supply them — omitting them only becomes an
        error if an OIDC operation that needs one is actually called.
        ``oidc_discovery_ttl_seconds``/``oidc_clock_skew_sec`` override the
        §12.3 rule 6 discovery-cache TTL (floored at 5 minutes) and the
        §12.4 rule 5 ID-token clock skew (capped at 60s) respectively.

        ``acting_tenant`` is the construction-time form of CONTRACT.md §5.2
        rule 1 (contract 1.51): the tenant UUID an **organization-level**
        principal acts on, sent as ``X-Axiam-Tenant`` on every ``/api/v1``
        request this client makes. Nothing is checked here — construction
        precedes the login that would reveal whether the principal really is
        organization-level, and a service account never receives a login
        result at all — so a malformed value is still refused client-side
        (a non-UUID string), but the organization-level/``reachable_tenant_ids``
        gate is what :meth:`AxiamClient.acting_tenant`/
        :meth:`~axiam_sdk.AsyncAxiamClient.acting_tenant` apply once a login
        result is held. See that method for what the header does and does
        not reach (not ``X-Tenant-ID``, not a ``{tenant_id}`` path, not
        gRPC).

        Raises:
            AuthError: if ``tenant_slug`` is empty, or if both ``org_slug``
                and ``org_id`` are supplied.
            NetworkError: if ``acting_tenant`` is supplied and is not a UUID.
            ValueError: if exactly one of ``client_cert``/``client_key`` is
                supplied, or if the supplied client identity is not valid PEM.
        """
        if not tenant_slug or not tenant_slug.strip():
            # Blank, not just absent (§5.2.1 rule 2). Nothing can carry an empty
            # slug, so ``tenant_slug: ""`` on the wire resolves nothing — and on
            # ``/auth/opaque/login/start`` it fails on the workspace *before* the
            # tenant's OPAQUE mode is read, so the ``404`` that means "OPAQUE is
            # not offered here" never arrives and this SDK has no fallback to
            # take. Sign-in then fails even against a tenant with OPAQUE
            # disabled, answered as "invalid credentials", which sends a user off
            # to reset a password that works.
            raise AuthError(
                "tenant_slug is required and must not be blank — AXIAM is multi-tenant and "
                "there is no default tenant; to sign in an organization-level principal, name "
                'the organization\'s reserved tenant, whose slug is "organization" '
                "(CONTRACT.md §5, §5.2.1)"
            )
        if org_slug and org_id:
            raise AuthError("org_slug and org_id are mutually exclusive — supply at most one")

        self._org_slug = org_slug
        self._org_id = org_id

        self._logger = logger or _null_logger()
        # §16.1 disable switch. There is deliberately no knob for the attempt
        # cap, base delay or delay cap: §16.1 forbids raising them, and eleven
        # SDKs agreeing on one table is the point.
        self._retry_enabled = retry_enabled
        # §17.1 rule 1 — off unless the caller asked for it.
        self._decision_memo = DecisionMemo(decision_memo_ttl_ms)
        self._telemetry = TelemetryDispatcher(telemetry_hook)
        # §19.2 rule 6: a clamped setting is reported, not swallowed. Emitted
        # once, here, because construction is the only moment an operator can
        # act on it.
        self._decision_memo.report_clamp(decision_memo_ttl_ms, self._telemetry)
        # §18 shutdown flag, read on every operation.
        self._closed = False
        # CONTRACT.md §5.2.2 — the tenant the signed-in principal's record
        # *lives* in, as reported by the login response. Distinct from the
        # tenant being acted on, which is the session's; the two diverge for an
        # organization-level principal that has selected another one. Read by
        # `opaque_enrollment_for_self`. `None` until a login completes.
        # CONTRACT.md §5.2 rule 1 (contract 1.51) — the tenant THIS HANDLE
        # acts on. Deliberately an attribute of the handle rather than of
        # shared session state: `acting_tenant()`/`clear_acting_tenant()`
        # return a new handle over the same `_session` (cookie jar, refresh
        # guard, decision memo, principal scope), differing only here, so two
        # handles acting on two tenants over one session cannot rewrite each
        # other's header between deciding and sending.
        self._acting_tenant: str | None = (
            _validate_acting_tenant(acting_tenant) if acting_tenant is not None else None
        )
        # CONTRACT.md §5.2 / §5.2.3 — what the last completed login said
        # about the principal's reach, when a login said anything at all.
        # This is `self._session.principal_scope` (CONTRACT 1.52 N5.3, "one
        # gate per session") reached through the `_principal_scope`
        # property below; see `_Session.__init__` for the full field
        # comment (`None` until a path that lands on
        # `_handle_login_response`'s 200 branch reports a user object, and
        # reset by `_absorb_session_cookies`/`logout`) and it for why it is
        # `None` rather than a defaulted `False` for the paths that
        # complete a session without a user object.

        self._session = _Session(
            base_url=base_url,
            tenant_slug=tenant_slug,
            custom_ca=custom_ca,
            client_cert=client_cert,
            client_key=client_key,
            timeout=timeout,
            logger=self._logger,
        )

        self._init_oidc(
            client_id=client_id,
            client_secret=client_secret,
            discovery_ttl_seconds=oidc_discovery_ttl_seconds,
            clock_skew_sec=oidc_clock_skew_sec,
        )

    # ------------------------------------------------------------------
    # org_id resolution (Pitfall 3 — the real login/refresh endpoints
    # require an org_id/org_slug beyond CONTRACT.md §5's tenant-only
    # minimum)
    # ------------------------------------------------------------------

    def resolved_org_id(self) -> str | None:
        """The organization UUID to use in a request body: the explicitly
        configured ``org_id`` if present, otherwise the value resolved from
        the session's access token (``org_id`` claim), if a session is held.
        A logout or close forgets the resolved value."""
        return self._org_id or self._session.org_id

    def resolved_tenant_id(self) -> str | None:
        """The tenant UUID resolved from the access token's ``tenant_id`` claim.

        The public twin of :meth:`resolved_org_id`, and symmetric with it for the
        same reason: this client is constructed with a tenant *slug* (§5 requires
        one and there is no ``tenant_id`` argument), so the UUID only exists
        after a login or refresh has decoded it. CONTRACT.md §27 routes that name
        a tenant explicitly -- the signing CAs under ``ca_certificates``, and the
        ``tenants`` namespace itself -- take that UUID as an ordinary argument
        rather than defaulting it (§27.4 rule 3, because there it names the
        object being acted on rather than the context), so a caller needs a way
        to read the one the session already knows instead of re-deriving it.

        Returns ``None`` before any login, exactly as :meth:`resolved_org_id`
        does.
        """
        return self._resolved_tenant_id

    # ------------------------------------------------------------------
    # login / verify_mfa body-building + response handling (shared)
    # ------------------------------------------------------------------

    def _login_body(self, email: str, password: str) -> dict[str, Any]:
        """Build the ``POST /api/v1/auth/login`` request body: tenant slug,
        ``username_or_email``, ``password``, and whichever of ``org_id``/
        ``org_slug`` was supplied at construction time (mutually exclusive,
        §5)."""
        body: dict[str, Any] = {
            "tenant_slug": self._session.tenant_slug,
            "username_or_email": email,
            "password": password,
        }
        if self._org_id:
            body["org_id"] = self._org_id
        elif self._org_slug:
            body["org_slug"] = self._org_slug
        return body

    # ------------------------------------------------------------------
    # OPAQUE, RFC 9807 (CONTRACT.md §23) — shared between the sync and async clients
    # ------------------------------------------------------------------
    #
    # Everything except the two HTTP sends lives here. Duplicating the protocol
    # across the two client classes is how they end up disagreeing about which
    # identity goes into the KDF or whether M2 was checked.

    def _opaque_login_start_body(self, username_or_email: str, ke1: str) -> dict[str, Any]:
        """Build the ``POST /api/v1/auth/opaque/login/start`` body.

        Reuses :meth:`_login_body` so tenant/org resolution cannot drift between
        the two login paths, then drops ``password`` — it has no business on
        this request, and that is the entire point of the exchange.
        """
        body = self._login_body(username_or_email, "")
        body.pop("password", None)
        body["ke1"] = ke1
        return body

    def _opaque_register_start_body(
        self,
        registration_request: str,
        principal_tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Build the ``POST /api/v1/auth/opaque/register/start`` body.

        Same workspace resolution, with both the password *and* the username
        dropped: enrolment names no account. The record binds to a credential
        identifier the server chooses, which is why the SRP verifier's
        ``identity`` argument has no successor here — and why a later rename
        cannot invalidate a credential.

        ``principal_tenant_id`` overrides the workspace for the caller's *own*
        credential (CONTRACT.md §5.2.2 rule 2). The slug goes with it: a slug
        naming the acting tenant would out-vote the id server-side, which is
        the exact confusion the override exists to avoid.
        """
        body = self._login_body("", "")
        body.pop("password", None)
        body.pop("username_or_email", None)
        if principal_tenant_id is not None:
            body["tenant_id"] = principal_tenant_id
            body.pop("tenant_slug", None)
        body["registration_request"] = registration_request
        return body

    def _opaque_start_error(self, response: httpx.Response, what: str) -> Exception:
        """Map a non-200 from either ``*/start`` endpoint.

        A ``404`` is a property of the tenant ("OPAQUE is off here"), not of the
        user and not of the credentials — so it is a ``NetworkError`` a caller
        can fall back on, never an ``AuthError`` that would be shown as "invalid
        password".
        """
        if response.status_code == httpx.codes.NOT_FOUND:
            return NetworkError(
                "this tenant does not offer OPAQUE (opaque_mode is disabled); use login() instead"
            )
        return error_from_http_status(response.status_code, f"OPAQUE {what} failed")

    def _opaque_finish_login(
        self, exchange: LoginExchange, started: OpaqueLoginStart, password: str
    ) -> str:
        """Open the envelope and produce ``KE3``, or fail the login.

        Shared by the sync and async clients so the *meaning* of a failure
        cannot drift between them, and it turns on which of two exceptions the
        exchange raises:

        * ``NetworkError`` — the KSF the server named is one this build cannot
          perform, or a cost is missing or out of range. A configuration
          problem, re-raised unchanged; flattening it into an authentication
          failure would report it to the user as a wrong password and send an
          operator looking in the wrong place.
        * ``AuthError`` — the envelope did not open, or ``KE2``'s MAC did not
          verify. A wrong password, an account that does not exist, and a server
          that does not hold the record are indistinguishable by design.

        Either way ``KE3`` is never sent (§23.4 rule 7), which is why this
        raises rather than returning a sentinel the caller could ignore. What
        the *caller* does with an ``AuthError`` then depends on
        ``started.mode`` and on nothing else — see
        :attr:`~axiam_sdk._opaque.OpaqueLoginStart.allows_password_fallback`.
        A ``*/start`` response missing ``ke2`` is a malformed response rather
        than a credential failure, so it becomes a ``NetworkError``.
        """
        if started.ke2 is None:
            raise NetworkError("OPAQUE login/start returned no `ke2`")
        try:
            return exchange.finish(password, started.ke2, started.ksf)
        except (NetworkError, AuthError):
            raise
        except Exception as exc:
            raise AuthError("invalid credentials") from exc

    def opaque_available(self) -> bool:
        """Whether this installation can perform OPAQUE (§23.2).

        Genuinely able to answer ``False``: the protocol comes from the shared
        ``libaxiam_opaque_ffi``, a per-platform release asset rather than a
        PyPI package, and a consumer whose tenant does not use OPAQUE should not
        be made to carry a compiled artifact. Reports rather than raising, so an
        application can choose the password path before attempting a login
        instead of discovering the gap mid-exchange.
        """
        from ._opaque import opaque_available

        return opaque_available()

    def post_quantum_kex_available(self) -> PostQuantumKexAvailability:
        """Whether each TLS transport offers ``X25519MLKEM768`` first (CONTRACT.md §6.2 rule 4).

        Per transport, derived from the stack in use and performing no network I/O:

        * ``rest`` — this client's own TLS context (or the ``ssl.SSLContext`` you passed as
          ``custom_ca``, reported as it is and never modified), asked for the ClientHello it
          would send. ``True`` from OpenSSL 3.5, which offers the group first by default.
        * ``grpc`` — the installed ``grpcio``: ``True`` from 1.83, whose bundled BoringSSL
          offers the group first. ``grpcio`` exposes no group setting, so the SDK cannot add it.
        * ``amqp`` — the context the §22 reactor dialer (:func:`~axiam_sdk.amqp.aio_pika_dialer`)
          builds. A channel you open yourself for the §8 consumer or requester is yours.

        ``False`` never makes a connection fail: it proceeds with classical key exchange.
        """
        from .amqp._reactor import reactor_tls_context

        return PostQuantumKexAvailability(
            rest=offers_hybrid_first(self._session.tls_context),
            grpc=grpc_offers_hybrid(),
            amqp=offers_hybrid_first(reactor_tls_context()),
        )

    def negotiated_key_exchange_group(self) -> str | None:
        """The key-exchange group of the most recent REST response's TLS connection (§6.2 rule 5).

        The ``NamedGroup`` name, e.g. ``"X25519MLKEM768"`` or ``"x25519"``, for diagnostics; not
        a secret. ``"unknown"`` when the TLS library does not name the group, so always on Python
        before 3.15, whose ``ssl`` module has no accessor for it. ``None`` before the first
        response.
        """
        return self._session.negotiated_key_exchange_group

    def _mfa_verify_body(self, mfa_token: Any, code: str) -> dict[str, str]:
        """Build the ``POST /api/v1/auth/mfa/verify`` request body from the
        ``challenge_token`` returned by :meth:`~AxiamClient.login` (accepted
        as either a plain string or a ``Sensitive``-style wrapper exposing
        ``get_secret_value()``, §7) and the user-supplied TOTP ``code``."""
        token_value = (
            mfa_token.get_secret_value() if hasattr(mfa_token, "get_secret_value") else mfa_token
        )
        return {"challenge_token": token_value, "totp_code": code}

    @reads_answer("login")
    def _handle_login_response(self, response: httpx.Response) -> LoginResult:
        """Parse a ``login``/``verify_mfa`` HTTP response into a typed
        :class:`~axiam_sdk._models.LoginResult`.

        A ``200`` means the session is fully established: absorbs the
        Set-Cookie tokens via :meth:`_absorb_session_cookies` and returns
        ``mfa_required=False``. A ``202`` means MFA is required: returns
        ``mfa_required=True`` with the server's ``challenge_token`` for a
        follow-up ``verify_mfa`` call, without touching cookies. Any other
        status is logged (status code only, D-15) and raised via
        :func:`~axiam_sdk._errors.error_from_http_status`.
        """
        if response.status_code == httpx.codes.OK:
            wire = response.json()
            result = LoginResult(
                mfa_required=False,
                user_id=wire.get("user", {}).get("id"),
                tenant_id=self._session.tenant_slug,
                session_id=wire.get("session_id"),
                expires_in=wire.get("expires_in"),
                # §5.2: derived server-side and response-only. The `or False`
                # is what makes a pre-1.31 server's silence mean "no
                # cross-tenant action" rather than leaving `None` to be
                # truthiness-tested somewhere downstream.
                organization_level=bool(wire.get("user", {}).get("organization_level") or False),
                **_principal_scope(wire.get("user", {})),
            )
            with self._session.lock:
                self._absorb_session_cookies()
                # §5.2.2: remember where this principal lives, so a later
                # `opaque_enrollment_for_self` seals against the account's own
                # tenant without a second round trip.
                self._principal_tenant_id = result.principal_tenant_id
                # §5.2 rule 1: this client now holds a login result, so
                # `acting_tenant()` gates on what it reported. Set AFTER
                # `_absorb_session_cookies`, which just reset it to `None`.
                self._principal_scope = _PrincipalScope(
                    organization_level=result.organization_level,
                    reachable_tenant_ids=result.reachable_tenant_ids,
                )
            return result
        if response.status_code == httpx.codes.ACCEPTED:
            wire = response.json()
            self._require_wanted()
            return LoginResult(
                mfa_required=True,
                mfa_token=wire.get("challenge_token"),
            )
        # CONTRACT.md §25.2 rule 1: a `403` carrying `mfa_setup_required` is an
        # OUTCOME, not a refusal. The tenant requires MFA, this account has
        # none, and the server handed back the token to finish. Mapping it
        # through §2 to AuthzError told the caller they lacked permission to
        # log in, when what the server said was recoverable and came with the
        # means to recover.
        #
        # Matched on the body's own discriminant rather than on the status
        # alone: a genuine authorization refusal is also a `403`, and only one
        # of the two carries a `setup_token`.
        if response.status_code == httpx.codes.FORBIDDEN:
            setup = self._mfa_setup_required(response)
            if setup is not None:
                self._require_wanted()
                return setup
        # D-15: log the failure with status code only — never the request
        # body, response body, or any token/credential value.
        self._logger.warning("axiam_sdk: login/verify_mfa failed: status=%s", response.status_code)
        raise error_from_http_status(
            response.status_code, "login/verify_mfa failed", response=response
        )

    @staticmethod
    @reads_answer("login")
    def _mfa_setup_required(response: httpx.Response) -> LoginResult | None:
        """The ``403 mfa_setup_required`` branch of ``login`` (§25.2 rule 1).

        Returns ``None`` for any other ``403`` — including a genuine
        authorization refusal, which must keep raising.
        """
        try:
            wire = response.json()
        except ValueError:
            return None
        if not isinstance(wire, dict):
            return None
        if wire.get("mfa_setup_required") is not True:
            return None
        token = wire.get("setup_token")
        if not isinstance(token, str) or not token:
            return None
        return LoginResult(
            mfa_required=False, mfa_setup_required=True, setup_token=SecretStr(token)
        )

    def _handle_setup_register_finish_response(self, response: httpx.Response) -> LoginResult:
        """Parse ``webauthn_setup_register_finish``'s response (CONTRACT.md
        §24.4, §25.2 rule 2 — contract 1.45).

        A ``200`` is the completed login — routed through
        :meth:`_handle_login_response`'s own success branch, so adoption is
        the identical call ``mfa_setup_confirm`` makes (§24.3's five rules,
        applied verbatim per §25.2 rule 2). A ``403`` here is the tenant's
        attestation policy refusing **this authenticator**, not a generic
        permission problem, and §24.4 rule 1 requires the server's message
        verbatim — it is the only way the person holding the key learns that
        a different one would work, so it is read from the body and passed
        through rather than folded into a fixed string. Everything else uses
        the ordinary §2 status mapping.
        """
        if response.status_code == httpx.codes.OK:
            return self._handle_login_response(response)
        if response.status_code == httpx.codes.FORBIDDEN:
            try:
                wire = response.json()
            except ValueError:
                wire = None
            message = wire.get("message") if isinstance(wire, dict) else None
            raise error_from_http_status(
                httpx.codes.FORBIDDEN,
                message or "webauthn_setup_register_finish failed",
                response=response,
            )
        # D-15: log the failure with status code only — never the request
        # body, response body, or any token/credential value.
        self._logger.warning(
            "axiam_sdk: webauthn_setup_register_finish failed: status=%s", response.status_code
        )
        raise error_from_http_status(
            response.status_code, "webauthn_setup_register_finish failed", response=response
        )

    def _require_wanted(self) -> None:
        """Refuse the challenge or pending setup of a sign-in that was overtaken: nothing may be
        continued from it (§9 rule 10)."""
        ticket = _send_mark.signing_in.get()
        if ticket is not None:
            with self._session.lock:
                self._session.require_live(ticket)

    def _absorb_session_cookies(self) -> None:
        """Adopt the sign-in's answer as the session, in one step (§9 rule 10):
        its cookies and CSRF token replace the previous session's, the refresh
        guard is seeded for a later 401, and the decision memo is cleared.
        Nothing changes if the answer yields no usable access token.

        Raises:
            AuthError: if the answer set no ``axiam_access`` cookie, or a
                logout or close happened while the sign-in was in flight.
        """
        ticket = _send_mark.signing_in.get()
        assert ticket is not None, "a session is only adopted inside a sign-in"
        with self._session.lock:
            self._session.adopt(ticket, _decode_unverified_claims)
            self._decision_memo.clear()

            # CONTRACT.md §5.2 rule 1 — a new session is a new principal until
            # its login says otherwise. `_handle_login_response`'s 200 branch
            # (login, verify_mfa, login_opaque, mfa_setup_confirm,
            # webauthn_setup_register_finish) records what the user object says
            # right after this call. The other paths that land here directly —
            # WebAuthn *authentication* and an SSO completion — complete a
            # session without a user object, and must not inherit the previous
            # principal's reach as a gate on `acting_tenant()`.
            self._principal_scope = None

    # ------------------------------------------------------------------
    # refresh body-building + response handling (shared) — exactly one
    # literal /api/v1/auth/refresh POST, routed through the single-flight
    # guard (Pitfall 4, §9.3)
    # ------------------------------------------------------------------

    def _refresh_identifiers(self, observed_access: str) -> tuple[str, str]:
        """Derive the ``(tenant_id, org_id)`` pair required by the refresh
        request body from the currently observed access token's claims.

        ``tenant_id`` comes straight from the token claim. ``org_id`` prefers
        the already-resolved value (:meth:`resolved_org_id`) and falls back
        to the token's own ``org_id`` claim.

        Raises:
            AuthError: if ``tenant_id`` is absent from the claims, or if no
                ``org_id`` can be resolved (the caller must ``login()``
                successfully, or supply ``org_id``/``org_slug`` explicitly,
                before ``refresh()`` can succeed).
        """
        claims = _decode_unverified_claims(observed_access)
        tenant_id = claims.get("tenant_id")
        if not tenant_id:
            raise AuthError("tenant_id could not be resolved from the access token")
        org_id = self.resolved_org_id() or claims.get("org_id")
        if not org_id:
            raise AuthError(
                "org_id could not be resolved; login() must succeed before refresh() — "
                "supply org_id/org_slug or call login() first"
            )
        return tenant_id, org_id

    def _refresh_body(self, tenant_id: str, org_id: str) -> dict[str, str]:
        """Build the ``POST /api/v1/auth/refresh`` request body."""
        return {"tenant_id": tenant_id, "org_id": org_id}

    def _handle_refresh_response(self, response: httpx.Response) -> dict[str, Any]:
        """Parse a ``refresh`` HTTP response into the ``access``/``refresh``/
        ``exp`` mapping consumed by
        :class:`~axiam_sdk.token.refresh_guard.RefreshGuard`'s ``do_refresh``
        contract.

        A non-``200`` status is logged (status code only, D-15) and raised
        immediately via :func:`~axiam_sdk._errors.error_from_http_status` —
        no retry loop on refresh failure (§9.3). On success, re-reads the
        fresh ``axiam_access``/``axiam_refresh`` cookies from the shared jar
        and decodes the new access token's ``exp`` claim.

        Raises:
            AuthError: if the response is ``200`` but did not set a fresh
                ``axiam_access`` cookie.
        """
        if response.status_code != httpx.codes.OK:
            # §9.3: no retry loop on refresh failure — propagate as-is.
            # D-15: status code only, never a token value.
            self._logger.warning("axiam_sdk: token refresh failed: status=%s", response.status_code)
            raise error_from_http_status(response.status_code, "refresh failed", response=response)

        # One session's cookies and tenant, even if the session changes meanwhile.
        with self._session.lock:
            new_access = self._session.cookie_value(ACCESS_COOKIE)
            if not new_access:
                raise AuthError("refresh response did not set axiam_access")
            new_refresh = self._session.cookie_value(REFRESH_COOKIE)
            claims = _decode_unverified_claims(new_access)
            tenant_id_claim = claims.get("tenant_id")
            if tenant_id_claim:
                self._resolved_tenant_id = tenant_id_claim
        return {"access": new_access, "refresh": new_refresh, "exp": claims.get("exp")}

    # ------------------------------------------------------------------
    # logout (shared)
    # ------------------------------------------------------------------

    def _logout_steps(self) -> Generator[tuple[str, Any], Any, None]:
        """The logout of CONTRACT.md §9 rule 9, without its I/O.

        Yields ``("wait", future)`` for the answer of a refresh already on the
        wire, and ``("send", request)`` for a request to send; the driver sends
        the answer back, or throws the transport's error in.

        The credentials are taken out of the client before anything is sent, so
        nothing that happens here can touch a session signed in meanwhile.
        """
        detached = self._session.detach()
        # §5.2 rule 1: no session, no reach to gate `acting_tenant()` on.
        self._principal_scope = None
        self._decision_memo.clear()

        if detached.sessionless:
            return  # §6.1 rule 11: the device token is discarded and nothing is sent

        refreshed = False
        failure: Exception | None = None
        if detached.inflight is not None:
            # Its refresh token is spent: use what it returns rather than
            # presenting the same token a second time. However it ends, the
            # logout is still sent once, with the access token held.
            refreshed = True
            try:
                response = yield ("wait", detached.inflight)
            except Exception as exc:  # noqa: BLE001 - reported below unless moot
                failure = exc
            else:
                if response.status_code == httpx.codes.OK:
                    detached.absorb(response)
                else:
                    failure = self._logout_error(response)

        rejected: Exception = AuthError("no active session to log out")
        token = self._usable_token(detached)
        if failure is not None:
            token = detached.live_cookie(ACCESS_COOKIE)
        if token is not None:
            response = yield ("send", self._detached_logout(detached, token))
            if response.status_code == httpx.codes.NO_CONTENT:
                return
            rejected = self._logout_error(response)
            if response.status_code != httpx.codes.UNAUTHORIZED:
                raise rejected
        if refreshed:
            raise failure or rejected
        if detached.live_cookie(REFRESH_COOKIE) is None:
            raise rejected

        response = yield ("send", self._detached_refresh(detached))
        # A 401 is a failure like any other: it does not prove the session is over.
        if response.status_code != httpx.codes.OK:
            raise self._logout_error(response)
        detached.absorb(response)
        token = self._usable_token(detached)
        if token is None:
            raise AuthError("refresh response did not set axiam_access")
        response = yield ("send", self._detached_logout(detached, token))
        if response.status_code != httpx.codes.NO_CONTENT:
            raise self._logout_error(response)

    @staticmethod
    def _logout_error(response: httpx.Response) -> Exception:
        """The error a refused logout, or its private refresh, surfaces."""
        return error_from_http_status(response.status_code, "logout failed", response=response)

    @staticmethod
    def _usable_token(detached: _Detached) -> str | None:
        """The detached access token a logout can still be sent with."""
        access = detached.live_cookie(ACCESS_COOKIE)
        if access is None:
            return None
        expires = _decode_unverified_claims(access).get("exp")
        if isinstance(expires, (int, float)) and expires <= time.time():
            return None
        return access

    def _detached_request(
        self, detached: _Detached, path: str, body: dict[str, Any]
    ) -> httpx.Request:
        """A ``POST`` carrying the detached credentials and nothing of the client's."""
        request = httpx.Request("POST", self._session.url(path), json=body)
        request.headers["X-Tenant-ID"] = self._session.tenant_slug
        self._apply_acting_tenant(request)
        httpx.Cookies(detached.jar).set_cookie_header(request)
        if detached.csrf:
            request.headers["X-CSRF-Token"] = detached.csrf
        return request

    def _detached_logout(self, detached: _Detached, token: str) -> httpx.Request:
        """``POST /api/v1/auth/logout``: the session id is the token's ``jti``."""
        jti = _decode_unverified_claims(token).get("jti")
        if not jti:
            raise AuthError("access token has no session id (jti) to log out")
        return self._detached_request(detached, LOGOUT_PATH, {"session_id": str(jti)})

    def _detached_refresh(self, detached: _Detached) -> httpx.Request:
        """The one private refresh of a logout."""
        access = detached.access_cookie()
        claims = _decode_unverified_claims(access) if access else {}
        tenant_id = claims.get("tenant_id") or detached.tenant_id
        org_id = self._org_id or detached.org_id or claims.get("org_id")
        if not tenant_id or not org_id:
            raise AuthError("logout: the session's tenant and organization are unknown")
        return self._detached_request(
            detached, "/api/v1/auth/refresh", self._refresh_body(tenant_id, org_id)
        )

    # ------------------------------------------------------------------
    # REST authz body-building (shared)
    # ------------------------------------------------------------------

    def _access_check_body(
        self,
        action: str,
        resource_id: str,
        scope: str | None,
        subject_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a single ``{action, resource_id, scope?, subject_id?}``
        check body shared by ``check_access``/``can`` (CONTRACT.md §1) —
        ``scope``/``subject_id`` are each omitted entirely when ``None``
        rather than sent as JSON ``null``.

        ``subject_id`` (CONTRACT.md §11.2) checks the given subject's
        permissions rather than the authenticated caller's own — used by the
        declarative ``require_access`` helpers (§11) to check the *request's*
        authenticated user rather than this client's own (often
        service-account) session. The server requires the caller to hold
        ``authz:check_as`` whenever ``subject_id`` is supplied.
        """
        body: dict[str, Any] = {"action": action, "resource_id": resource_id}
        if scope is not None:
            body["scope"] = scope
        if subject_id is not None:
            body["subject_id"] = subject_id
        return body

    def _ensure_open(self) -> None:
        """Raise if :meth:`close` has been called (§18.1 rule 4) — on this
        handle, or on another handle sharing this session (CONTRACT.md §5.2
        rule 1: ``acting_tenant()``/``clear_acting_tenant()`` return a new
        handle over the same ``_session``, and closing any one of them closes
        the shared transport for all of them).

        Use-after-close is an error, not a silent reconnect: a client that
        quietly rebuilt its transport would make ``close()`` meaningless and
        hide the lifecycle bug that caused the call.
        """
        if self._closed or self._session.closed:
            raise NetworkError("client is closed: this client was shut down with close()")

    def _require_signed_in(self) -> None:
        """After a logout an authenticated call is refused without a wire call."""
        if self._session.signed_out:
            raise AuthError("logged out; call login() first")

    def _commit_refresh(self, epoch: int, response: httpx.Response) -> dict[str, Any]:
        """Adopt a refresh response, unless a login, logout or close overtook it."""
        with self._session.lock:
            self._session.commit_refresh(epoch, response)
            result = self._handle_refresh_response(response)
            # §17.1 rule 9: a successful refresh clears the memo too.
            self._decision_memo.clear()
        return result

    def _require_poll_allowed(self) -> None:
        """Before each poll of a device or CIBA loop, and before its result is returned: a
        closed client, or one whose session changed, sends and returns nothing more."""
        if self._closed or self._session.closed:
            raise AuthError("the client was closed while polling")
        epoch = self._session.credential_epoch
        if _send_mark.operation_epoch(self._session, epoch) != epoch:
            raise AuthError("the session changed while polling")

    def _require_same_poll_session(self) -> None:
        """A request of a multi-request operation is not sent once its session has changed; this
        covers a poll's own §16 retry, which waits between attempts."""
        epoch = self._session.credential_epoch
        if _send_mark.operation_epoch(self._session, epoch) != epoch:
            raise AuthError("the session changed during this operation")

    def _on_credential_change(self) -> None:
        """Drop memoized decisions (§17.1 rule 9).

        Entries are keyed by subject rather than session, so a re-authentication
        as a *different* principal would otherwise inherit the previous one's
        decisions.
        """
        self._decision_memo.clear()

    # ------------------------------------------------------------------
    # acting tenant (CONTRACT.md §5.2 rule 1, contract 1.51)
    # ------------------------------------------------------------------

    @property
    def _principal_tenant_id(self) -> str | None:
        """The signed-in account's own tenant, held on the shared session, so that a logout or a
        later sign-in forgets it on every handle."""
        return self._session.principal_tenant_id

    @_principal_tenant_id.setter
    def _principal_tenant_id(self, value: str | None) -> None:
        """Record it on the shared session."""
        self._session.principal_tenant_id = value

    @property
    def _principal_scope(self) -> _PrincipalScope | None:
        """What the last completed login on ANY handle over this session
        reported about the principal's reach (CONTRACT.md §5.2 / §5.2.3).

        A thin forwarding property over ``self._session.principal_scope``
        (CONTRACT 1.52 N5.3, "one gate per session"): the field itself is
        held on the shared session rather than on this handle, so a login
        performed through one handle (``acting_tenant()``/
        ``clear_acting_tenant()`` return a new handle over the same
        ``_session``) changes what every handle sharing that session gates
        ``acting_tenant()`` on, exactly as ``_ensure_open``'s shared
        ``closed`` flag does for close().
        """
        return self._session.principal_scope

    @_principal_scope.setter
    def _principal_scope(self, value: _PrincipalScope | None) -> None:
        """Write through to ``self._session.principal_scope`` — see the
        getter above."""
        self._session.principal_scope = value

    def _apply_acting_tenant(self, request: httpx.Request) -> None:
        """``X-Axiam-Tenant`` when this handle acts on a tenant, nothing
        otherwise (§5.2 rule 1). Mutates ``request`` in place, so a retry
        rebuilt from its headers (``_retry_after_refresh_sync``/``_async``)
        carries the header along too, and so a request handed to
        ``_credential_free_request``'s callers stays untouched by this call
        entirely (those never route through here).

        Same-origin guard (CONTRACT 1.52 N5.1): the header names a tenant
        and is refused off-origin exactly like ``X-Tenant-ID``
        (``_Session._prepare_request``) — a request built against a host
        other than this session's own (a discovered ``/oauth2`` endpoint on
        another host, say, or a followed redirect) gets neither.
        """
        if self._acting_tenant is None:
            return
        if not self._session.is_own_origin(request.url):
            return
        request.headers[ACTING_TENANT_HEADER] = self._acting_tenant

    def _drop_token_of(self, account_id: str) -> None:
        """Drop the held token if its ``sub`` is the service account ``account_id``. The claim
        is read unverified: it only decides what this client stops sending."""
        token = self._session.bearer_token
        if token is None:
            return
        try:
            subject = _decode_unverified_claims(token.get_secret_value()).get("sub")
        except Exception:  # noqa: BLE001 -- not a JWT: nothing says it is the account's
            return
        if not isinstance(subject, str) or subject.lower() != account_id.lower():
            return
        if self._session.drop_bearer_credential(token):
            self._decision_memo.clear()
            self._principal_scope = None

    def _apply_bearer_credential(self, request: httpx.Request) -> None:
        """``Authorization: Bearer <token>`` when this session has adopted a
        device credential (CONTRACT.md §6.1 rule 6, contract 1.51), nothing
        otherwise — REST authentication was cookie-only before this rule
        existed, so a client that never calls ``authenticate_device()``
        sends byte-for-byte what it sent before.

        Also overrides ``Cookie`` to an explicit empty string, belt-and-
        suspenders alongside :meth:`~axiam_sdk._session._Session.adopt_bearer_credential`
        clearing the jar: the server reads the ``axiam_access`` cookie
        *before* the ``Authorization`` header, so a cookie left from an
        earlier session would otherwise silently win and the request would
        run as that session's principal instead of the device's.

        Same-origin guard (CONTRACT 1.52 N5.1): a request built against a
        host other than this session's own gets no credential at all — the
        bearer token, like ``X-Tenant-ID``/``X-Axiam-Tenant``, MUST NOT
        reach a host other than the configured base URL.

        **A credential the caller passed to this one call wins** (CONTRACT.md §6.1
        rule 11, contract 1.62; C162 follow-up #100): a request that already carries an
        ``Authorization`` header -- a UMA protection call's PAT, §20 -- keeps it; the
        adopted token fills only an empty slot.

        **A request that carries an ``Authorization`` header is sent without session
        state, adopted credential or not** (CONTRACT.md §20.2 rule 1; C163-14): the
        ``Cookie`` override below applies to it either way, and the session's
        ``_prepare_request`` adds no ``X-CSRF-Token`` to a request whose ``Cookie`` is
        the explicit empty string. So after a cookie ``login()`` the five ``rreg``
        operations and ``uma_request_ticket`` authenticate as the PAT alone; the server
        reads the cookie before the header and would otherwise run them as the user
        session (C163-18: "the PAT alone" holds with or without an adopted credential).

        **Never on ``/oauth2/*``** (CONTRACT.md §6.1 rule 11, §12.1 rule 3,
        §14.6; contract 1.62 as of ``d25413506``, C162-05). A request to the
        token, device-authorization, introspection, revocation, PAR or CIBA
        endpoints authenticates its *own* client in the form body, as an
        assertion or on the connection, and none of them reads an
        ``Authorization`` header, so an adopted token sent there is a
        credential leaked to an endpoint that has no use for it. The one
        thing that is not excluded -- a credential the caller hands to a
        single call (the RFC 7591 / RFC 7592 registration tokens of §28.12)
        -- never routes through here: those calls ride the session-free
        transport and set their own header.
        """
        if self._session.signing_in_now():
            return
        token = self._session.bearer_token
        if token is None and "authorization" not in request.headers:
            return
        if request.url.path.startswith("/oauth2/"):
            return
        if not self._session.is_own_origin(request.url):
            return
        if "authorization" not in request.headers and token is not None:
            request.headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        request.headers["Cookie"] = ""

    def _attach_credential(self, request: httpx.Request) -> None:
        """Add the header and credential of :meth:`_rest_send_sync`. A request that carries an id
        of its session is refused here once that session is gone (§27.4 rule 3)."""
        with self._session.lock:
            self._require_same_poll_session()
            self._apply_acting_tenant(request)
            self._apply_bearer_credential(request)
            if request.extensions.get(_send_mark.PINNED_EXTENSION):
                self._session.require_current(request.extensions[EPOCH_EXTENSION])

    def _rest_send_sync(self, request: httpx.Request) -> httpx.Response:
        """The choke-point wrapper every sync REST call sends through:
        applies §5.2 rule 1's header and §6.1 rule 6's bearer credential,
        then hands off to the shared session's own choke point
        (``X-Tenant-ID``, CSRF — §5, §3)."""
        self._attach_credential(request)
        request.extensions.setdefault(EPOCH_EXTENSION, self._session.credential_epoch)
        request.extensions.setdefault(
            TOKEN_EXTENSION, self._session.refresh_guard.cached_access_token()
        )
        return self._session._send_sync(request)

    async def _rest_send_async(self, request: httpx.Request) -> httpx.Response:
        """Async twin of :meth:`_rest_send_sync`."""
        self._attach_credential(request)
        request.extensions.setdefault(EPOCH_EXTENSION, self._session.credential_epoch)
        request.extensions.setdefault(
            TOKEN_EXTENSION, self._session.refresh_guard.cached_access_token()
        )
        return await self._session._send_async(request)

    def _check_acting_tenant_gate(self, tenant_id: str) -> str:
        """The refusal half of §5.2 rule 1's ``acting_tenant()``: validates
        the UUID and, when this client holds a login result that reported
        the principal's reach, refuses client-side — with **no** wire call —
        rather than offering what the server would refuse.

        A client holding no such result (a service account from client
        credentials or the device login, an injected token, a session
        completed without a user object) has nothing to gate on: the
        normalized tenant id is returned unchanged, and the server's ``403``
        is the answer.

        Returns:
            The validated, normalized tenant UUID.

        Raises:
            NetworkError: if ``tenant_id`` is not a UUID.
            AuthzError: if the held login result reported
                ``organization_level: False``, or reported
                ``reachable_tenant_ids`` that does not contain ``tenant_id``
                (§5.2.3 rule 4).
        """
        tenant_id = _validate_acting_tenant(tenant_id)
        scope = self._principal_scope
        if scope is None:
            return tenant_id
        if not scope.organization_level:
            raise AuthzError(
                "acting_tenant: the signed-in principal is not organization-level, so it "
                "cannot act on another tenant — the server would answer 403 (CONTRACT.md "
                "§5.2 rule 1)",
                resource_id=tenant_id,
            )
        # CONTRACT 1.52 N5.6 (C-12): reach is decided on UUIDs, never on
        # letter case. `tenant_id` passed the case-insensitive UUID check
        # above, and the server writes `reachable_tenant_ids` in lower case,
        # so both sides are compared in one canonical case.
        if scope.reachable_tenant_ids is not None and tenant_id.lower() not in {
            reachable.lower() for reachable in scope.reachable_tenant_ids
        }:
            raise AuthzError(
                "acting_tenant: the signed-in principal's roles do not reach this tenant — "
                "it is not in reachable_tenant_ids, and the server refuses the header with "
                "403 (CONTRACT.md §5.2.3 rule 4)",
                resource_id=tenant_id,
            )
        return tenant_id

    @property
    def acting_tenant_id(self) -> str | None:
        """The tenant this handle acts on, if any (CONTRACT.md §5.2 rule 1).

        ``None`` means no ``X-Axiam-Tenant`` is sent, and the principal acts
        on its own tenant.
        """
        return self._acting_tenant

    # ------------------------------------------------------------------
    # mTLS device login (CONTRACT.md §6.1 rules 6-10, contract 1.51)
    # ------------------------------------------------------------------

    def _reachable_only_with_client_cert(self, operation: str) -> None:
        """§6.1 rule 7: on a client built without a certificate, refuse
        *client-side*, with **zero** wire calls, rather than going to the
        wire for a 401 the SDK already knows is coming."""
        if not self._session.presents_client_certificate:
            raise AuthError(
                f"{operation}: this client was not configured with a client certificate "
                f"(client_cert/client_key) — without one the server would answer 401, so "
                f"this is refused client-side, with no wire call (CONTRACT.md §6.1 rule 7)"
            )

    @staticmethod
    def _device_auth_error_message(response: httpx.Response) -> str:
        """The server's own message for a failed ``authenticate_device()``
        call, when the body carries one — rule 8 requires it surfaced
        verbatim, since it is the only way the caller learns *which*
        certificate problem this was (unknown, untrusted, expired, revoked,
        unbound, or a ``Server``-type certificate)."""
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            message = body.get("message")
            if isinstance(message, str) and message:
                return message
        return "authenticate_device failed"

    @reads_answer("authenticate_device")
    def _handle_device_auth_response(self, response: httpx.Response) -> DeviceToken:
        """Parse ``POST /api/v1/auth/device``'s response into a typed
        :class:`~axiam_sdk._models.DeviceToken` and adopt it as this
        client's credential (rules 6, 8-10)."""
        if response.status_code != httpx.codes.OK:
            message = self._device_auth_error_message(response)
            # D-15: status code only in the log line, never the body.
            self._logger.warning(
                "axiam_sdk: authenticate_device failed: status=%s", response.status_code
            )
            if response.status_code == httpx.codes.UNAUTHORIZED:
                # Rule 8: EVERY refusal is a 401 (unknown/untrusted/expired/
                # revoked/unbound certificate, or a Server-type one), mapped
                # to AuthError, verbatim message. This operation IS the
                # login, so it must never enter the §9 refresh guard — and
                # it structurally cannot: this call site never routes
                # through _retry_after_refresh_sync/_async.
                raise AuthError(message)
            # A 429 (rate-limited, server T22.2) follows §16 and is NOT an
            # authentication failure (rule 8) — the ordinary §2 mapping
            # already answers NetworkError for it, and for every other
            # status, so no special case is needed here.
            raise error_from_http_status(response.status_code, message, response=response)

        wire = response.json()
        access_token = wire.get("access_token")
        # CONTRACT.md §6.1 rule 8 / CONTRACT 1.52 N4.2: a malformed 200 (no
        # usable access_token) is refused client-side, with NO credential
        # adopted and no other client state touched — same "changes no
        # client state" guarantee rule 2 gives an outright refusal, just
        # reached from the success status rather than a 401.
        if not access_token:
            raise NetworkError(
                "authenticate_device: malformed response — 200 with no access_token "
                "(CONTRACT.md §6.1 rule 8); refused client-side, no credential adopted"
            )
        result = DeviceToken(
            access_token=access_token,
            token_type=wire["token_type"],
            expires_in=wire["expires_in"],
        )
        # Adopted exactly as a login result is: drop memoized decisions
        # (§17.1 rule 9), then replace the credential.
        self._on_credential_change()
        self._session.adopt_bearer_credential(result.access_token)
        # §5.2 rule 1, "For C-12" item 5: a device login completes a
        # session with no user object, so — like WebAuthn authentication and
        # an SSO completion — it holds no reach to gate acting_tenant() on.
        # OPAQUE, the forced MFA setup and the WebAuthn *setup* flow are
        # different: their responses carry a user object too, so they DO
        # gate (see the `_principal_scope` field comment in `__init__`).
        self._principal_scope = None
        return result


class AxiamClient(_AxiamClientBase, ManagementNamespaces):
    """The AXIAM SDK's sync REST entry point (CONTRACT.md §1-§10).

    ``client.login(...)`` returns a typed :class:`~axiam_sdk._models.LoginResult`
    with ``mfa_required`` (SC#1). For the async twin, use
    :class:`~axiam_sdk.AsyncAxiamClient` (SDK-Q08) — a separate class, not an
    ``async_*`` method on this one.
    """

    # ------------------------------------------------------------------
    # Lifecycle (D-19)
    # ------------------------------------------------------------------

    def __enter__(self) -> AxiamClient:
        """Context-manager entry — returns ``self`` (D-19); no separate
        setup beyond what ``__init__`` already did."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Context-manager exit — always calls :meth:`close`, regardless of
        whether the ``with`` block raised (D-19)."""
        self.close()

    def close(self) -> None:
        """Release this client's local resources (D-19, CONTRACT.md §18).

        Idempotent — calling it twice is not an error. Cleanup runs from error
        paths, and an error path that itself raises hides the original failure.

        **This does not log out.** §18.1 rule 5: shutting down a client releases
        *local* resources and never reaches the network. The server-side session
        deliberately outlives the client object, which is what lets a process
        restart and resume; a ``close()`` that logged out would silently end
        every user's session on each deploy. Call :meth:`logout` first if
        ending the session is what you want.

        After this returns, any operation on the client raises ``NetworkError``
        rather than silently reconnecting.
        """
        self._closed = True
        self._decision_memo.clear()
        self._session.close()

    # ------------------------------------------------------------------
    # acting tenant (CONTRACT.md §5.2 rule 1, contract 1.51)
    # ------------------------------------------------------------------

    def acting_tenant(self, tenant_id: str) -> AxiamClient:
        """A handle to this client that acts on ``tenant_id`` — CONTRACT.md
        §5.2 rule 1 (contract 1.51).

        The returned handle shares everything with ``self`` — session,
        cookie jar, refresh guard, telemetry, decision memo — and differs
        only in the ``X-Axiam-Tenant`` it sends. ``self`` is unchanged, so
        two tasks can act on two tenants at once over one session. Call
        :meth:`clear_acting_tenant` on the returned handle (or on ``self``)
        to act on the principal's own tenant again.

        Meaningful only for an **organization-level** principal; see the
        ``acting_tenant`` constructor parameter for what the header does and
        does not reach (not ``X-Tenant-ID``, not a ``{tenant_id}`` path, not
        gRPC).

        Raises:
            NetworkError: if ``tenant_id`` is not a UUID.
            AuthzError: when this client holds a login result that reported
                the principal's reach: if it reported
                ``organization_level: False`` (an ordinary tenant principal
                is a principal of one tenant, and the server answers ``403``
                to anything else), or if it reported ``reachable_tenant_ids``
                that does not contain ``tenant_id`` (§5.2.3 rule 4). A client
                holding no such result — a service account from client
                credentials or the device login, an injected token, a
                session completed without a user object — has nothing to
                gate on, so the handle is returned and the server's ``403``
                is the answer. An organization-level **service account** is
                a supported design, and the server honours the header for
                one on the terms it does for a user.

        There is no string-vs-UUID ambiguity to resolve: the server silently
        ignores a value that is not a UUID and answers for the caller's own
        tenant instead, so refusing a non-UUID client-side is the refusal.
        """
        normalized = self._check_acting_tenant_gate(tenant_id)
        handle = copy.copy(self)
        handle._acting_tenant = normalized
        return handle

    def clear_acting_tenant(self) -> AxiamClient:
        """A handle to this client that sends **no** ``X-Axiam-Tenant`` — the
        clear form CONTRACT.md §5.2 rule 1 requires. The principal then acts
        on its own tenant. Everything else is shared with ``self``, as for
        :meth:`acting_tenant`."""
        handle = copy.copy(self)
        handle._acting_tenant = None
        return handle

    # ------------------------------------------------------------------
    # mTLS device login (CONTRACT.md §6.1 rules 6-10, contract 1.51)
    # ------------------------------------------------------------------

    @changes_credentials
    def authenticate_device(self) -> DeviceToken:
        """``POST /api/v1/auth/device`` (CONTRACT.md §6.1) — the mTLS device
        login. No request body; returns a typed :class:`DeviceToken` and
        adopts ``access_token`` as this client's credential, exactly as a
        successful :meth:`login` is adopted.

        **Reachable only on a client configured with a client certificate**
        (``client_cert``/``client_key`` — see the constructor). Without one
        the server would answer ``401`` regardless, so this refuses
        client-side instead, with zero wire calls (rule 7).

        There is **no refresh token** (D-6 of the dogfooding remediation
        plan): a later ``401`` on this credential is surfaced as
        :class:`~axiam_sdk.AuthError` without a refresh attempt — call this
        method again, which costs one TLS handshake.

        Raises:
            AuthError: with zero wire calls, if this client was not built
                with a client certificate (rule 7); or, from the server,
                for an unknown, untrusted, expired, revoked or unbound
                certificate, or a ``Server``-type certificate (rule 8 — every
                refusal is a ``401``, surfaced with the server's own message).
            NetworkError: for a ``429`` (rate-limited; not an authentication
                failure, rule 8) or any other transport/status failure.
        """
        self._ensure_open()
        self._reachable_only_with_client_cert("authenticate_device")
        request = self._session.sync_client.build_request("POST", DEVICE_AUTH_PATH)
        # This call is itself a login: withhold the jar explicitly, rather
        # than relying on _apply_bearer_credential, which only overrides
        # Cookie once a bearer token is already held — never true on the
        # very call that is about to mint one. Without this, a cookie left
        # by an earlier login() on this client rides along on the request
        # that is supposed to authenticate as the device alone, and the
        # server reads axiam_access before Authorization (CONTRACT.md §6.1).
        request.headers["Cookie"] = ""
        response = self._rest_send_sync(request)
        return self._handle_device_auth_response(response)

    # ------------------------------------------------------------------
    # login / verify_mfa
    # ------------------------------------------------------------------

    @changes_credentials
    def login(self, email: str, password: str) -> LoginResult:
        """``POST /api/v1/auth/login`` (CONTRACT.md §1). Returns a typed
        :class:`LoginResult`; check ``mfa_required`` before assuming the
        session is established (SC#1)."""
        self._ensure_open()
        self._on_credential_change()
        request = self._session.sync_client.build_request(
            "POST", LOGIN_PATH, json=self._login_body(email, password)
        )
        response = self._rest_send_sync(request)
        return self._handle_login_response(response)

    @changes_credentials
    def login_opaque(self, username_or_email: str, password: str) -> LoginResult:
        """OPAQUE login (CONTRACT.md §23) — the password never leaves this process.

        Returns the same :class:`LoginResult` as :meth:`login`, including the
        ``mfa_required`` case, so a caller needs one result handler for both.

        What crosses the wire is a blinded group element and a MAC, neither
        useful without the account's registration record **and** the tenant's
        OPRF seed — so a TLS-terminating proxy, an accidentally verbose request
        log, or a heap dump on the server cannot capture a plaintext password,
        because the server never has one. It also means a stolen record database
        is not offline-crackable on its own, which is the property SRP could not
        offer. It does **not** protect against a compromised AXIAM server.

        Unlike its SRP predecessor this returns without verifying a server
        proof, and there is nothing missing: RFC 9807's AKE authenticates the
        server during the handshake, so opening ``KE2`` *is* the proof that it
        holds the record. §23.3 rule 6 had to mandate an ``M2`` check in
        capitals because skipping it kept only half the protocol; there is now
        nothing to skip.

        :raises NetworkError: when the tenant has OPAQUE disabled, when the
            shared library is not installed, or when the server names a KSF this
            SDK cannot perform. Deliberately not ``AuthError``: reporting a
            configuration gap as a credential failure would send a user off to
            reset a working password, and would stop a caller falling back to
            :meth:`login`.
        :raises AuthError: for a wrong password, an account that does not exist,
            an account with no registration record, and a server that does not
            hold the record — indistinguishable by design. **Nothing is sent to
            ``login/finish`` in that case** (§23.4 rule 7).

        **The ``mode`` field decides what happens after a failed exchange**, and
        nothing else does (§23.4 rule 7). ``login/start`` carries the tenant's
        ``opaque_mode``:

        * ``"optional"`` — this method retries over :meth:`login` with the same
          credentials before reporting anything, and returns that call's
          outcome. Under ``optional`` an account with no record is the ordinary
          case rather than an error: every account has none the moment an
          operator enables OPAQUE, and they acquire one only as they next set a
          password. Treating the failed exchange as final would lock out every
          user of a tenant mid-migration, which is the state ``optional`` exists
          to serve.
        * ``"required"``, an unrecognised value, or **no ``mode`` at all** (a
          server older than the field) — the failure is final and nothing is
          retried over :meth:`login`. It would be refused anyway: ``required``
          answers ``403 opaque_required`` for every principal in the tenant, so
          trying would put a plaintext password on the wire for nothing.

        ``mode`` is **not** downgrade protection and must not be read as such: a
        hostile server that wanted the plaintext could answer ``404`` and get
        the fallback whatever it puts here. ``required`` is what closes that,
        server-side, by refusing ``/auth/login`` before examining any
        credential.

        This runs the tenant's key-stretching function: Argon2id at 19 MiB by
        default, tens to hundreds of milliseconds of blocking work. That cost is
        the point — it is what makes a stolen record expensive to attack even by
        someone holding the OPRF seed.
        """
        from ._opaque import OpaqueLoginStart, start_login

        self._ensure_open()
        self._on_credential_change()

        exchange = start_login(password)

        # One round trip, always. SRP had to guess a group before the server
        # named one and restart the exchange if it guessed wrong; ``KE1`` does
        # not depend on the KSF.
        request = self._session.sync_client.build_request(
            "POST",
            OPAQUE_LOGIN_START_PATH,
            json=self._opaque_login_start_body(username_or_email, exchange.ke1),
        )
        response = self._rest_send_sync(request)
        if response.status_code != httpx.codes.OK:
            raise self._opaque_start_error(response, "login/start")
        started = decode("login_opaque", lambda r: OpaqueLoginStart.from_wire(r.json()), response)

        try:
            ke3 = self._opaque_finish_login(exchange, started, password)
        except AuthError:
            # §23.4 rule 7. `KE3` is not sent either way; `mode` — and only
            # `mode` — decides whether the plaintext path may be tried.
            if not started.allows_password_fallback:
                raise
            return self.login(username_or_email, password)

        request = self._session.sync_client.build_request(
            "POST",
            OPAQUE_LOGIN_FINISH_PATH,
            json={"opaque_session": started.opaque_session, "ke3": ke3},
        )
        response = self._rest_send_sync(request)
        # §23.2: the same 200/202/403 union as `login`, the pending MFA setup included.
        if response.status_code not in (httpx.codes.OK, httpx.codes.ACCEPTED) and not (
            response.status_code == httpx.codes.FORBIDDEN
            and self._mfa_setup_required(response) is not None
        ):
            raise error_from_http_status(response.status_code, "OPAQUE login/finish failed")
        return self._handle_login_response(response)

    def opaque_enrollment(self, password: str) -> dict[str, Any]:
        """Build a registration record sealed against the tenant this client is
        **acting on**.

        That is the right tenant when the record is for an account being created
        in it — §27 ``users.create``, and the reset-completion flow, which names
        its own tenant. It is the **wrong** tenant for the caller's own password
        change once an organization-level principal has selected another one to
        act on: the account's credentials live where the account does. Use
        :meth:`opaque_enrollment_for_self` there — CONTRACT.md §5.2.2 rule 2.

        The server cannot build one — it never sees the plaintext — so it has to
        arrive with the request or not at all.

        Performs a ``register/start`` round trip, which the SRP verifier this
        replaces did not need: OPAQUE's envelope is sealed under the server's
        oblivious PRF, so there is no offline computation that produces a valid
        record.

        Note the absence of an ``identity`` argument. The SRP version required
        the account's canonical username, and passing an email produced a
        verifier no login could ever satisfy. A record binds to a credential
        identifier the server chooses, so there is nothing here to get wrong.

        :raises NetworkError: when the tenant has OPAQUE disabled, when the
            shared library is not installed, or when the server names a KSF this
            SDK cannot perform.
        """
        return self._enroll(password, None)

    def opaque_enrollment_for_self(self, password: str) -> dict[str, Any]:
        """Build a registration record for the **caller's own** new password,
        sealed against the tenant the caller's account lives in.

        CONTRACT.md §5.2.2 rule 2. ``POST /auth/password/change`` and the record
        that accompanies it are about the account, not about whatever tenant the
        client is currently pointed at, and a record sealed against the acting
        tenant is refused with *"the OPAQUE session was issued for a different
        tenant"*.

        The distinction only bites for an organization-level principal that has
        selected another tenant to act on; for everyone else the two tenants are
        the same value and this behaves identically to
        :meth:`opaque_enrollment`. It is still the method to call for a
        self-service password change, because which principal is signed in is
        not something the call site usually knows.

        :raises NetworkError: when no login has completed on this client yet —
            the principal tenant is reported by the login response, so there is
            nothing to seal against before then — and on the same terms as
            :meth:`opaque_enrollment` otherwise.
        """
        with self._session.lock:
            tenant_id, epoch = self._principal_tenant_id, self._session.credential_epoch
        if tenant_id is None:
            raise NetworkError(
                "OPAQUE: no principal tenant is known yet — sign in before "
                "building a registration record for your own password"
            )
        return self._enroll(password, tenant_id, epoch)

    def _enroll(
        self, password: str, principal_tenant_id: str | None, epoch: int | None = None
    ) -> dict[str, Any]:
        """The shared body of the two enrolment methods; they differ only in the
        tenant the record is sealed against. ``epoch`` is that of the session the
        tenant was taken from."""
        from ._opaque import KsfParams, start_registration

        self._ensure_open()
        exchange = start_registration(password)

        request = self._session.sync_client.build_request(
            "POST",
            OPAQUE_REGISTER_START_PATH,
            json=self._opaque_register_start_body(exchange.request, principal_tenant_id),
        )
        if epoch is not None:
            request.extensions.update(_send_mark.pinned_to(epoch))
        response = self._rest_send_sync(request)
        if response.status_code != httpx.codes.OK:
            raise self._opaque_start_error(response, "register/start")
        started = decode("opaque_enrollment", lambda r: r.json(), response)

        return {
            "opaque_session": started["opaque_session"],
            "registration_record": exchange.finish(
                password, started["registration_response"], KsfParams.from_wire(started)
            ),
        }

    @changes_credentials
    def verify_mfa(self, mfa_token: Any, code: str) -> LoginResult:
        """``POST /api/v1/auth/mfa/verify`` (CONTRACT.md §1) — completes the
        two-phase flow started by :meth:`login` when ``mfa_required`` was
        true."""
        self._ensure_open()
        self._on_credential_change()
        request = self._session.sync_client.build_request(
            "POST", MFA_VERIFY_PATH, json=self._mfa_verify_body(mfa_token, code)
        )
        response = self._rest_send_sync(request)
        return self._handle_login_response(response)

    # ------------------------------------------------------------------
    # refresh
    # ------------------------------------------------------------------

    def refresh(self) -> None:
        """``POST /api/v1/auth/refresh`` (CONTRACT.md §1), routed through
        the shared single-flight guard (§9) so concurrent 401s collapse
        into exactly one in-flight refresh call. A 401 on the refresh call
        itself is ``AuthError`` with no retry (§9.3, Pitfall 4)."""
        self._ensure_open()
        self._on_credential_change()
        self._session.bind_to_sender()
        # A request refused for a token that has been renewed since it was sent is repeated with
        # the new one; asking for a second refresh would waste a rotation.
        sender = _send_mark.current.get()
        if sender is not None and self._session.renewed_at > sender.sent_at:
            return
        # Set when a 401 asked for this refresh: a refresh that already settled serves it only
        # if the refused request carried an earlier token. An explicit refresh finds nothing
        # here and always goes to the wire (§9 rule 6(d)).
        refused = _send_mark.refused.get()
        epoch = refused.epoch if refused else self._session.refresh_epoch()
        observed_access = self._session.cookie_value(ACCESS_COOKIE)
        if not observed_access:
            raise AuthError("no access token to refresh — call login() first")

        tenant_id, org_id = self._refresh_identifiers(observed_access)
        # D-15: diagnostic-only, never a token value. Off by default
        # (NullHandler); integrates with the consuming app's logging config.
        self._logger.debug("axiam_sdk: token refresh triggered")
        self._session.refresh_guard.refresh_if_needed_sync(
            refused.token if refused else None,
            lambda: self._do_refresh_sync(tenant_id, org_id, epoch),
        )

    def _do_refresh_sync(self, tenant_id: str, org_id: str, epoch: int) -> dict[str, Any]:
        """Perform the actual ``POST /api/v1/auth/refresh`` call — the
        ``do_refresh`` closure passed to
        :meth:`~axiam_sdk.token.refresh_guard.RefreshGuard.refresh_if_needed_sync`
        by :meth:`refresh`. Not called directly by SDK users; always routed
        through the single-flight guard so concurrent 401s collapse into
        one in-flight call (§9)."""
        # A session ended since the caller asked is an AuthError, whatever ended it.
        self._session.require_current(epoch)
        # The literal /api/v1/auth/refresh path is required so the
        # Path-scoped axiam_refresh cookie attaches (Pitfall 4).
        request = self._session.sync_client.build_request(
            "POST", "/api/v1/auth/refresh", json=self._refresh_body(tenant_id, org_id)
        )
        self._apply_acting_tenant(request)
        self._apply_bearer_credential(request)
        # The last step before the send: one session's refresh never carries another's cookie.
        flight = self._session.sending_refresh(epoch)
        try:
            response = self._session.send_refresh_sync(request)
        except BaseException as exc:
            self._session.refresh_failed(epoch, flight, exc)
            if isinstance(exc, httpx.TransportError):
                self._session.require_current(epoch)
            raise
        flight.set_result(response)
        return self._commit_refresh(epoch, response)

    # ------------------------------------------------------------------
    # logout
    # ------------------------------------------------------------------

    def logout(self) -> None:
        """``POST /api/v1/auth/logout`` (CONTRACT.md §1).

        The client holds nothing of the session from the start of the call, whatever the
        server answers. An expired or refused access token is renewed once, privately, so
        that the session also ends at the server (§9 rule 9). Only a ``204`` is success: a
        refused refresh raises like any other failure. After an error, do not tell the person
        that they are signed out.

        Raises:
            AuthError: if there was no session, or the server refused the logout.
            NetworkError: for any other failure: the session may still be live at the server.
        """
        self._ensure_open()
        try:
            steps = self._logout_steps()
            reply: Any = None
            error: BaseException | None = None
            while True:
                try:
                    kind, arg = steps.send(reply) if error is None else steps.throw(error)
                except StopIteration:
                    return
                reply = error = None
                try:
                    if kind == "send":
                        reply = self._session.exchange_sync(self._session.bare_sync_client, arg)
                    else:
                        reply = arg.result(self._session.deadline)
                except BaseException as exc:  # noqa: BLE001 - handed to the steps
                    error = exc
        except (httpx.HTTPError, TimeoutError) as exc:
            # §2: a connection, TLS or timeout failure is a NetworkError, never the
            # transport library's own exception.
            raise network_error_from_transport("logout", exc) from None

    # ------------------------------------------------------------------
    # REST authz: check_access / can / batch_check (Task 3)
    # ------------------------------------------------------------------

    def check_access(
        self,
        action: str,
        resource_id: str,
        scope: str | None = None,
        *,
        subject_id: str | None = None,
    ) -> AccessResult:
        """``POST /api/v1/authz/check`` (CONTRACT.md §1).

        ``subject_id`` (CONTRACT.md §11.2), when supplied, checks the given
        subject's permissions rather than this client's own — the caller
        must hold ``authz:check_as`` server-side. This is what the
        declarative ``require_access`` helpers (§11) pass to check the
        *request's* authenticated user.
        """
        self._ensure_open()
        require_within_limits("check_access", [(action, scope)])
        # §17: consult the memo first. Disabled by default, in which case this
        # is one dict lookup that always misses.
        key = memo_key(action, resource_id, scope, subject_id, self._acting_tenant)
        memoized = self._decision_memo.get(key)
        if memoized is not None:
            assert isinstance(memoized, AccessResult)
            return memoized

        body = self._access_check_body(action, resource_id, scope, subject_id)
        epoch = self._session.credential_epoch
        wire = self._authz_post_sync(CHECK_PATH, body, operation="check_access")
        result = decode("check_access", lambda w: AccessResult(**w), wire)

        # Only a decision the server actually returned is memoized: reaching
        # here means success, so §17.1 rule 7's ban on caching a failure is
        # structural rather than a check that could be forgotten.
        with self._session.lock:
            if epoch == self._session.credential_epoch:
                self._decision_memo.set(key, result)
        return result

    def can(self, action: str, resource_id: str, scope: str | None = None) -> bool:
        """Alias for ``check_access`` returning only the allowed boolean
        (CONTRACT.md §1 note, browser/UI scenarios)."""
        return self.check_access(action, resource_id, scope).allowed

    def batch_check(self, checks: list[AccessCheck]) -> list[AccessResult]:
        """``POST /api/v1/authz/check/batch`` (CONTRACT.md §1) — results
        returned in the same order as ``checks``."""
        self._ensure_open()
        require_within_limits("batch_check", [(c.action, c.scope) for c in checks])
        body = {"checks": [c.model_dump(exclude_none=True) for c in checks]}
        wire = self._authz_post_sync(BATCH_CHECK_PATH, body, operation="batch_check")
        return decode("batch_check", lambda w: BatchCheckResult(**w).results, wire)

    def _authz_post_sync(
        self, path: str, body: dict[str, Any], *, operation: str
    ) -> dict[str, Any]:
        """POST an authz request body to *path* under the §16 retry policy.

        The call is a ``POST`` but changes no server state, so it is
        retry-eligible: §16.2's test is "changes no server state", NOT "is a
        GET". Gating on the verb would exclude the single most important
        operation this policy covers.

        The §9.3 refresh-then-retry-once on a 401 is a *different* mechanism and
        stays inside one §16 attempt: a 401 means the token expired, which
        refreshing fixes, and neither backing off nor counting it against the
        transport-failure budget would make sense.
        """
        epoch = self._session.credential_epoch
        return retry_sync(
            lambda attempt: self._authz_post_sync_once(path, body, operation, attempt, epoch),
            operation=operation,
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
        )

    def _authz_post_sync_once(
        self, path: str, body: dict[str, Any], operation: str, attempt: int, epoch: int
    ) -> dict[str, Any]:
        """One §16 attempt, with its §19 request pair."""
        self._session.require_same_session(epoch, attempt)
        self._require_signed_in()
        request = self._session.sync_client.build_request("POST", path, json=body)
        request.extensions[EPOCH_EXTENSION] = epoch
        with self._telemetry.request(operation, "POST", path, attempt) as span:
            response = self._rest_send_sync(request)

            # CONTRACT.md §6.1 rule 5 / CONTRACT 1.52 N4.5: a device
            # credential is never refreshed, on either transport. Leaving
            # `response` as the server's own 401 when one is held means the
            # status check below raises with the SERVER's message, never
            # the refresh guard's "no access token to refresh".
            if (
                response.status_code == httpx.codes.UNAUTHORIZED
                and self._session.bearer_token is None
            ):
                response = self._retry_after_refresh_sync(request)

            span.status = response.status_code
            if response.status_code < 200 or response.status_code >= 300:
                raise error_from_http_status(
                    response.status_code, "authz check failed", response=response
                )
            span.outcome = "success"
            result: dict[str, Any] = decode(operation, httpx.Response.json, response)
            return result

    def _send_account_sync(self, request: httpx.Request) -> httpx.Response:
        """Send an account operation that carries no password or single-use proof: a ``401``
        is answered by one refresh and one repeat. A device credential is never refreshed."""
        response = self._rest_send_sync(request)
        if response.status_code == httpx.codes.UNAUTHORIZED and self._session.bearer_token is None:
            response = self._retry_after_refresh_sync(request)
        return response

    def _retry_after_refresh_sync(self, original_request: httpx.Request) -> httpx.Response:
        """On a 401, refresh exactly once (via the shared single-flight
        guard) then retry the failed authz call exactly once. A second
        failure propagates through the caller's own status check (§9.3, no
        retry loop)."""
        # §9 rule 8: a request of an earlier session is never replayed under the next one.
        epoch = original_request.extensions.get(EPOCH_EXTENSION, self._session.credential_epoch)
        self._session.require_current(epoch)
        sent_with = original_request.extensions.get(TOKEN_EXTENSION)
        with _send_mark.refreshing_after(_send_mark.Refused(epoch, sent_with)):
            self.refresh()
        retry_request = self._session.sync_client.build_request(
            original_request.method,
            original_request.url,
            content=original_request.content,
            headers={
                k: v
                for k, v in original_request.headers.items()
                if k.lower() not in ("content-length", "x-csrf-token", "cookie")
            },
        )
        # Compared again immediately before the replay (§9 rule 8).
        self._session.require_current(epoch)
        retry_request.extensions.update(_send_mark.pinned_to(epoch))
        return self._rest_send_sync(retry_request)

    # ------------------------------------------------------------------
    # OIDC / SSO relying-party helpers (CONTRACT.md §12, Task T3)
    # ------------------------------------------------------------------

    def oidc_discover(self) -> OidcConfiguration:
        """``GET /.well-known/openid-configuration`` (CONTRACT.md §12.1) —
        fetch the OIDC discovery document, cached per origin with a
        ≥5-minute TTL and single-flight de-duplication of concurrent calls
        (§12.3 rule 6)."""

        def fetch() -> OidcConfiguration:
            """Perform the actual discovery-document GET; called by the
            discovery cache at most once per cache miss/expiry."""
            request = self._session.sync_client.build_request("GET", DISCOVERY_PATH)
            response = self._rest_send_sync(request)
            return self._parse_discovery_response(response)

        return self._discovery_cache.get_sync(self._discovery_origin_key(), fetch)

    def oidc_begin(
        self,
        *,
        configuration: OidcConfiguration,
        redirect_uri: str,
        scope: str | list[str] | None = None,
        extra_params: dict[str, str] | None = None,
        idp_hint: str | None = None,
    ) -> AuthorizationRequest:
        """Build an authorization request (CONTRACT.md §12.1) — **pure
        local computation, no network I/O**. Nothing is stored: persist
        the returned ``state``, ``nonce``, and ``code_verifier`` yourself
        (§12.3 rule 1).

        ``idp_hint`` (contract 1.65) names the provider to sign in with
        (a UUID, a ``provider_slug`` or a branded kind name such as ``google``) and
        is emitted once as ``axiam_idp_hint``; it is validated for emptiness and
        length only (``ValueError``). See :meth:`oidc_par` for PAR."""
        return self._oidc_begin_impl(
            configuration=configuration,
            redirect_uri=redirect_uri,
            scope=scope,
            extra_params=extra_params,
            idp_hint=idp_hint,
        )

    def oidc_par(
        self,
        *,
        request: AuthorizationRequest,
        redirect_uri: str,
        scope: str | list[str] | None = None,
        dpop_jkt: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        idp_hint: str | None = None,
    ) -> PushedAuthorizationRequest:
        """``POST /oauth2/par`` (CONTRACT.md §26.1) — push the authorization
        request over the back channel and get an opaque handle to redirect
        with.

        PAR moves the authorization request off the browser. Instead of putting
        ``scope``, ``redirect_uri``, ``state`` and the PKCE challenge into a
        URL the user agent carries, the client POSTs them straight to AXIAM
        over an authenticated channel and puts an opaque ``request_uri`` in the
        redirect. What travels through the browser is then a random string that
        cannot be edited into meaning something else.

        **Required for a FAPI 2.0 client** — ``profile: "fapi2"`` refuses a
        registration that does not set ``require_par``, so such a client cannot
        authorize any other way (§21.1).

        A §12 extension, not a replacement: ``oidc_exchange`` afterwards is
        unchanged, and takes the ``code_verifier`` carried on the result.

        Not retried on a ``5xx`` or a transport failure — it is a POST that
        creates server state, so it falls outside §16.2's read-only
        eligibility exactly as ``oidc_exchange`` does. The safe recovery is a
        fresh push (§26.2 rule 4).

        ``dpop_jkt`` (RFC 9449 §10.1) binds the authorization code this push
        will produce to a DPoP key before the browser ever sees a redirect, so
        the code cannot be exchanged by whoever intercepts it. Pass the RFC
        7638 SHA-256 thumbprint of the public key the token request will prove
        possession of; :func:`axiam_sdk._dpop.jwk_thumbprint_s256` computes it
        from a JWK. It is caller-supplied rather than derived because this SDK
        holds no DPoP key of its own (§21.9): it verifies proofs, it does not
        mint them. Omitted from the form entirely when ``None``.

        ``idp_hint`` (contract 1.65, §26.2 rule 8) is pushed in the form body as
        ``axiam_idp_hint`` — exactly once, and absent when ``None``. The redirect
        built from the ``request_uri`` never carries it: the server reads the
        pushed one. Validated for emptiness and length only (``ValueError``).

        Raises:
            AuthError: when the discovery document advertises no
                ``pushed_authorization_request_endpoint``.
            OAuthProtocolError: on any ``error`` the server returns.
        """
        config = configuration or self.oidc_discover()
        form = self._par_form(
            request=request,
            redirect_uri=redirect_uri,
            scope=scope,
            dpop_jkt=dpop_jkt,
            idp_hint=idp_hint,
        )
        url = self._par_url(config, tenant_id)
        http_request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(http_request)
        return self._build_pushed_request(response, configuration=config, request=request)

    def oidc_exchange(
        self,
        *,
        code: str,
        code_verifier: SecretStr | str,
        redirect_uri: str,
        nonce: str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=authorization_code``
        (CONTRACT.md §12.1) — exchange an authorization code for a token
        set, validating the returned ID token in full before returning
        (§12.4). On ANY §12.4 failure the whole token set is discarded and
        ``AuthError`` is raised with the matching reason code (§12.4
        rule 7) — the access/refresh token from the same response is never
        returned."""
        config = configuration or self.oidc_discover()
        form = self._exchange_form(
            code=code, code_verifier=code_verifier, redirect_uri=redirect_uri
        )
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        return self._handle_token_response(response, config, nonce, require_id_token=True)

    def oidc_refresh(
        self,
        *,
        refresh_token: SecretStr | str,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=refresh_token``
        (CONTRACT.md §12.1) — refresh an ``OidcTokenSet``.

        A **distinct operation** from :meth:`refresh`, which drives the
        cookie/opaque-token session path at ``POST /api/v1/auth/refresh``
        (§12.1 "``oidc_refresh`` vs ``refresh``") — the two are never
        merged, aliased, or made to fall back to one another. Concurrent
        ``oidc_refresh`` calls presenting the same refresh token (in the same
        effective tenant) collapse into exactly one wire call; a different
        token gets its own wire call and never waits on another's. It does not
        use the cookie-session refresh guard (§9 rule 7).

        The returned set's ``scope`` is the response's, which may be narrower
        than the original grant's: the server intersects the grant with the
        client's registration at every refresh, and drops the ID token once
        ``openid`` is gone (§12.1, contract 1.60). Read it from the result
        rather than assuming it is unchanged.
        """

        # Resolve the tenant once: the single-flight key and the wire request
        # both use this canonical value (§12.3 rule 4).
        tenant = self._canonical_oauth2_tenant_id(tenant_id)

        def do_refresh() -> OidcTokenSet:
            """Perform the actual ``refresh_token`` grant call. De-duplicated
            across concurrent callers of the same (tenant, refresh token) by the
            keyed single-flight coalescer below, which is this operation's guard;
            callers of a different key never wait on it (§9 rule 7)."""
            config = configuration or self.oidc_discover()
            form = self._refresh_form(refresh_token=refresh_token, scope=scope)
            url = self._token_endpoint_url(config, tenant)
            request = self._session.sync_client.build_request("POST", url, data=form)
            response = self._rest_send_sync(request)
            # No nonce: rule 6 does not apply to a refresh-issued ID token.
            return self._handle_token_response(response, config, None)

        result: OidcTokenSet = self._oidc_refresh_single_flight_sync.run(
            _refresh_flight_key(refresh_token, tenant), do_refresh
        )
        return result

    def login_client_credentials(
        self,
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=client_credentials``
        (CONTRACT.md §12.1) — service-account machine-to-machine login.
        Requests no ``openid`` scope, so the response carries no
        ``id_token``.

        Raises:
            AuthError: when no ``client_secret`` was configured — this
                grant cannot be performed by a public client.
        """
        config = configuration or self.oidc_discover()
        form = self._client_credentials_form(scope=scope)
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        # No nonce: rule 6 does not apply to this grant.
        return self._handle_token_response(response, config, None)

    def login_with_provider_id_token(
        self,
        provider: str,
        id_token: SecretStr | str,
        nonce: SecretStr | str,
        *,
        scopes: Sequence[str] | None = None,
        resource: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """Native sign-in with a provider ID token (CONTRACT.md §37): ``POST
        /oauth2/token`` with
        ``grant_type=urn:axiam:params:oauth:grant-type:provider-id-token``.

        For a mobile or desktop app that holds the ID token Google, Apple or
        Facebook's native SDK produced. This is **not** token exchange
        (:meth:`token_exchange` refuses ID tokens) and it never falls back to it
        or to a browser flow.

        Args:
            provider: The provider's UUID or its ``provider_slug`` — sent
                verbatim (no trimming, case folding or lookup). A provider
                *kind* name such as ``google`` is **not** accepted here unless
                the operator also chose it as the slug.
            id_token: The provider's ID token. Accepted as a ``SecretStr`` or a
                plain string and never logged, repr'd or kept.
            nonce: The **raw** nonce — the preimage whose SHA-256 hex the
                provider's SDK was given. Sent byte for byte: never hashed,
                never replaced by the token's own ``nonce`` claim, never
                generated here. :meth:`native_nonce` produces the pair.
            scopes: Optional scopes, space-joined. None means *no scopes* (the
                server then issues no ID token) — ``openid`` is **not** added;
                pass it to receive ``id_claims``.
            resource: Optional RFC 8707 resource indicator.
            tenant_id: The tenant UUID for the ``tenant_id`` query parameter,
                else the one this client has resolved (§12.3 rule 4).

        Returns:
            The ordinary :class:`~axiam_sdk.OidcTokenSet`. A returned ID token is
            validated under §12.4 with the raw ``nonce`` as the expected nonce;
            ``token_type`` is read from the response. Like
            :meth:`login_client_credentials` and :meth:`device_login`, the set is
            **returned, not adopted**.

        Never retried — not on a status, not on a transport failure: the
        provider's token is single-use across the deployment and the server may
        already have spent it. Every refusal of it is the one generic
        ``OAuthProtocolError`` ``invalid_grant`` (the causes are not told apart);
        recover with a **fresh** provider token and a **fresh** nonce.
        ``consent_required`` also means the token is spent. A transport failure
        after the request left is a ``NetworkError`` (indeterminate).

        Raises:
            ValueError: an empty ``provider``, ``id_token`` or ``nonce`` (or a
                ``nonce`` over 512 bytes), before any request.
            AuthError: no ``client_id`` configured, or no tenant UUID available
                (a slug-only client), before any request.
            OAuthProtocolError: any ``error`` the server returns.
            NetworkError: a transport failure, or a ``5xx`` without an
                ``OAuth2ErrorResponse`` body.
        """
        form = self._provider_id_token_form(
            provider=provider, id_token=id_token, nonce=nonce, scopes=scopes, resource=resource
        )
        resolved_tenant = self._resolve_oauth2_tenant_id(tenant_id)
        config = configuration or self.oidc_discover()
        url = self._token_endpoint_url(config, resolved_tenant)
        request = self._session.sync_client.build_request("POST", url, data=form)
        try:
            response = self._rest_send_sync(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport("login_with_provider_id_token", exc) from None
        # §12.4 rule 6 with the RAW nonce (§37.2 rule 8): AXIAM's own ID token
        # carries the request's nonce as sent, not its hash.
        return self._handle_token_response(response, config, _expose_secret(nonce))

    def device_authorize(
        self,
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> DeviceAuthorization:
        """``POST /oauth2/device_authorization`` (CONTRACT.md §14.1) — start
        the device grant and obtain the code pair.

        **The client authenticates as it is registered** (§14.1, contract
        1.62). A client built with a ``client_secret`` sends it as the
        ``client_secret`` form member -- never as ``Authorization: Basic``,
        whichever of ``client_secret_post`` and ``client_secret_basic`` it is
        registered for -- and a client built with a §6.1 certificate presents it
        on the connection. A **public** client (the usual device, which cannot
        keep a secret) is built with neither: it sends ``client_id`` and no
        credential, the server refuses a public client that sends one, and the
        SDK never refuses to call this for want of a secret.

        Raises:
            AuthError: when the discovery document advertises no
                ``device_authorization_endpoint``.
            OAuthProtocolError: ``error == "invalid_client"`` on a ``401``: an
                unknown client, a failed or missing credential, a credential sent
                by a public client, or a client that does not hold the grant's
                registration. Terminal, sent once, never refreshed (§14.2 rule 5).
        """
        config = configuration or self.oidc_discover()
        form = self._device_authorize_form(scope=scope)
        url = self._device_authorization_url(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        if response.status_code != httpx.codes.OK:
            raise error_from_oauth2_response(
                response.status_code, response, "device authorization request failed"
            )
        return decode(
            "device_authorize", lambda r: self._build_device_authorization(r.json()), response
        )

    def device_poll(
        self,
        *,
        device_code: SecretStr | str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with the device-code grant (§14.1) — **one**
        poll attempt.

        The raw single call, so an application driving its own loop (a UI
        rendering a countdown, say) can. The five RFC 8628 §3.5 answers
        surface as ``OAuthProtocolError`` — ``authorization_pending`` and
        ``slow_down`` included — so a hand-rolled loop sees exactly what
        :meth:`device_login` sees. Most callers want :meth:`device_login`.

        The poll names its client (``client_id``, on every poll) and
        authenticates it exactly as :meth:`device_authorize` does (§14.1,
        contract 1.62): the configured ``client_secret`` in the form body, never
        ``Authorization: Basic``; a public client sends none. A ``401``
        ``{"error": "invalid_client"}`` -- a failed or missing credential, a
        client that no longer holds the grant, or a client registered for
        sender-constrained tokens whose proof or certificate is missing -- is an
        :class:`~axiam_sdk.OAuthProtocolError` with ``error == "invalid_client"``:
        terminal, not retried, and not sent through the §9 refresh guard (§14.2
        rules 5 and 8). **This SDK generates no DPoP proofs** (§21.7.3: it
        verifies them, it holds no key of its own), so it cannot drive a client
        registered for DPoP-bound tokens; it surfaces that refusal as above.

        The status is read before the body (rules 6 and 9, contract 1.64): a ``5xx``
        is a :class:`~axiam_sdk.NetworkError` whatever it says, and any ``429`` is an
        :class:`~axiam_sdk.OAuthProtocolError` with ``error == "rate_limit_exceeded"``
        and ``retry_after_ms`` from ``Retry-After`` -- never ``slow_down``, which only
        a ``400`` is.

        A ``5xx`` or a transport failure is retried **inside** the poll under §16
        (at most three requests in all, §14.2 rule 6, §16.2; the ``Retry-After`` of a
        ``5xx`` is a floor); a ``429`` never is, and with ``retry_enabled=False`` a
        poll is one request. A bare ``device_poll`` has no deadline;
        :meth:`device_login` bounds the retries by the grant's ``expires_in``.
        """
        return self._device_poll(
            device_code=device_code,
            tenant_id=tenant_id,
            configuration=configuration,
            deadline=None,
        )

    def _device_poll(
        self,
        *,
        device_code: SecretStr | str,
        tenant_id: str | None,
        configuration: OidcConfiguration | None,
        deadline: Callable[[], float] | None,
    ) -> OidcTokenSet:
        """One device poll (§14.1) with an optional deadline for its in-poll §16 retry.

        ``deadline`` returns the seconds left before the grant's ``expires_in``:
        ``device_login`` passes it so that no retry is sent at or after it (§14.2
        rule 4); the public ``device_poll`` passes ``None``.
        """
        config = configuration or self.oidc_discover()
        form = self._device_poll_form(device_code=device_code)
        url = self._token_endpoint_url(config, tenant_id)

        def attempt(_: int) -> httpx.Response:
            """One §16 attempt: send, mapping a transport failure or a 5xx to ``NetworkError``."""
            request = self._session.sync_client.build_request("POST", url, data=form)
            try:
                response = self._rest_send_sync(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport("device_poll", exc) from None
            if response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR:
                raise error_from_http_status(
                    response.status_code, "token request failed", response=response
                )
            return response

        # §14.2 rule 6, §16.2: a 5xx or transport failure is retried inside the poll
        # (bounded by §16.1); a 429 is not -- the wait is the loop's (rule 9). The
        # answer is parsed outside the retry. No nonce: the device grant has none.
        response = retry_sync(
            attempt,
            operation="device_poll",
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
            deadline=deadline,
        )
        return self._handle_device_poll_response(response, config)

    @_send_mark.bound_to_session
    def device_login(
        self,
        on_user_code: Callable[[DeviceAuthorization], None],
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """The composed §14.3 helper: start the grant, hand the caller the
        user code, poll to completion.

        ``on_user_code`` is called with the :class:`DeviceAuthorization`
        **before the first poll** — §14.3 rule 2 requires the caller to have
        had the chance to display the code before polling begins. The SDK
        never prints it: what the device does with it (screen, QR code, e-ink
        panel) is the application's decision.

        Per §14.3 rule 4 (contract 1.7 errata) this SDK **returns** the token
        set rather than adopting it, matching its ``login_client_credentials``
        posture.

        Polling follows §14.2: the interval comes from the response;
        ``slow_down`` adds 5 s **permanently**; ``authorization_pending``
        loops; ``access_denied`` and ``expired_token`` raise distinct errors;
        polling stops at ``expires_in`` even if the server has not yet said
        ``expired_token``. A 5xx or transport failure mid-poll is **not**
        terminal (rule 6) — it is retried under §16 inside the poll (three
        requests in all, ``Retry-After`` a floor) and the loop then tries again
        at its interval -- or at the failure's ``Retry-After`` when that is longer,
        once -- because a server restart must not lose a grant the user has
        already approved. The deadline binds all of it (rule 4): no retry is
        sent, and no wait taken, at or after ``expires_in`` counted from
        ``device_authorize``'s return -- the loop then raises ``expired_token``.
        A ``429 rate_limit_exceeded`` is not terminal
        either (contract 1.64, rule 9): the loop waits its ``Retry-After`` as a
        minimum, capped at the deadline, counts it as one interval, leaves the
        interval unchanged and polls again.
        """
        config = configuration or self.oidc_discover()
        authorization = self.device_authorize(
            scope=scope, tenant_id=tenant_id, configuration=config
        )

        # The deadline runs from here (§14.2 rule 4): the callback below counts.
        schedule = PollSchedule(authorization.interval, authorization.expires_in, time.monotonic)

        # §14.3 rule 2 — before any polling.
        on_user_code(authorization)

        while True:
            if not schedule.tick():
                raise self._device_expired_error()
            time.sleep(schedule.wait_seconds)
            self._require_poll_allowed()
            try:
                return self._device_poll(
                    device_code=authorization.device_code,
                    tenant_id=tenant_id,
                    configuration=config,
                    deadline=schedule.remaining,
                )
            except Exception as exc:  # noqa: BLE001 - classified by §14.2
                if self._device_poll_absorb(exc, schedule):
                    continue
                raise

    def token_exchange(
        self,
        *,
        subject_token: SecretStr | str,
        subject_token_type: str,
        actor_token: SecretStr | str | None = None,
        scopes: Sequence[str] | None = None,
        audience: str | None = None,
        resource: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        client_ip: str | None = None,
    ) -> ExchangedToken:
        """``POST /oauth2/token`` with the RFC 8693 grant (CONTRACT.md §15.1)
        — exchange a token for a **narrower** one.

        What this method deliberately does *not* do:

        * **No default ``actor_token``** (§15.2 rule 1). Passing none asks for
          *impersonation*; the SDK will not quietly reuse the client's own
          session token as the actor and turn that into a delegation.
        * **``actor_token`` is yours to obtain** (§15.2 rule 9, contract 1.60).
          The token must have been issued to *this* exchanging client; the usual
          one is this client's own ``client_credentials`` token
          (``login_client_credentials().access_token``), whose ``sub`` becomes
          the issued token's ``act.sub``. Any other actor token -- another
          client's, a console sign-in, a service account's -- is answered
          ``400 invalid_request`` (``actor_token was not issued to the
          exchanging client``), which surfaces as an
          :class:`~axiam_sdk.OAuthProtocolError`, unchanged, not retried and not
          repaired by substituting a token of the SDK's own.
        * **No retry or downgrade on ``unauthorized_client``** (rule 2) — a
          registration fact an operator must fix.
        * **No auto-narrowing on ``invalid_scope``** (rule 3). The server
          refuses instead of silently narrowing precisely so the caller finds
          out here.
        * **No adoption** (rule 5). The returned token is handed onward in one
          outbound call; adopting it would silently re-privilege every
          subsequent call this client makes.

        A cross-tenant subject token answers ``invalid_grant``, identically to
        an expired one. The SDK does not try to tell them apart (§15.3): the
        server collapses them because distinguishing them is a
        tenant-enumeration signal.

        Args:
            subject_token_type: What kind of token ``subject_token`` is.
                ``None`` sends :data:`~axiam_sdk._oidc.ACCESS_TOKEN_TYPE`, the
                same-domain exchange of §15.1. To exchange a token from a
                **trusted external issuer** (§15.7), set this explicitly —
                normally to :data:`~axiam_sdk._oidc.JWT_TOKEN_TYPE`. The SDK
                never reads ``subject_token`` to decide the value: which kind
                of token you hold is something only you know, AXIAM refuses
                refresh and ID token types by name, and the SDK will not retry
                a refusal as a different type.
            client_ip: The end user's address as your backend saw it, one IPv4
                or IPv6 address with no port and no list (§15.2 rule 11), sent
                as ``axiam_client_ip``. It is your statement, not evidence: the
                server records it as ``client_ip_unverified`` and decides
                nothing from it. The SDK sends it as given, never fills it from
                a request header and does not log it.

        Raises:
            AuthError: when no ``client_secret`` was configured — client-side,
                with no wire call.
        """
        config = configuration or self.oidc_discover()
        form = self._token_exchange_form(
            subject_token=subject_token,
            subject_token_type=subject_token_type,
            actor_token=actor_token,
            scopes=scopes,
            audience=audience,
            resource=resource,
            client_ip=client_ip,
        )
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        return self._handle_exchange_response(response)

    # ------------------------------------------------------------------
    # CIBA (CONTRACT.md §33, contract 1.58)
    # ------------------------------------------------------------------

    def ciba_initiate(
        self,
        *,
        scope: str,
        login_hint: str | None = None,
        id_token_hint: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        acr_values: str | None = None,
        resource: str | None = None,
        delivery: CibaDelivery = "poll",
        client_notification_token: SecretStr | str | None = None,
        signer: CibaRequestSigner | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> CibaInitiateResponse:
        """``POST /oauth2/bc-authorize`` (CIBA Core §7, CONTRACT.md §33.1) --
        ask AXIAM to authenticate a user on another device.

        Exactly one of ``login_hint`` / ``id_token_hint``. ``delivery`` is the
        mode the client registered: ``"ping"`` requires a non-empty
        ``client_notification_token`` (the bearer AXIAM presents at the ping;
        keep it for :meth:`ciba_handle_ping`), ``"poll"`` takes none. Only the
        members you set are sent; there is no parameter for
        ``login_hint_token``, ``user_code`` or ``request_uri`` (§33.3 rule 3).
        ``binding_message`` and ``login_hint`` can be personal data and are
        never logged.

        With ``signer`` the request is sent as one signed JWT, the form
        carrying only the client authentication and ``request`` (§33.2) --
        required of a client that registered a signing algorithm, refused from
        one that did not.

        **Never retried** -- not on a transport error, a ``5xx`` or a ``429``
        (§33.7 rule 1): every accepted call stores a request and may notify a
        person. On a lost answer, let it expire and ask again deliberately.
        **A success proves nothing about the user** (§33.3 rule 4).

        Raises:
            AuthError: locally, when this client has no credential (neither
                ``client_secret`` nor a client certificate), or when discovery
                advertises no ``backchannel_authentication_endpoint``.
            ValidationError: locally, for both hints or neither, or a ping
                request without a token.
            OAuthProtocolError: the server's refusals, e.g.
                ``invalid_binding_message`` with its ``error_description``,
                or a ``429``'s ``rate_limit_exceeded``.
            NetworkError: a transport failure or an error status without an
                ``error`` member.
        """
        self._ensure_open()
        auth = self._ciba_client_auth("ciba_initiate")
        members = initiate_members(
            scope=scope,
            login_hint=login_hint,
            id_token_hint=id_token_hint,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            acr_values=acr_values,
            resource=resource,
            delivery=delivery,
            client_notification_token=client_notification_token,
        )
        config = configuration or self.oidc_discover()
        url = self._ciba_endpoint_url(config, tenant_id)
        form = initiate_form(members, auth, signer, config.issuer)
        request = self._session.sync_client.build_request("POST", url, data=form)
        try:
            response = self._rest_send_sync(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport("ciba_initiate", exc) from None
        return initiate_response(response)

    def ciba_poll(
        self,
        auth_req_id: SecretStr | str,
        *,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=urn:openid:params:grant-type:ciba``
        (CIBA Core §10.1, CONTRACT.md §33.1) -- **one** token request.

        The answers of §33.3 rule 6 surface as
        :class:`~axiam_sdk.OAuthProtocolError`: ``authorization_pending`` and
        ``slow_down`` (non-terminal), ``access_denied``
        (:class:`CibaAccessDeniedError`) and ``expired_token``
        (:class:`CibaExpiredTokenError`) -- two distinct terminal outcomes --
        and ``invalid_grant``. None is retried.

        Retried per §16 within the call on a transport failure, a ``5xx`` --
        whatever its body, ``500 {"error":"server_error"}`` included (§34.2
        P8) -- a ``408`` or a bodiless ``429``; never on another ``4xx``. A
        ``5xx`` that outlives §16 is a :class:`~axiam_sdk.NetworkError`. A ``200``'s
        ID token is validated as for every other grant (no nonce). **Store the
        returned tokens before anything else**: a request is redeemed once, and
        a second ``ciba_poll`` for it is ``invalid_grant`` (§33.7 rule 7).

        Raises:
            AuthError: locally, when this client has no credential.
        """
        return self._ciba_poll(
            auth_req_id,
            tenant_id=tenant_id,
            configuration=configuration,
            deadline=None,
            sleep=None,
        )

    def _ciba_poll(
        self,
        auth_req_id: SecretStr | str,
        *,
        tenant_id: str | None,
        configuration: OidcConfiguration | None,
        deadline: Callable[[], float] | None,
        sleep: Callable[[float], None] | None,
    ) -> OidcTokenSet:
        """One CIBA poll; ``ciba_await`` passes its deadline and clock so that no §16
        retry is sent at or after ``expires_in`` (§34.2 P10); ``ciba_poll`` passes none."""
        self._ensure_open()
        auth = self._ciba_client_auth("ciba_poll")
        config = configuration or self.oidc_discover()
        url = self._token_endpoint_url(config, tenant_id)
        form = poll_form(auth_req_id, auth)

        def attempt(_: int) -> OidcTokenSet | Exception:
            """One §16 attempt; a decisive failure is returned, not raised."""
            request = self._session.sync_client.build_request("POST", url, data=form)
            try:
                response = self._rest_send_sync(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport("ciba_poll", exc) from None
            if not response.is_success:
                error = ciba_poll_error(response)
                if isinstance(error, NetworkError) and status_is_retryable(response.status_code):
                    raise error
                return mark_terminal(error)
            try:
                wire = response.json()
            except ValueError:
                # The server may already have redeemed the request: never retried.
                return mark_terminal(NetworkError("ciba_poll: the response is not JSON"))
            return self._build_token_set(wire, config, None)

        outcome = retry_sync(
            attempt,
            operation="ciba_poll",
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
            deadline=deadline,
            sleep=sleep,
        )
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    @_send_mark.bound_to_session
    def ciba_await(
        self,
        initiated: CibaInitiateResponse,
        *,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        clock: CibaClock | None = None,
    ) -> OidcTokenSet:
        """Poll for ``initiated``'s outcome until it is decided or expires
        (§33.1, §33.7). Surfaces nothing to the user -- AXIAM notified them.

        * The first poll waits one ``interval``; polling earlier only earns
          ``slow_down`` and a longer wait.
        * ``slow_down`` adds 5 s to the interval, cumulatively and
          permanently; ``authorization_pending`` never lowers it.
        * A transport failure, ``5xx`` (with or without an ``error`` member)
          or ``429`` (``rate_limit_exceeded``) that outlived §16 is not
          terminal: the loop waits the interval -- or the failure's
          ``Retry-After`` when that is longer, once (§16.1, §33.7 rule 5) -- and
          polls again.
        * Polling stops at ``received_at + expires_in`` even if the server has
          not said ``expired_token``; :class:`CibaExpiredTokenError` is then
          raised locally, with no further request.

        Returns the token set without adopting it as this client's credential
        -- the posture of ``device_login`` and ``login_client_credentials``.
        In **ping** mode do not call this: call :meth:`ciba_poll` once from
        the ping handler (once more at ``interval`` if it answered
        ``authorization_pending`` / ``slow_down``), and fall back to this loop
        only once half of ``expires_in`` has passed without a ping (§33.7
        rule 6). ``clock`` is injectable (``now()`` / ``sleep()``).

        Raises:
            CibaAccessDeniedError: the user refused.
            CibaExpiredTokenError: nobody decided in time.
            OAuthProtocolError: ``invalid_grant`` or another terminal answer.
        """
        tick = clock or SystemCibaClock()
        config = configuration or self.oidc_discover()
        deadline = initiated.received_at + initiated.expires_in
        interval = initiated.interval if initiated.interval > 0 else DEFAULT_CIBA_INTERVAL_SECONDS
        floor = 0.0
        while True:
            wait = max(interval, floor)
            floor = 0.0
            if tick.now() + wait >= deadline:
                raise local_expiry()
            tick.sleep(wait)
            self._require_poll_allowed()
            try:
                return self._ciba_poll(
                    initiated.auth_req_id,
                    tenant_id=tenant_id,
                    configuration=config,
                    deadline=lambda: deadline - tick.now(),
                    sleep=lambda ms: tick.sleep(ms / 1000.0),
                )
            except Exception as exc:  # noqa: BLE001 - classified by §33.3 rule 6
                step = poll_step(exc)
                if step == "slow_down":
                    interval += CIBA_SLOW_DOWN_INCREMENT_SECONDS
                elif step == "terminal":
                    raise
                else:
                    # §16.1: a 5xx's Retry-After survives a declined in-poll retry
                    # (C164-48); the next wait is at least that, checked against the deadline.
                    retry_after_ms = getattr(exc, "retry_after_ms", None)
                    if retry_after_ms is not None:
                        floor = retry_after_ms / 1000.0

    # ------------------------------------------------------------------
    # RFC 7592 client configuration (CONTRACT.md §28.12, contract 1.53)
    # ------------------------------------------------------------------

    def read_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
    ) -> ClientRegistration:
        """``GET registration_client_uri`` (RFC 7592 §2.1, CONTRACT.md §28.12)
        — read this client's own registration.

        The result carries neither the token nor the client secret: the server
        never returns them on a read. It does carry every member an update
        needs, so the usual update is "read, change a field, update".

        ``registration_client_uri`` is used verbatim, query included, and only
        at this client's own origin (§28.12.2 rule 1). The token travels only as
        ``Authorization: Bearer`` on a session-free transport: no SDK cookie,
        access token, CSRF token or ``X-Tenant-ID``, and no redirect followed.

        Retried per §16 on a transport failure, a ``5xx``, a ``408`` or a
        bodiless ``429`` — never on another ``4xx``. A ``401 invalid_token`` (an
        unknown client, a wrong or rotated-away token, another tenant's client, a
        client with no token: the server never says which) is an
        :class:`~axiam_sdk.OAuthProtocolError` and never refreshes this client's
        session.

        Raises:
            ValidationError: locally, before any request, for a URI at another
                origin (§28.12.2 rule 1).
            OAuthProtocolError: for any answer carrying an ``error`` member.
            NetworkError: for a transport failure or an error status without one.
        """
        self._ensure_open()
        operation = "read_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)

        def attempt(_: int) -> ClientRegistration | Exception:
            """One §16 attempt; a decisive failure is returned, not raised."""
            request = registration_request("GET", url, registration_access_token)
            try:
                response = self._session.bare_sync_client.send(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport(operation, exc) from None
            if response.is_success:
                return decode_registration(response, operation)
            error = registration_error(response, operation)
            if isinstance(error, NetworkError) and status_is_retryable(response.status_code):
                raise error
            return error

        outcome = retry_sync(
            attempt, operation=operation, enabled=self._retry_enabled, telemetry=self._telemetry
        )
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def update_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
        metadata: ClientRegistration,
    ) -> ClientRegistration:
        """``PUT registration_client_uri`` (RFC 7592 §2.2, CONTRACT.md §28.12)
        — **replace** this client's registration, and receive a **rotated**
        token.

        ``metadata`` is the **whole** registration: a member it omits is a
        member the server deletes. Start from :meth:`read_client_registration`'s
        result, which carries every member (``jwks`` / ``jwks_uri`` and unknown
        members in ``extra`` included), and change what you mean to change. The
        SDK sets ``client_id`` to ``metadata.client_id`` and never sends
        ``registration_access_token``, ``registration_client_uri``,
        ``client_secret_expires_at``, ``client_id_issued_at`` or
        ``client_secret`` (§28.12.2 rule 4).

        **Persist the returned ``registration_access_token`` before doing
        anything else.** From the moment the server answers it is the only valid
        token: the one you presented is dead for every operation.

        **Never retried** — not on a transport error, not on a ``5xx``. An
        update that reached the server and lost its response has already rotated
        the token; repeating it with the old one is a ``401`` that locks you out
        of your own registration. On a lost answer, read the registration with
        the token you hold: a ``401`` means the update landed.

        Raises:
            ValidationError: locally, before any request (§28.12.2 rule 1).
            OAuthProtocolError: e.g. ``invalid_client_metadata``,
                ``invalid_redirect_uri``, ``invalid_token``.
            NetworkError: for a transport failure or an error status without
                an ``error`` member.
        """
        self._ensure_open()
        operation = "update_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)
        request = registration_request(
            "PUT", url, registration_access_token, metadata.update_body()
        )
        try:
            response = self._session.bare_sync_client.send(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport(operation, exc) from None
        return decode_registration(response, operation)

    def delete_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
    ) -> None:
        """``DELETE registration_client_uri`` (RFC 7592 §2.3, CONTRACT.md
        §28.12) — delete this client's registration. ``204`` returns ``None``.

        **Never retried**: a retry after a lost ``204`` would read ``401`` and
        report a successful deletion as a failure.

        Raises:
            ValidationError: locally, before any request (§28.12.2 rule 1).
            OAuthProtocolError: for any answer carrying an ``error`` member.
            NetworkError: for a transport failure or an error status without one.
        """
        self._ensure_open()
        operation = "delete_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)
        request = registration_request("DELETE", url, registration_access_token)
        try:
            response = self._session.bare_sync_client.send(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport(operation, exc) from None
        if not response.is_success:
            raise registration_error(response, operation)

    def uma_register_resource(self, pat: SecretStr | str, resource: ResourceSet) -> ResourceSet:
        """``POST /uma2/rreg/resource_set`` — register a resource set
        (CONTRACT.md §20.1).

        The returned ``id`` **is** the AXIAM resource id, directly usable as
        the ``resource_id`` of a later :meth:`uma_request_ticket`.
        """
        request = self._session.sync_client.build_request(
            "POST",
            self._uma_protection_url("/uma2/rreg/resource_set"),
            json=self._uma_resource_payload(resource),
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        wire = self._handle_uma_protection_response(response, "uma resource registration failed")
        return self._resource_set_from_wire(wire)

    def uma_read_resource(self, pat: SecretStr | str, resource_id: str) -> ResourceSet:
        """``GET /uma2/rreg/resource_set/{id}`` — read a resource set (§20.1)."""
        request = self._session.sync_client.build_request(
            "GET",
            self._uma_resource_url(resource_id),
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        wire = self._handle_uma_protection_response(response, "uma resource read failed")
        return self._resource_set_from_wire(wire)

    def uma_update_resource(
        self, pat: SecretStr | str, resource_id: str, resource: ResourceSet
    ) -> ResourceSet:
        """``PUT /uma2/rreg/resource_set/{id}`` — replace a resource set (§20.1).

        **The scope list is replaced, not merged** (§20.2 rule 8). Whatever
        ``resource.resource_scopes`` holds becomes the complete declared set;
        omitting a scope removes it, which is how a resource server drops an
        authority. This method performs no read-before-write.
        """
        request = self._session.sync_client.build_request(
            "PUT",
            self._uma_resource_url(resource_id),
            json=self._uma_resource_payload(resource),
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        wire = self._handle_uma_protection_response(response, "uma resource update failed")
        return self._resource_set_from_wire(wire)

    def uma_delete_resource(self, pat: SecretStr | str, resource_id: str) -> None:
        """``DELETE /uma2/rreg/resource_set/{id}`` — deregister (§20.1)."""
        request = self._session.sync_client.build_request(
            "DELETE",
            self._uma_resource_url(resource_id),
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        self._handle_uma_protection_response(response, "uma resource delete failed")

    def uma_list_resources(self, pat: SecretStr | str) -> list[str]:
        """``GET /uma2/rreg/resource_set`` — list the ids **this client**
        registered (§20.1).

        Not the tenant's whole resource tree: a protection scope does not
        entitle a caller to enumerate it.
        """
        request = self._session.sync_client.build_request(
            "GET",
            self._uma_protection_url("/uma2/rreg/resource_set"),
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        wire = self._handle_uma_protection_response(response, "uma resource list failed")
        return cast("list[str]", wire or [])

    def uma_request_ticket(
        self, pat: SecretStr | str, permissions: Sequence[RequestedPermission]
    ) -> SecretStr:
        """``POST /uma2/perm`` — mint a permission ticket (§20.1).

        Scope names are validated **here**, against each resource's declared
        set. Asking for an undeclared scope is a ``400``, not a denial — the
        two are different failures, and this SDK surfaces the distinction the
        server draws rather than flattening it.
        """
        body = [
            {"resource_id": p.resource_id, "resource_scopes": list(p.resource_scopes)}
            for p in permissions
        ]
        request = self._session.sync_client.build_request(
            "POST",
            self._uma_protection_url("/uma2/perm"),
            json=body,
            headers=self._uma_protection_headers(pat),
        )
        response = self._rest_send_sync(request)
        wire = cast(
            "dict[str, str]",
            self._handle_uma_protection_response(response, "uma ticket request failed"),
        )
        return SecretStr(wire["ticket"])

    def uma_exchange_ticket(
        self,
        *,
        ticket: SecretStr | str,
        claim_token: SecretStr | str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> RequestingPartyToken:
        """``POST /oauth2/token`` with the uma-ticket grant (§20.1) — exchange
        a ticket for an RPT.

        **This method never retries.** It issues exactly one request and is
        outside the §16 retry policy — not on ``5xx``, not on timeout, not on
        any transport failure (§20.2 rule 6). The ticket is consumed *before*
        the request is evaluated, so a failed exchange has already spent it: a
        retry cannot succeed, and under concurrency it is precisely the
        concurrent redemption a server whose storage engine this SDK cannot
        attest may admit twice (ilpanich/axiam#302). On failure, request a
        **new** ticket.

        What this method deliberately does *not* do:

        * **No default ``claim_token``** (rule 2) — it is required. Defaulting
          it to the resource server's own PAT would mint an RPT for the
          resource server instead of for the user.
        * **No auto-narrowing on ``access_denied``** (rule 3). A partial grant
          is refused whole; whether two-of-three permissions is useful is the
          application's judgement, not this SDK's.
        * **No adoption** (rule 4). The RPT is the *requesting party's* token.
          Adopting it would re-privilege every later call this client makes as
          that user.

        The four ticket refusals — unknown, expired, already used, wrong client
        — all answer ``invalid_grant`` with one message. This SDK does not try
        to tell them apart (§20.4): the server collapses them so a caller
        cannot probe for live ticket handles.

        Raises:
            AuthError: when no ``client_secret`` was configured — client-side,
                with no wire call.
        """
        config = configuration or self.oidc_discover()
        form = self._uma_ticket_form(ticket=ticket, claim_token=claim_token)
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        return self._handle_rpt_response(response)

    def logout_url(
        self,
        *,
        id_token: SecretStr | str,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> str:
        """Build the RP-initiated logout URL to redirect the user agent to
        (CONTRACT.md §12.7.2).

        Performs **no network I/O** beyond the discovery fetch the SDK caches
        anyway, and does **not** clear this client's own session: whether the
        local session ends is the application's decision — a backend holding a
        service-account session must not lose it because a *user* logged out.

        ``end_session_endpoint`` is read from discovery and never synthesised
        from the issuer (rule 1). ``post_logout_redirect_uri`` is passed
        through unvalidated against any local list (rule 3): the allow-list
        lives in the client's server-side registration, and a client-side copy
        would drift and reject a URI an operator had just registered.

        ``state`` is the caller's to generate and the caller's to check; the
        SDK never invents one, because the value only means something to the
        application that will receive it back.
        """
        config = configuration or self.oidc_discover()
        return self._logout_url_impl(
            config,
            id_token=id_token,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
        )

    def verify_logout_token(
        self,
        token: str,
        *,
        configuration: OidcConfiguration | None = None,
    ) -> VerifiedLogoutToken:
        """Verify a back-channel logout token the OP POSTed to this
        application's ``backchannel_logout_uri`` (CONTRACT.md §12.7.3).

        Every check exists because skipping it has a name:

        1. **Signature**, through the same §12.4 JWKS verifier the ID-token
           path uses — no second key-fetching path — with the same
           ``kid``-required discipline.
           From contract 1.69 the server signs every logout token with the
           header ``{"alg":"EdDSA","typ":"logout+jwt","kid":"<kid>"}``; the
           key is selected by that ``kid`` and nothing else. A token with no
           ``kid`` (a pre-1.69 server's) or an unknown one is refused with
           ``AuthError.reason == "unknown_kid"`` — no single-key fallback.
           §10.1 rules 10 and 11 (access-token ``typ`` / ``purpose``) do not
           apply on this path.
        2. **``iss``/``aud``**: a token minted for another RP is not accepted.
        3. **``events`` carries the back-channel-logout key.** This is what
           distinguishes a logout token from an ID token; skipping it means
           accepting a replayed ID token as a logout instruction.
        4. **``nonce`` is absent.** Back-Channel Logout 1.0 §2.4 forbids it,
           and its presence is the documented signature of an ID token being
           replayed. Rejected, not ignored.
        5. **At least one of ``sid``/``sub``** — a token naming neither
           identifies nothing.
        6. **``exp`` in the future, ``iat`` recent.**

        Returns:
            The ``sid``/``sub``/``jti`` the token names — never a bare
            ``bool``, because the RP has to know *which* session to end.
            **Dedup on ``jti`` yourself**: delivery is at-least-once, so a
            valid token legitimately arrives twice, and an SDK-side guard
            would have no durable store and would silently drop a real second
            logout after a restart.
        """
        config = configuration or self.oidc_discover()
        return self._verify_logout_token_impl(token, config)

    def introspect(
        self,
        *,
        token: SecretStr | str,
        token_type_hint: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> IntrospectionResult:
        """``POST /oauth2/introspect`` (RFC 7662, CONTRACT.md §12.1) — ask
        the server whether a token is active and, if so, for its metadata.
        Requires confidential-client credentials (§12.1 note 4). A ``401``
        here is a client-credential failure surfaced as
        ``OAuthProtocolError``; it never enters the §9 single-flight
        refresh guard (a client-credential failure is not a session
        expiry)."""
        config = configuration or self.oidc_discover()
        form = self._introspect_form(token=token, token_type_hint=token_type_hint)
        url = self._endpoint_url_for_introspect(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        return self._handle_introspect_response(response)

    def revoke(
        self,
        *,
        token: SecretStr | str,
        token_type_hint: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> None:
        """``POST /oauth2/revoke`` (RFC 7009, CONTRACT.md §12.1) — revoke
        an access or refresh token. Idempotent: any ``200`` (including for
        a token the server has never seen) is success (§12.1 note 5); only
        a ``401`` (client authentication failed) is an error."""
        config = configuration or self.oidc_discover()
        form = self._revoke_form(token=token, token_type_hint=token_type_hint)
        url = self._endpoint_url_for_revoke(config, tenant_id)
        request = self._session.sync_client.build_request("POST", url, data=form)
        response = self._rest_send_sync(request)
        self._handle_revoke_response(response)

    def sso_start(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> SsoStartResult:
        """``POST /api/v1/auth/federation/oidc/start`` (CONTRACT.md §12.1)
        — step 1 of first-time SSO against an upstream IdP. One tenant
        form and one org form must be resolvable, from the arguments or
        from the client's construction-time/resolved context (§5.1)."""
        body = self._sso_start_body(
            federation_config_id=federation_config_id,
            redirect_uri=redirect_uri,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
            org_id=org_id,
            org_slug=org_slug,
        )
        request = self._session.sync_client.build_request("POST", SSO_START_PATH, json=body)
        response = self._rest_send_sync(request)
        return self._handle_sso_start_response(response)

    @changes_credentials
    def sso_complete(
        self,
        *,
        state: str,
        code: str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/oidc/callback`` (CONTRACT.md
        §12.1) — step 2 of upstream SSO: consumes the single-use ``state``,
        provisions or links the user, and establishes the session via
        ``Set-Cookie`` (§4 cookie jar). §12.4 does not apply here — no ID
        token ever reaches the SDK on the federation path."""
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST",
            SSO_CALLBACK_PATH,
            json={"state": state, "code": code, **callback_members(callback_config_id, iss)},
        )
        response = self._rest_send_sync(request)
        return self._handle_sso_complete_response(response)

    def sso_providers(
        self,
        *,
        org_id: str | None = None,
        org_slug: str | None = None,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
    ) -> FederationProviderList:
        """``GET /api/v1/auth/federation/providers`` (CONTRACT.md §12.1) —
        which "Sign in with X" buttons to render for a workspace.

        The identifiers travel as **query** parameters; this is a ``GET``
        and sends no body.

        **An empty list is a success.** An unknown organization, a known one
        with nothing configured, and a request naming no workspace at all
        all answer ``200`` with an empty ``providers`` array (§12.1 note 9).
        Every one of them comes back as an ordinary result, and nothing here
        synthesises a not-found: the endpoint is deliberately shaped so it
        cannot be used to enumerate organization or tenant slugs, and an SDK
        that reintroduced the distinction would reintroduce the oracle. A
        caller learns it named the workspace wrongly at the start
        operations, where every failure is a uniform ``401``.

        For the same reason this is the one federation operation that does
        **not** refuse client-side when no workspace resolves.
        """
        params = self._sso_providers_params(
            org_id=org_id,
            org_slug=org_slug,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
        )
        request = self._session.sync_client.build_request("GET", SSO_PROVIDERS_PATH, params=params)
        response = self._rest_send_sync(request)
        return self._handle_sso_providers_response(response)

    def sso_start_oauth2(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> SsoStartResult:
        """``POST /api/v1/auth/federation/oauth2/start`` (CONTRACT.md
        §12.1) — step 1 of a login through a **plain-OAuth2** upstream
        (GitHub, Facebook, ``generic_oauth2``).

        Call this, rather than :meth:`sso_start`, exactly when the
        provider's ``protocol`` is ``OAuth2`` (§12.1 note 10). The server
        refuses a mismatch with ``400`` rather than accepting it silently,
        so a client that assumes OIDC fails on every GitHub button.

        PKCE is mandatory on this path and is generated and stored
        **server-side**; nothing about it appears in the request or the
        response (§12.1 note 11).

        A ``400`` here can mean the ``redirect_uri`` is not on an origin the
        deployment accepts (§12.1 rule 12a); it surfaces as
        :class:`~axiam_sdk.NetworkError` and is not retried.
        """
        body = self._sso_start_oauth2_body(
            federation_config_id=federation_config_id,
            redirect_uri=redirect_uri,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
            org_id=org_id,
            org_slug=org_slug,
        )
        request = self._session.sync_client.build_request("POST", SSO_OAUTH2_START_PATH, json=body)
        response = self._rest_send_sync(request)
        return self._handle_sso_start_oauth2_response(response)

    @changes_credentials
    def sso_complete_oauth2(
        self,
        *,
        state: str,
        code: str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/oauth2/callback`` (CONTRACT.md
        §12.1) — step 2 of a plain-OAuth2 login.

        The session arrives as ``Set-Cookie`` (§12.1 note 6) and is absorbed
        exactly as :meth:`sso_complete` absorbs it, so ``refresh()`` and
        ``logout()`` work afterwards.

        §12.4 does not apply: an ``OAuth2`` provider issues no ID token, so
        there is nothing to validate. The server authenticated the user by
        calling a configured userinfo endpoint with the access token it had
        just received — configuration and transport trust rather than
        cryptographic trust (§12.1 note 11).
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST",
            SSO_OAUTH2_CALLBACK_PATH,
            json={"state": state, "code": code, **callback_members(callback_config_id, iss)},
        )
        response = self._rest_send_sync(request)
        return self._handle_federation_session_response(response, "ssoCompleteOauth2")

    @changes_credentials
    def sso_complete_handoff(self, *, code: str) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/handoff`` (CONTRACT.md §12.1) —
        redeem the single-use code the SAML and Apple flows deliver.

        Those two protocols return **cross-site**, so the server cannot set
        ``SameSite=Strict`` session cookies on that response. It instead
        redirects the browser to the SPA's callback URL with an
        ``axiam_handoff`` query parameter (``HANDOFF_QUERY_PARAM``); this
        call posts that code back same-origin, and *this* response is the
        one that carries the cookies (§12.1 note 12).

        **The code is gone either way.** It is valid for
        ``HANDOFF_CODE_TTL_SECONDS`` seconds and redeemable **once**. Redeem
        it from the same origin, immediately, and never retry a failed
        redemption: a ``401`` is terminal, and this method makes exactly one
        wire call so that it cannot become a retry by accident. Unknown,
        expired and already-redeemed all answer the same ``401``,
        deliberately — telling them apart is not something a caller gets to
        do.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", SSO_HANDOFF_PATH, json={"code": code}
        )
        response = self._rest_send_sync(request)
        return self._handle_federation_session_response(response, "ssoCompleteHandoff")

    # ------------------------------------------------------------------
    # §24 WebAuthn / passkeys — the relying-party layer
    #
    # Python has no authenticator, so §24.6b's linked-API helper is
    # deliberately absent: §24.6b rule 2 forbids emulating one in software,
    # and a "credential" held in process memory is not a second factor. What
    # is here is the half that talks to AXIAM, plus §24.6a's JSON bridge —
    # which is what lets a Python service be the relying party for a ceremony
    # a handset ran.
    # ------------------------------------------------------------------

    def webauthn_step_up_start(self) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/step-up/start`` (contract 1.77, §24.1).

        A challenge for a passkey or security key of the signed-in account. Run the
        ceremony, then pass ``SecondFactorProof.webauthn(state_token=..., response=...)``
        as ``factor_proof`` of the change. It signs nobody in and changes no session.
        A ``401`` means no session, or no passkey or security key on the account.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_step_up_start")
        request = self._session.sync_client.build_request("POST", self._WA_STEP_UP_START)
        response = self._send_account_sync(request)
        return self._webauthn_challenge(response, "webauthn_step_up_start")

    def webauthn_register_start(self) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/register/start`` (CONTRACT.md §24.1).

        Requires a session — enrolling a passkey is something a signed-in user
        does to their own account — and refuses **client-side with no wire
        call** when there is none.

        A ``503`` means the tenant's attestation policy requires attestation
        and the FIDO metadata service has no usable snapshot. That is a server
        configuration state, not a transient failure, so §24.4 rule 2
        deliberately does **not** retry it.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_register_start")
        request = self._session.sync_client.build_request("POST", self._WA_REGISTER_START, json={})
        response = self._send_account_sync(request)
        return self._webauthn_challenge(response, "webauthn_register_start")

    def webauthn_register_finish(
        self,
        *,
        state_token: SecretStr | str,
        credential_name: str,
        response: dict[str, Any] | str,
        current_password: SecretStr | str | None = None,
        step_up_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> WebauthnCredential:
        """``POST /api/v1/auth/webauthn/register/finish`` (CONTRACT.md §24.1).

        ``response`` is either the parsed authenticator answer or the
        platform's own JSON string (§24.6a rule 2) — Android's
        ``registrationResponseJson``, a browser's ``credential.toJSON()``. It
        reaches the server unchanged either way: it is the input to a
        signature check over bytes this SDK did not produce.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_register_finish")
        body = self._webauthn_register_finish_body(
            state_token, credential_name, response, current_password, step_up_token, factor_proof
        )
        request = self._session.sync_client.build_request(
            "POST", self._WA_REGISTER_FINISH, json=body
        )
        return self._webauthn_credential(self._rest_send_sync(request))

    def webauthn_authenticate_start(self, *, challenge_token: SecretStr | str) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/authenticate/start`` (CONTRACT.md §24.1).

        The **second-factor** ceremony: it continues a ``login()`` that
        answered ``mfa_required`` with ``"webauthn"`` among its methods, and
        ``challenge_token`` is that result's ``mfa_token``.

        A different flow from :meth:`webauthn_discoverable_start`, not the same
        one with an optional argument — see §24.2 for why they cannot be
        merged.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", self._WA_AUTH_START, json={"challenge_token": _expose_token(challenge_token)}
        )
        response = self._rest_send_sync(request)
        return self._webauthn_challenge(response, "webauthn_authenticate_start")

    def webauthn_authenticate_finish(
        self, *, state_token: SecretStr | str, response: dict[str, Any] | str
    ) -> WebauthnLoginResult:
        """``POST /api/v1/auth/webauthn/authenticate/finish`` (CONTRACT.md §24.1).

        Leaves this client authenticated (§24.3 rule 1). That is not §14.3's
        "MAY adopt" posture: ``device_login`` mints tokens a caller may want to
        route elsewhere, and this is the SDK's own primary authentication —
        returning a token set without adopting it would make a passkey sign-in
        the one way to log in that does not log you in.
        """
        return self._webauthn_finish_sync(
            self._WA_AUTH_FINISH, state_token, response, "webauthn_authenticate_finish"
        )

    def webauthn_discoverable_start(
        self, *, workspace: WebauthnWorkspace | None = None
    ) -> WebauthnChallenge:
        """``POST .../authenticate/discoverable/start`` (CONTRACT.md §24.1).

        The **primary-factor** ceremony: nothing precedes it, the server sends
        an empty ``allowCredentials``, and the assertion itself identifies the
        user. The workspace still has to be named — a discoverable credential
        is resolved inside one tenant — but it comes from this client's own
        configuration unless overridden, and slugs are accepted.
        """
        self._ensure_open()
        body = self._webauthn_discoverable_body(workspace)
        request = self._session.sync_client.build_request(
            "POST", self._WA_DISCOVERABLE_START, json=body
        )
        response = self._rest_send_sync(request)
        return self._webauthn_challenge(response, "webauthn_discoverable_start")

    def webauthn_discoverable_finish(
        self, *, state_token: SecretStr | str, response: dict[str, Any] | str
    ) -> WebauthnLoginResult:
        """``POST .../authenticate/discoverable/finish`` (CONTRACT.md §24.1).

        Leaves this client authenticated (§24.3). Unlike its username-bound
        twin, this fires the server's ``login.post_auth`` reactor hook (§22.5):
        there was no password step for the event to have been fired at.
        """
        return self._webauthn_finish_sync(
            self._WA_DISCOVERABLE_FINISH, state_token, response, "webauthn_discoverable_finish"
        )

    @changes_credentials
    def _webauthn_finish_sync(
        self,
        path: str,
        state_token: SecretStr | str,
        response: dict[str, Any] | str,
        operation: str,
    ) -> WebauthnLoginResult:
        """The shared tail of both authentication ceremonies."""
        self._ensure_open()
        # §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and
        # this call changes the subject.
        self._on_credential_change()
        body = self._webauthn_finish_body(state_token, response, operation)
        request = self._session.sync_client.build_request("POST", path, json=body)
        http_response = self._rest_send_sync(request)
        result = self._webauthn_login_result(http_response, operation)
        # The server sets the same axiam_access/axiam_refresh/axiam_csrf triple
        # here as it does on a password login, so adoption is the same call.
        self._absorb_session_cookies()
        return result

    def webauthn_setup_register_start(self, *, setup_token: SecretStr | str) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/setup/register/start`` (CONTRACT.md
        §24.1, §25.2 rule 2 — contract 1.45).

        Enrols a passkey or security key as the account's **first** factor
        during the forced enrolment ``login()`` demanded — the WebAuthn twin
        of :meth:`mfa_setup_enroll`. Takes **no session**: the setup token
        from ``login()``'s ``mfa_setup_required`` outcome is the only
        credential, and it travels in the body. Unlike
        :meth:`webauthn_register_start`, this does **not** call the
        require-session guard and does **not** attach this client's own
        session credential — even one already configured (§24.8).
        """
        self._ensure_open()
        request = self._session._credential_free_request(
            "POST",
            self._WA_SETUP_REGISTER_START,
            self._webauthn_setup_register_start_body(setup_token),
        )
        response = self._session._send_sync_credential_free(request)
        return self._webauthn_challenge(response, "webauthn_setup_register_start")

    @changes_credentials
    def webauthn_setup_register_finish(
        self,
        *,
        setup_token: SecretStr | str,
        state_token: SecretStr | str,
        credential_name: str,
        response: dict[str, Any] | str,
    ) -> LoginResult:
        """``POST /api/v1/auth/webauthn/setup/register/finish`` (CONTRACT.md
        §24.1, §25.2 rule 2 — contract 1.45).

        Completes the login ``login()`` interrupted, exactly as
        :meth:`mfa_setup_confirm` does for TOTP: adopts credentials on success
        (§24.3's five rules apply verbatim, per §25.2 rule 2) and clears the
        §17 decision memo because the subject changed. Takes no session, for
        the same reason :meth:`webauthn_setup_register_start` does not — a
        second credential on a call whose only credential is meant to be the
        setup token invites a server that changes its mind about which to
        trust.

        A ``403`` here is the tenant's attestation policy refusing **this
        authenticator** — an AAGUID that is not allow-listed, a missing FIDO
        certification, a revoked status — and its message is surfaced
        verbatim (§24.4 rule 1): it is the only way the person holding the
        key learns that a different one would work.
        """
        self._ensure_open()
        # §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and
        # this call changes the subject.
        self._on_credential_change()
        body = self._webauthn_setup_register_finish_body(
            setup_token, state_token, credential_name, response
        )
        request = self._session._credential_free_request(
            "POST", self._WA_SETUP_REGISTER_FINISH, body
        )
        http_response = self._session._send_sync_credential_free(request)
        return self._handle_setup_register_finish_response(http_response)

    # ------------------------------------------------------------------
    # §25 Account lifecycle and MFA enrolment
    # ------------------------------------------------------------------

    def mfa_enroll(self) -> MfaEnrollment:
        """``POST /api/v1/auth/mfa/enroll`` (CONTRACT.md §25.1) — start
        voluntary TOTP enrolment for the signed-in user.

        Changes nothing about the current session. In particular it does
        **not** clear the §17 decision memo: the subject has not changed, and
        discarding a warm memo on an unrelated profile action costs a round
        trip on every check that follows (§25.2 rule 3).
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request("POST", self._AC_MFA_ENROLL, json={})
        return self._mfa_enrollment(self._send_account_sync(request), "mfa_enroll")

    def mfa_confirm(
        self,
        *,
        totp_code: str,
        current_password: SecretStr | str | None = None,
        step_up_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> bool:
        """``POST /api/v1/auth/mfa/confirm`` (CONTRACT.md §25.1) — activate the
        factor :meth:`mfa_enroll` offered.

        ``current_password`` (§5.2 rule 4) is the signed-in user's own
        password, sent only when given. The server requires it (``400``) when
        the account already has a confirmed second factor, and refuses a wrong
        one with ``401``, which counts toward the account's lockout; the
        request is issued exactly once either way.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "POST",
            self._AC_MFA_CONFIRM,
            json=self._mfa_confirm_body(totp_code, current_password, step_up_token, factor_proof),
        )
        return self._mfa_confirmed(self._rest_send_sync(request))

    # ------------------------------------------------------------------
    # §38 — linking a sign-in provider to the signed-in account
    # ------------------------------------------------------------------

    def list_my_provider_links(self) -> MyProviderLinks:
        """``GET /api/v1/users/me/federation-links`` (CONTRACT.md §38).

        The caller's linked providers and the providers their tenant offers.
        Requires a console sign-in (§38.1 rule 9): a token minted for an OAuth2
        client is refused ``403`` and no other credential is tried.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request("GET", self._FL_LIST)
        return self._parse_my_links(self._send_account_sync(request))

    def start_provider_link(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        current_password: SecretStr | str,
        invitation_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> ProviderLinkStart:
        """``POST /api/v1/users/me/federation-links/start`` (CONTRACT.md §38).

        Returns the provider's ``authorize_url`` and the ``state`` to bring
        back. This SDK does not open the URL (§38.1 rule 11): send the browser
        there, and at ``redirect_uri`` pass the returned ``state`` and ``code``
        to :meth:`complete_provider_link` **on this same client** -- the start
        response sets the browser-binding cookie into this client's cookie jar
        and the completion is refused ``401`` without it (rule 10).

        ``redirect_uri`` is sent verbatim and not validated. ``current_password``
        is the caller's own password (step-up; ``403`` for an account that has
        none); it and ``invitation_token`` are never logged. Issued exactly once
        (rule 12). Requires a console sign-in (rule 9).
        """
        self._ensure_open()
        self._require_signed_in()
        body = self._link_start_body(
            federation_config_id, redirect_uri, current_password, invitation_token, factor_proof
        )
        request = self._session.sync_client.build_request("POST", self._FL_START, json=body)
        return self._parse_link_start(self._rest_send_sync(request))

    def complete_provider_link(
        self,
        *,
        state: str,
        code: SecretStr | str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> FederationLinkResult:
        """``POST /api/v1/users/me/federation-links/complete`` (CONTRACT.md §38).

        ``state`` and ``code`` are what the provider returned to the
        application's ``redirect_uri``. ``already_linked=True`` is a success
        (§38.1 rule 12); show the person ``result.link.external_account``
        (rule 13). A ``409`` means the identity is linked to another account and
        is raised as it is: it is never turned into an unlink and re-link.
        """
        self._ensure_open()
        self._require_signed_in()
        body = self._link_complete_body(state, code, callback_config_id, iss)
        request = self._session.sync_client.build_request("POST", self._FL_COMPLETE, json=body)
        return self._parse_link_result(self._rest_send_sync(request), "complete_provider_link")

    def unlink_provider(
        self,
        *,
        link_id: str,
        current_password: SecretStr | str,
        factor_proof: SecondFactorProof | None = None,
    ) -> None:
        """``DELETE /api/v1/users/me/federation-links/{link_id}`` (CONTRACT.md §38).

        The password travels as a JSON body on the ``DELETE``. ``409`` means
        removing the link would leave the account with no way to sign in.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "DELETE",
            self._link_path(link_id),
            json=self._link_unlink_body(current_password, factor_proof),
        )
        self._parse_unlinked(self._rest_send_sync(request))

    def start_provider_link_step_up(self, *, link_id: str, redirect_uri: str) -> ProviderLinkStart:
        """``POST /api/v1/users/me/federation-links/step-up/start`` (contract 1.75).

        Starts a new sign-in at a provider that is already linked, to confirm a
        change without a password. Send the browser to ``authorize_url`` and
        complete **on this same client** with
        :meth:`complete_provider_link_step_up`: the start sets the browser-binding
        cookie. Issued exactly once. A ``403`` with ``error``
        ``step_up_unavailable`` says why in ``reason_code``.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "POST",
            self._FL_STEP_UP_START,
            json={"link_id": link_id, "redirect_uri": redirect_uri},
        )
        return self._parse_link_start(self._rest_send_sync(request), "start_provider_link_step_up")

    def complete_provider_link_step_up(
        self,
        *,
        state: str,
        code: SecretStr | str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> ProviderLinkStepUp:
        """``POST /api/v1/users/me/federation-links/step-up/complete`` (contract 1.75).

        Returns the ``step_up_token`` to pass, as ``LinkProof.step_up_token``, to one
        start, unlink or accept. Issued exactly once.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "POST",
            self._FL_STEP_UP_COMPLETE,
            json=self._link_complete_body(state, code, callback_config_id, iss),
        )
        return self._parse_step_up(self._rest_send_sync(request))

    def start_provider_link_with_proof(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        proof: LinkProof,
        invitation_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> ProviderLinkStart:
        """:meth:`start_provider_link` with a :class:`LinkProof` in place of the password
        (contract 1.75). Issued exactly once."""
        self._ensure_open()
        self._require_signed_in()
        body = self._link_proof_start_body(
            federation_config_id, redirect_uri, proof, invitation_token, factor_proof
        )
        request = self._session.sync_client.build_request("POST", self._FL_START, json=body)
        return self._parse_link_start(
            self._rest_send_sync(request), "start_provider_link_with_proof"
        )

    def unlink_provider_with_proof(
        self, *, link_id: str, proof: LinkProof, factor_proof: SecondFactorProof | None = None
    ) -> None:
        """:meth:`unlink_provider` with a :class:`LinkProof` in place of the password
        (contract 1.75). Issued exactly once."""
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "DELETE",
            self._link_path(link_id),
            json={**proof._body(), **proof_members(factor_proof=factor_proof)},
        )
        self._parse_unlinked(self._rest_send_sync(request), "unlink_provider_with_proof")

    def get_provider_link_offer(self, *, offer: SecretStr | str) -> ProviderLinkOffer:
        """``POST /api/v1/auth/federation/link-offer`` (contract 1.75, §38.3).

        Who the offer of a refused sign-in would link. No session is needed, but the
        offer works only on the client (cookie jar) of that sign-in. An offer that is
        gone raises ``AuthError`` with ``reason_code`` ``link_offer_invalid``.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", self._FL_OFFER, json=self._link_offer_body(offer)
        )
        return self._parse_link_offer(self._rest_send_sync(request))

    def decline_provider_link_offer(self, *, offer: SecretStr | str) -> None:
        """``POST /api/v1/auth/federation/link-offer/decline`` (contract 1.75).

        Drops the offer; succeeds too when it is already gone. No session is needed.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", self._FL_OFFER_DECLINE, json=self._link_offer_body(offer)
        )
        self._parse_declined(self._rest_send_sync(request))

    def accept_provider_link_offer(
        self,
        *,
        offer: SecretStr | str,
        proof: LinkProof | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> FederationLinkResult:
        """``POST /api/v1/users/me/federation-links/offer/complete`` (contract 1.75).

        Links the offered identity to the signed-in account. Call it after an ordinary
        sign-in (MFA included) on the client of the refused sign-in. Pass ``proof``
        when a ``403`` asks for it (``reason_code`` ``current_password``, or ``error``
        ``step_up_required``). A ``409`` with ``reason_code``
        ``signed_in_to_another_account`` leaves the offer usable. Issued exactly once;
        show the person ``result.link.external_account``.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "POST", self._FL_OFFER_COMPLETE, json=self._link_offer_body(offer, proof, factor_proof)
        )
        return self._parse_link_result(self._rest_send_sync(request), "accept_provider_link_offer")

    def mfa_setup_enroll(self, *, setup_token: SecretStr | str) -> MfaEnrollment:
        """``POST /api/v1/auth/mfa/setup/enroll`` (CONTRACT.md §25.1) — start
        the enrolment a ``login()`` demanded.

        Reached when ``login()`` returns ``mfa_setup_required``: the tenant
        requires MFA and this account has none. There is no session yet — the
        setup token *is* the credential.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", self._AC_MFA_SETUP_ENROLL, json={"setup_token": _expose_token(setup_token)}
        )
        return self._mfa_enrollment(self._rest_send_sync(request), "mfa_setup_enroll")

    @changes_credentials
    def mfa_setup_confirm(self, *, setup_token: SecretStr | str, totp_code: str) -> LoginResult:
        """``POST /api/v1/auth/mfa/setup/confirm`` (CONTRACT.md §25.1) — finish
        forced enrolment and, with it, the login that was interrupted.

        Adopts credentials exactly as ``login()`` does, because it *is* the
        completion of a login (§25.2 rule 2).
        """
        self._ensure_open()
        self._on_credential_change()
        request = self._session.sync_client.build_request(
            "POST",
            self._AC_MFA_SETUP_CONFIRM,
            json={"setup_token": _expose_token(setup_token), "totp_code": totp_code},
        )
        return self._handle_login_response(self._rest_send_sync(request))

    def verify_email(self, *, token: SecretStr | str, tenant_id: str) -> None:
        """``POST /api/v1/auth/verify-email`` (CONTRACT.md §25.1).

        Unauthenticated: a user whose address is unverified may have no session
        at all. ``tenant_id`` is a **body** field here — this is not an
        ``/oauth2/*`` endpoint, so §12.1 rule 2's query-parameter convention
        does not reach it.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST",
            self._AC_VERIFY_EMAIL,
            json={"token": _expose_token(token), "tenant_id": tenant_id},
        )
        self._expect_no_content(self._rest_send_sync(request), "verify_email")

    def resend_verification(self, *, email: str, tenant_id: str) -> None:
        """``POST /api/v1/auth/resend-verification`` (CONTRACT.md §25.1) — the
        **unauthenticated** resend, for a caller with no session.

        **Returns normally whatever the outcome.** The address may not exist,
        may already be verified, or may be over the daily limit, and this
        answers identically in all of them, because it takes an address from an
        anonymous caller and anything else is an oracle for which addresses have
        accounts (§25.7).

        A caller that *is* signed in wants :meth:`resend_own_verification`,
        which says which of those happened. Do not reach for this one because it
        is the name you already knew.
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "POST", self._AC_RESEND_VERIFICATION, json={"email": email, "tenant_id": tenant_id}
        )
        self._expect_no_content(self._rest_send_sync(request), "resend_verification")

    def resend_own_verification(self) -> None:
        """``POST /api/v1/users/me/resend-verification`` (CONTRACT.md
        §25.1, §25.7) — resend the **signed-in caller's own** verification mail,
        and say what happened.

        Takes no address. The server reads it off the caller's own record, and
        this signature deliberately offers no way to name a different one: a
        parameter here would let an authenticated session mail an arbitrary
        address.

        Unlike :meth:`resend_verification` this reports the outcome, because the
        caller is signed in to the account it is asking about and none of the
        outcomes tells it anything it did not already know:

        * returns — a token was minted and the mail **enqueued**. Delivery is
          asynchronous and can still fail at the provider; a queue that accepts
          everything in front of one that rejects it looks exactly like this
          succeeding.
        * :class:`~axiam_sdk.ConflictError` (from ``409``) — already verified,
          or the account is in a state that must not be sent a live token.
        * :class:`~axiam_sdk.NetworkError` (from ``429``) — the daily limit.

        §25.7 rule 2 forbids falling back to the unauthenticated endpoint on
        either of those, and this SDK does not: the fallback would turn both
        failures back into a normal return and restore the bug this operation
        exists to fix, with an extra round-trip.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.sync_client.build_request(
            "POST", self._AC_RESEND_OWN_VERIFICATION, json={}
        )
        self._expect_no_content(self._send_account_sync(request), "resend_own_verification")

    def request_password_reset(
        self,
        *,
        email: str,
        org_slug: str | None = None,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
    ) -> None:
        """``POST /api/v1/auth/reset`` (CONTRACT.md §25.1) — ask for a reset
        mail.

        **Returns normally whether or not the address exists**, and this SDK
        exposes no way to tell the two apart. That is not an omission to
        improve on: a client that surfaced a "no such user" state — even one
        inferred from timing — would turn the endpoint into the account
        enumeration oracle its uniform response exists to prevent (§25.4).
        """
        self._ensure_open()
        body = self._password_reset_body(
            email=email, org_slug=org_slug, tenant_id=tenant_id, tenant_slug=tenant_slug
        )
        request = self._session.sync_client.build_request("POST", self._AC_RESET, json=body)
        self._expect_no_content(self._rest_send_sync(request), "request_password_reset")

    def password_reset_context(self, *, token: SecretStr | str) -> PasswordResetContext:
        """``GET /api/v1/auth/reset/context`` (CONTRACT.md §25.1) — the OPAQUE
        policy for the account a reset token belongs to.

        Call this before :meth:`confirm_password_reset` on any tenant that
        might have §23 enabled: the client has to build a registration record,
        and building one needs parameters it cannot know before it has a token
        to ask with. Sending a plaintext password to a tenant in
        ``opaque_mode: required`` is refused, and refused late (§25.4 rule 1).
        """
        self._ensure_open()
        request = self._session.sync_client.build_request(
            "GET", self._AC_RESET_CONTEXT, params={"token": _expose_token(token)}
        )
        try:
            response = self._rest_send_sync(request)
        except httpx.HTTPError:
            response = None
        # Raised outside the ``except`` block: the transport's error holds the URL, token included.
        if response is None:
            raise NetworkError("password_reset_context: the request failed")
        return self._reset_context(response)

    def confirm_password_reset(
        self,
        *,
        token: SecretStr | str,
        new_password: SecretStr | str,
        tenant_id: str,
        opaque: dict[str, Any] | None = None,
    ) -> None:
        """``POST /api/v1/auth/reset/confirm`` (CONTRACT.md §25.1)."""
        self._ensure_open()
        body = self._password_reset_confirm_body(
            token=token, new_password=new_password, tenant_id=tenant_id, opaque=opaque
        )
        request = self._session.sync_client.build_request("POST", self._AC_RESET_CONFIRM, json=body)
        self._expect_no_content(self._rest_send_sync(request), "confirm_password_reset")


def _expose_token(value: SecretStr | str) -> str:
    """Unwrap a ``SecretStr`` at the point of handing it to the transport."""
    return value.get_secret_value() if isinstance(value, SecretStr) else value


def _null_logger() -> logging.Logger:
    """An injectable stdlib logger with a NullHandler attached, OFF by
    default (D-15) — silent unless the consuming app configures logging."""
    logger = logging.getLogger("axiam_sdk")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger
