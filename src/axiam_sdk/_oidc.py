"""Shared, transport-agnostic OIDC/SSO relying-party logic (CONTRACT.md §12).

``_OidcMixin`` holds every part of the nine §12 operations that does NOT
touch the network: request/form-body building, response parsing, the
discovery cache, PKCE/state/nonce generation (``oidc_begin`` performs no I/O
at all), ID-token validation orchestration, and tenant/client-credential
resolution. :class:`~axiam_sdk._client.AxiamClient` and
:class:`~axiam_sdk._async_client.AsyncAxiamClient` each add only the actual
``httpx`` send call around these helpers — mirrors the existing
``_login_body``/``_handle_login_response`` split in ``_client.py``, so sync
and async never duplicate logic (CONTRACT.md §12 "MUST be built on the SDK's
existing machinery ... No SDK may fork, duplicate, or re-implement any of
them for §12").

Reuse, not reimplementation:

* transport + §2 error mapping + §3 CSRF + §4 cookie jar + §5 tenant header
  + §6 TLS -> the existing ``_Session`` (``_session.py``);
* §7/§12.5 redaction -> ``pydantic.SecretStr`` (already this SDK's
  ``Sensitive`` equivalent);
* §9 single-flight refresh -> ``RefreshGuard`` for the cookie session;
  ``oidc_refresh`` has its own guard, the per-token keyed coalescers below;
* §12.4 signature verification -> ``_jwks.JwksVerifier``, extended (never
  forked) via its new public ``get_signing_key`` method.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import httpx
from pydantic import SecretStr

from axiam_sdk._ciba import handle_ping
from axiam_sdk._decode import reads_answer
from axiam_sdk._errors import (
    AuthError,
    NetworkError,
    OAuthProtocolError,
    error_from_http_status,
    error_from_oauth2_response,
    retry_after_ms_of,
)
from axiam_sdk._federation_links import _federation_sign_in_failure
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._models import (
    AuthorizationRequest,
    DeviceAuthorization,
    ExchangedToken,
    FederationProviderList,
    IntrospectionResult,
    OidcConfiguration,
    OidcTokenSet,
    ProviderNonce,
    PushedAuthorizationRequest,
    RequestingPartyToken,
    ResourceSet,
    SsoCompleteResult,
    SsoStartResult,
    UmaChallenge,
    VerifiedLogoutToken,
)
from axiam_sdk._oidc_idtoken import id_token_auth_error, resolve_clock_skew_sec, validate_id_token
from axiam_sdk._oidc_pkce import (
    CODE_CHALLENGE_METHOD_S256,
    compute_code_challenge,
    generate_code_verifier,
    native_nonce_pair,
    random_url_safe_token,
)
from axiam_sdk._paths import path_segment
from axiam_sdk._url_policy import is_allowed_url

if TYPE_CHECKING:
    import logging

    from axiam_sdk._url_policy import is_allowed_url
from axiam_sdk._session import _Session

#: Path of the OIDC discovery document, relative to the client base URL.
DISCOVERY_PATH = "/.well-known/openid-configuration"

#: Path of the federation SSO step-1 endpoint.
SSO_START_PATH = "/api/v1/auth/federation/oidc/start"

#: Path of the federation SSO step-2 (callback) endpoint.
SSO_CALLBACK_PATH = "/api/v1/auth/federation/oidc/callback"

#: Path of the public provider-listing endpoint (contract 1.38).
SSO_PROVIDERS_PATH = "/api/v1/auth/federation/providers"

#: Path of the plain-OAuth2 federation step-1 endpoint (contract 1.38).
SSO_OAUTH2_START_PATH = "/api/v1/auth/federation/oauth2/start"

#: Path of the plain-OAuth2 federation step-2 (callback) endpoint (contract 1.38).
SSO_OAUTH2_CALLBACK_PATH = "/api/v1/auth/federation/oauth2/callback"

#: Path of the handoff-code redemption endpoint (contract 1.38).
SSO_HANDOFF_PATH = "/api/v1/auth/federation/handoff"

PROTOCOL_OIDC_CONNECT = "OidcConnect"
"""``protocol`` value selecting ``sso_start`` (CONTRACT.md §12.1 note 10)."""

PROTOCOL_OAUTH2 = "OAuth2"
"""``protocol`` value selecting ``sso_start_oauth2`` (§12.1 note 10)."""

PROTOCOL_SAML = "Saml"
"""``protocol`` value selecting the SAML login endpoint, which is **not** a
§12 vocabulary operation (§12.1 note 10)."""

HANDOFF_QUERY_PARAM = "axiam_handoff"
"""The query parameter the server delivers a handoff code in, on the SPA's
own callback URL (CONTRACT.md §12.1 note 12)."""

HANDOFF_CODE_TTL_SECONDS = 60
"""How long a handoff code is valid (§12.1 note 12). It exists to survive one
redirect. Redeem it immediately, once."""

#: Minimum — and default — discovery-cache TTL. CONTRACT.md §12.3 rule 6
#: sets a floor of 5 minutes; a smaller configured value is raised to it.
MIN_DISCOVERY_TTL_SECONDS = 300.0

DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
"""``grant_type`` of the device access-token request (RFC 8628 §3.4)."""

DEFAULT_POLL_INTERVAL_SECONDS = 5
"""Polling interval used when the authorization response omits ``interval``
(RFC 8628 §3.2, §14.2 rule 2). An SDK MUST NOT hard-code a faster floor."""

SLOW_DOWN_INCREMENT_SECONDS = 5
"""Seconds added to the polling interval on each ``slow_down`` (§14.2
rule 1). The increase is permanent and cumulative."""

TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
"""``grant_type`` of an RFC 8693 exchange."""

PROVIDER_ID_TOKEN_GRANT_TYPE = "urn:axiam:params:oauth:grant-type:provider-id-token"
"""``grant_type`` of a native sign-in with a provider ID token (CONTRACT.md §37).
Not token exchange: ``token_exchange`` refuses ID tokens by name and by shape."""

AUTHORIZE_IDP_HINT_PARAM = "axiam_idp_hint"
"""The authorization-request query parameter / pushed-body field that names the
provider to sign in with (CONTRACT.md §12.1 ``idp_hint``, §26.2 rule 8). There is
no ``kc_idp_hint`` alias."""

IDP_HINT_MAX_BYTES = 256
"""Upper bound, in UTF-8 bytes, of an ``idp_hint`` (CONTRACT.md §12.1)."""

PROVIDER_ID_TOKEN_NONCE_MAX_BYTES = 512
"""The server's bound on the raw ``nonce`` of a native sign-in (§37.2 rule 4)."""

ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
"""The ``actor_token_type`` this SDK sends, and the ``subject_token_type`` a
caller names for the same-domain exchange of §15.1.

There is no default: the type is a **required** argument of ``token_exchange``.
"""

JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
"""A JWT from a trusted external issuer — the cross-domain exchange of §15.7.

Pass it as ``subject_token_type`` to exchange a partner IdP's token. AXIAM also
accepts :data:`ACCESS_TOKEN_TYPE` for an external issuer, and refuses refresh
and ID token types **by name**.
"""

UMA_TICKET_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:uma-ticket"
"""``grant_type`` of the UMA ticket grant (UMA 2.0 §3.3.1, CONTRACT.md §20.1)."""

UMA_PROTECTION_SCOPE = "uma_protection"
"""The scope that makes an access token a Protection API Token (§20.2 rule 1)."""

UMA_CLAIM_TOKEN_FORMAT = "urn:ietf:params:oauth:token-type:access_token"
"""The only ``claim_token_format`` AXIAM v1 accepts (§20.2 rule 2)."""


def uma_parse_challenge(header: str) -> UmaChallenge | None:
    """Parse a ``WWW-Authenticate: UMA …`` header value (CONTRACT.md §20.3).

    **This deliberately does not exchange the ticket.** Parsing a challenge and
    acting on it are separate decisions: the ``as_uri`` names an authorization
    server the caller has not necessarily chosen to trust, and auto-exchanging
    would send the requesting party's ``claim_token`` to whatever host answered
    the 403. The caller decides.

    Returns ``None`` when the header is not a UMA challenge.
    """
    trimmed = header.strip()
    if not trimmed.startswith("UMA"):
        return None
    rest = trimmed[3:]
    # "UMA" alone is a valid, if useless, challenge; anything else must be
    # separated by whitespace so `UMAX realm="…"` is not read as UMA.
    if rest and not rest[0].isspace():
        return None

    fields: dict[str, str] = {}
    for part in rest.split(","):
        key, sep, value = part.partition("=")
        if not sep:
            continue
        fields[key.strip()] = value.strip().strip('"')

    ticket = fields.get("ticket")
    return UmaChallenge(
        realm=fields.get("realm"),
        as_uri=fields.get("as_uri"),
        ticket=SecretStr(ticket) if ticket is not None else None,
    )


def uma_challenge_header(realm: str, as_uri: str, ticket: SecretStr | str) -> str:
    """Format a ``WWW-Authenticate: UMA`` header value (§20.3, emit half).

    The resource-server side: having obtained a ticket from
    ``uma_request_ticket``, tell the caller where to redeem it.
    """
    return f'UMA realm="{realm}", as_uri="{as_uri}", ticket="{_expose_secret(ticket)}"'


def assert_usable_mtls_alias(alias: str, replaces: str | None) -> None:
    """Refuse an ``mtls_endpoint_aliases`` entry that cannot carry a client
    certificate (CONTRACT.md §21.3.1 vector C, contract 1.43).

    Falling back to the top-level endpoint looks like the safe answer and is
    the dangerous one: the caller asked to authenticate with a certificate, the
    operator published something unusable, and sending the certificate to the
    front-channel host authenticates nothing while appearing to work.

    Two defects, each a refusal on its own:

    * **Not an absolute URL.** A relative alias resolves against nothing the
      client holds, and the base that might seem obvious — the issuer's host —
      is precisely the host the alias exists to name a different one from.
    * **A scheme weaker than the endpoint it replaces.** An alias substitutes
      for exactly one top-level endpoint, so that is what it is compared
      against: ``https`` → ``http`` is a downgrade, while ``http`` → ``http``
      is a development deployment, which AXIAM's own ``build_mtls_aliases``
      supports and this suite's harness is.

    Raises :class:`~axiam_sdk.AuthError`, not ``NetworkError``: nothing failed
    in transport — the server published a document this client cannot use, the
    same taxonomy as a document advertising no endpoint at all. It also matters
    operationally, because §16.3 retries ``NetworkError`` and only
    ``NetworkError``: a permanent, deterministic misconfiguration routed through
    that type would be attempted three times and reported as a transient one.
    """
    parts = urlsplit(alias)
    if not parts.scheme or not parts.netloc:
        raise AuthError(
            f"mtls_endpoint_aliases publishes {alias!r}, which is not an absolute URL. "
            "Refusing rather than falling back to the top-level endpoint: this call "
            "presents a client certificate, and sending it to the front-channel host "
            "would authenticate nothing while appearing to work."
        )
    replaced_is_tls = replaces is not None and urlsplit(replaces).scheme == "https"
    if replaced_is_tls and parts.scheme != "https":
        raise AuthError(
            f"mtls_endpoint_aliases publishes {alias!r}, whose scheme is "
            f"{parts.scheme!r}, in place of an https endpoint. That is a downgrade, and "
            "mutual TLS over cleartext is a contradiction; refusing rather than falling "
            "back to the top-level endpoint."
        )


def _discovered(endpoint: str, member: str) -> str:
    """``endpoint`` if a request may go to it (§6): each discovered address is judged by
    itself, so one refused member fails its own operations only.

    Raises:
        AuthError: naming the discovery document's ``member``.
    """
    if not is_allowed_url(endpoint):
        raise AuthError(
            f"the discovery document's {member} is not an https URL (http only on a loopback "
            "host; CONTRACT.md §6), so no request is sent to it"
        )
    return endpoint


def _is_text(value: object) -> bool:
    """Whether a claim is a non-empty string."""
    return isinstance(value, str) and bool(value)


@dataclass(frozen=True)
class UmaChallenger:
    """A configured ``WWW-Authenticate: UMA`` challenge emitter (§20.3, emit half).

    Hand one to :func:`axiam_sdk.fastapi.require_access` (or Django's
    ``@require_access``) and a denial stops being a bare 403: the guard mints a
    fresh permission ticket for the pairs the caller lacked and returns it in
    the header, so a UMA-aware client knows where to go for authority instead of
    only being told "no".

    **Opt-in, and deliberately so.** Emitting a challenge means minting a
    credential — a wire call to the Protection API, and a live ticket, produced
    on a path the caller did not explicitly request. A guard that did that on
    every denial by default would turn each unauthorized request into a
    Protection API call, which is a denial-of-service amplifier pointed at your
    own authorization server.

    **Failure is not escalation.** If minting fails — the PAT expired, the
    Protection API is down, the resource declares none of the requested scopes —
    the denial still surfaces as an ordinary 403 without a challenge. A caller
    who was going to be refused is refused either way; letting a Protection API
    outage turn a deny into a 500 would hand the outage a second consequence,
    and letting it turn into an allow would be a security bug.

    :param realm: The protection realm to name in the header.
    :param as_uri: The authorization server to send the caller to — normally
        this deployment's issuer, read from discovery rather than concatenated
        by hand.
    :param pat: A Protection API Token: a *client-credentials* token carrying
        the ``uma_protection`` scope (§20.2 rule 1). A user token cannot stand
        in — a minted ticket is bound to the ``client_id`` that minted it.
    :param client: The client whose ``uma_request_ticket`` mints the ticket.
        Async guards need the async client; sync guards the sync one.
    """

    realm: str
    as_uri: str
    pat: SecretStr | str
    client: Any


BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
"""The ``events`` member that distinguishes a logout token from an ID token
(OIDC Back-Channel Logout 1.0 §2.4)."""

MAX_LOGOUT_TOKEN_AGE_SECONDS = 300
"""Maximum accepted age for a logout token's ``iat``. AXIAM issues them with
a 120 s lifetime; this bound is the same order and stops a token captured
from a mis-configured RP being replayed days later."""


class PollSchedule:
    """The §14.2 polling schedule: the interval, and the deadline it stops at.

    A plain value object with no I/O, so the arithmetic §14.2 rules 1, 2 and 4
    describe can be tested exhaustively and instantly. Driving that arithmetic
    through a mock HTTP server would test ``httpx`` and a sleeping event loop
    rather than the rule, and would take a real half-minute to assert one
    ``slow_down``.
    """

    def __init__(
        self,
        interval_seconds: int,
        expires_in_seconds: int,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Build from a ``DeviceAuthorization``'s ``interval``/``expires_in``.

        ``clock`` (seconds, monotonic) makes the deadline real time: it is read
        when the schedule is built -- build it as ``device_authorize`` returns --
        so the request round trips, the ``on_user_code`` callback and slow
        answers count against ``expires_in`` and not only the waits slept
        (§14.2 rule 4, C164-05). Without one the deadline is the waits alone.
        """
        self._interval = interval_seconds if interval_seconds > 0 else DEFAULT_POLL_INTERVAL_SECONDS
        self._remaining: float = expires_in_seconds
        self._clock = clock
        self._deadline = clock() + expires_in_seconds if clock is not None else 0.0
        self._floor = 0.0
        self._wait: float = float(self._interval)

    @property
    def interval_seconds(self) -> int:
        """The current inter-poll delay, in seconds."""
        return self._interval

    @property
    def wait_seconds(self) -> float:
        """The delay :meth:`tick` last scheduled: the interval, or the
        ``Retry-After`` of a ``429`` when that was longer (§14.2 rule 9)."""
        return self._wait

    def remaining(self) -> float:
        """Seconds left before the deadline (§14.2 rule 4): the sum-of-waits bound,
        and with a clock also the real time since the schedule was built."""
        if self._clock is None:
            return self._remaining
        return min(self._remaining, self._deadline - self._clock())

    def rate_limited(self, retry_after_seconds: float | None) -> None:
        """Apply one ``429 rate_limit_exceeded`` (§14.2 rule 9, contract 1.64).

        The next wait is at least ``Retry-After`` and counts as **one**
        interval; the interval itself is **not** raised -- only the ``400``
        ``slow_down`` does that. A ``Retry-After`` that reaches the deadline
        ends the grant at the next :meth:`tick`, as an interval would.
        """
        self._floor = max(retry_after_seconds or 0.0, 0.0)

    def slow_down(self) -> None:
        """Apply one ``slow_down`` (§14.2 rule 1): **cumulative, never reset.**"""
        self._interval += SLOW_DOWN_INCREMENT_SECONDS

    def tick(self) -> bool:
        """Consume one interval's worth of the grant's remaining life.

        Returns:
            ``False`` when the deadline has been reached, at which point the
            caller MUST stop (§14.2 rule 4) — the deadline is authoritative
            even if the server is still answering ``authorization_pending``.
        """
        wait = max(float(self._interval), self._floor)
        self._floor = 0.0
        self._remaining = self.remaining()
        if wait >= self._remaining:
            self._remaining = 0
            return False
        self._remaining -= wait
        self._wait = wait
        return True


#: The ``openid`` scope, which every authorization request must carry
#: (§12.1 rule 4).
_OPENID_SCOPE = "openid"

#: The eight query parameters ``oidc_begin`` owns (§12.1 rule 5).
#: Caller-supplied ``extra_params`` may add to the authorization request but
#: never override these.
_RESERVED_AUTHORIZE_PARAMS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    }
)

#: Shape of a UUID, used to reject a slug where §12.3 rule 4 requires a UUID.
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE
)


def normalize_origin(url: str) -> str:
    """Normalize a URL to its discovery-cache key: lowercased scheme and
    host with the port always explicit (CONTRACT.md §12.3 rule 6).

    ``https://IAM.example.com/`` and ``https://iam.example.com:443/x``
    therefore share one key, while ``http://iam.example.com`` gets its own.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    default_port = "443" if scheme == "https" else "80" if scheme == "http" else ""
    port = str(parts.port) if parts.port is not None else default_port
    return f"{scheme}://{host}:{port}"


def _expose_secret(value: SecretStr | str) -> str:
    """Read a secret that the caller may have supplied wrapped or bare
    (port-brief-addendum item 6)."""
    return value.get_secret_value() if isinstance(value, SecretStr) else value


def _begin_url_idp_hint(url: str) -> str | None:
    """The ``axiam_idp_hint`` an ``oidc_begin`` authorization URL carries, or
    ``None`` (CONTRACT.md §26.2 rule 8, D-N36). ``oidc_begin`` emits it at most
    once and has already validated it."""
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key == AUTHORIZE_IDP_HINT_PARAM and value:
            return value
    return None


def _validate_idp_hint(idp_hint: str | None) -> str | None:
    """Check an ``idp_hint`` for emptiness and length — and nothing else
    (CONTRACT.md §12.1 ``idp_hint`` rule 2).

    The value is not trimmed, case-folded, parsed as a UUID, looked up against
    ``sso_providers`` or compared with the kind-name list: an unresolvable hint
    is ignored by the server, byte-identically to no hint at all.

    Raises:
        ValueError: for an empty value or one over 256 UTF-8 bytes — a
            programming error, raised before any URL is built or request sent.
    """
    if idp_hint is None:
        return None
    if idp_hint == "":
        raise ValueError(
            "idp_hint must not be empty: omit it to choose no provider (CONTRACT.md §12.1)."
        )
    if len(idp_hint.encode("utf-8")) > IDP_HINT_MAX_BYTES:
        raise ValueError(
            f"idp_hint must be at most {IDP_HINT_MAX_BYTES} bytes (UTF-8) (CONTRACT.md §12.1)."
        )
    return idp_hint


def _normalize_scope(scope: str | Sequence[str] | None) -> str:
    """Normalize the requested scope to a space-separated string that always
    contains ``openid`` (§12.1 rule 4 — the helper adds it when the caller
    omits it). Duplicate entries are collapsed so ``"openid openid
    profile"`` cannot be produced."""
    if scope is None:
        requested: Sequence[str] = []
    elif isinstance(scope, str):
        requested = scope.split(" ")
    else:
        requested = scope
    values = [value.strip() for value in requested if value.strip()]
    if _OPENID_SCOPE not in values:
        values.insert(0, _OPENID_SCOPE)
    deduped: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            deduped.append(value)
    return " ".join(deduped)


def _append_query(endpoint: str, params: dict[str, str]) -> str:
    """Append ``params`` to ``endpoint`` as RFC 3986-percent-encoded query
    parameters (§12.1 rule 5), preserving any existing query string.

    ``urllib.parse.quote`` (not ``quote_plus``) is used deliberately: it
    percent-encodes a space as ``%20``, not ``+`` (port-brief-addendum
    item 10).
    """
    parts = urlsplit(endpoint)
    new_query = "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in params.items())
    combined = f"{parts.query}&{new_query}" if parts.query else new_query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, combined, parts.fragment))


class _DiscoveryCache:
    """Origin-keyed discovery cache with single-flight fetching (CONTRACT.md
    §12.3 rule 6).

    The key is the **normalized scheme + host + port** of the base URL the
    document was fetched from, so a document fetched from one origin can
    never be served for another (cross-issuer cache poisoning). The cache is
    per-client-instance (never process-global) and is not keyed on, or
    shared across, tenants.

    Single-flight is achieved by holding the relevant lock across the
    ENTIRE fetch (mirrors ``RefreshGuard``'s own double-check-after-lock
    idiom): any concurrent caller against the same cache instance blocks
    until the in-progress fetch completes, then reads the now-populated
    cache instead of re-fetching. A client only ever exercises ONE of
    :meth:`get_sync`/:meth:`get_async` (a sync ``AxiamClient`` never calls
    the async path and vice versa), but both share ``self._documents`` so
    either path benefits from whatever the other has already cached.
    """

    def __init__(self, ttl_seconds: float) -> None:
        """Build a cache with the given TTL, floored at
        :data:`MIN_DISCOVERY_TTL_SECONDS` (§12.3 rule 6)."""
        self._ttl = max(ttl_seconds, MIN_DISCOVERY_TTL_SECONDS)
        self._documents: dict[str, tuple[OidcConfiguration, float]] = {}
        self._sync_lock = threading.Lock()
        self._async_lock = asyncio.Lock()

    def _fresh(self, origin_key: str) -> OidcConfiguration | None:
        """Return the cached document for ``origin_key`` if it exists and
        has not yet expired, else ``None``."""
        cached = self._documents.get(origin_key)
        if cached is not None and cached[1] > time.monotonic():
            return cached[0]
        return None

    def get_sync(
        self, origin_key: str, fetch: Callable[[], OidcConfiguration]
    ) -> OidcConfiguration:
        """Sync single-flight lookup: fetch and cache ``origin_key``'s
        discovery document, or return the cached one when still fresh."""
        fresh = self._fresh(origin_key)
        if fresh is not None:
            return fresh
        with self._sync_lock:
            fresh = self._fresh(origin_key)
            if fresh is not None:
                return fresh
            document = fetch()
            self._documents[origin_key] = (document, time.monotonic() + self._ttl)
            return document

    async def get_async(
        self, origin_key: str, fetch: Callable[[], Awaitable[OidcConfiguration]]
    ) -> OidcConfiguration:
        """Async twin of :meth:`get_sync`."""
        fresh = self._fresh(origin_key)
        if fresh is not None:
            return fresh
        async with self._async_lock:
            fresh = self._fresh(origin_key)
            if fresh is not None:
                return fresh
            document = await fetch()
            self._documents[origin_key] = (document, time.monotonic() + self._ttl)
            return document


def _refresh_flight_key(refresh_token: SecretStr | str, tenant_id: str) -> str:
    """The single-flight key of one ``oidc_refresh`` call (CONTRACT.md §9,
    §12.3 rule 4): a SHA-256 digest of the **resolved** tenant UUID (the
    explicit argument, or the client's default — see
    :meth:`_OidcMixin._resolve_oauth2_tenant_id`; normalised to the lower-case
    hyphenated UUID form, so the same effective tenant always yields the same
    key) and the refresh token, separated by a NUL. Scope and every other parameter
    are not part of it.

    Callers presenting the *same* token (in the same tenant) form one burst;
    a caller presenting a different token is never part of it. Only the
    digest ever becomes a map key — the raw token is never stored as one,
    never logged and never placed in an error.
    """
    digest = hashlib.sha256()
    digest.update(str(uuid.UUID(tenant_id)).encode("ascii"))
    digest.update(b"\x00")
    digest.update(_expose_secret(refresh_token).encode("utf-8"))
    return digest.hexdigest()


class _SyncFlight:
    """One sync ``oidc_refresh`` attempt's **publication** — the object a
    waiter joins, holds, and reads its outcome from (CONTRACT.md §9 rule 6).

    The in-flight slot is a *result-sharing channel, not a busy flag*: each
    attempt gets its own publication, and a waiter that joined this attempt
    blocks on **this** object's event and reads **this** object's outcome.
    That is what makes rule 6b hold on the waiter side — a waiter asks "has
    the attempt I joined settled?" (:meth:`is_settled`), never "is the
    coalescer's slot occupied?", so a *newer* attempt occupying the slot can
    never be misread by a lagging waiter as "my own refresh is still on the
    wire" (which would hand it a different burst's outcome, breaking §9
    rule 2).
    """

    __slots__ = ("_settled", "exc", "result")

    def __init__(self) -> None:
        """Build an unsettled publication with no outcome yet."""
        self._settled = threading.Event()
        self.result: Any = None
        self.exc: BaseException | None = None

    def publish(self, *, result: Any = None, exc: BaseException | None = None) -> None:
        """Make this attempt's outcome observable to every joined waiter.

        The fields are assigned *before* the event is set, so a waiter
        released by the event can never read a half-written outcome.
        """
        self.result = result
        self.exc = exc
        self._settled.set()

    def is_settled(self) -> bool:
        """Whether this attempt has published its outcome (rule 6b: this —
        not slot occupancy — is the liveness test for *this* attempt)."""
        return self._settled.is_set()

    def outcome(self) -> Any:
        """Block until this attempt publishes, then return its result or
        re-raise its exception **as-is** (§9.3: no retry, ever)."""
        self._settled.wait()
        if self.exc is not None:
            raise self.exc
        return self.result


class _SyncSingleFlight:
    """Collapse N concurrent sync callers of an operation into exactly one
    real invocation, all sharing its result/exception — ``oidc_refresh``'s
    single-flight guard (CONTRACT.md §9). It is deliberately **not** the
    cookie-session :class:`~axiam_sdk.token.refresh_guard.RefreshGuard`: the
    token namespaces differ (a caller-supplied OAuth2 refresh token vs the
    session's own), and one shared lock would make a different token wait on
    another's flight (§9 rule 7). Nothing here holds a lock across the call.

    **Keyed.** The coalescer holds one slot *per key* (:func:`_refresh_flight_key`,
    a digest of the refresh token): callers of one key form a burst, a caller of
    another key never joins it and never receives its outcome. A key's slot is
    removed once vacated, so the map does not grow.

    **Rule 6 invariants (CONTRACT.md §9 rule 6, contract 1.6), applied per
    key — do not regress these:**

    * **(6a) publish-before-vacate** — :meth:`_publish_then_vacate` sets the
      attempt's publication *first* and clears the slot *second*, so a
      caller can only ever find the slot (i) occupied by a live attempt (it
      joins and waits), (ii) occupied by an already-settled attempt (it
      joins and gets that outcome immediately, with **no** second wire
      call), or (iii) empty — which now means "the previous attempt settled
      *and published*", so leading a fresh attempt is correct. The fourth,
      forbidden state — *empty with nothing published* — is unreachable,
      and that is the state that would let a second caller replay an
      already-consumed single-use refresh token.
    * **(6b) occupancy is not liveness** — waiters block on their own
      :class:`_SyncFlight`, so slot occupancy is never used as a proxy for
      "my refresh is still on the wire".
    * **(6c) only the owner vacates** — the clear is identity-checked
      (``self._in_flight is flight``), so an attempt unwinding late (a
      failure, or a signal delivered during teardown) can never clear a
      *newer* attempt's entry.
    * **(6d) late callers lead** — once the slot is vacated, the next caller
      finds it empty and performs its own new wire call; a settled
      publication is never retained as a one-entry cache.
    """

    def __init__(self) -> None:
        """Build an idle single-flight coalescer with no call in progress."""
        self._lock = threading.Lock()
        self._in_flight: dict[str, _SyncFlight] = {}
        # Test-only seam: invoked inside the publish -> vacate window so a
        # test can deterministically land a caller there (rule 6a). NEVER
        # set in production — nothing in the SDK assigns it.
        self._after_publish: Callable[[], None] | None = None

    def run(self, key: str, fn: Callable[[], Any]) -> Any:
        """Run ``fn()`` exactly once across any number of concurrent
        callers of ``key``; every other concurrent caller of the same key
        blocks and then receives the same result or re-raises the same
        exception. A caller of a different key leads its own call."""
        with self._lock:
            joined = self._in_flight.get(key)
            if joined is None:
                mine = _SyncFlight()
                self._in_flight[key] = mine

        if joined is not None:
            # Waiter: wait on the publication we joined — never on the slot.
            return joined.outcome()

        try:
            result = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised to every waiter as-is
            self._publish_then_vacate(key, mine, exc=exc)
            raise

        self._publish_then_vacate(key, mine, result=result)
        return result

    def _publish_then_vacate(
        self,
        key: str,
        flight: _SyncFlight,
        *,
        result: Any = None,
        exc: BaseException | None = None,
    ) -> None:
        """Publish ``flight``'s outcome, then release the slot — in that
        order (rule 6a), clearing only our own entry under our own key
        (rule 6c)."""
        flight.publish(result=result, exc=exc)
        if self._after_publish is not None:
            self._after_publish()
        with self._lock:
            if self._in_flight.get(key) is flight:
                del self._in_flight[key]


class _AsyncSingleFlight:
    """Async twin of :class:`_SyncSingleFlight`.

    The coalescer holds one slot per key (:func:`_refresh_flight_key`, a digest
    of the refresh token), each holding one :class:`asyncio.Task` per burst — the
    "shared future/promise" mechanism §9 rule 5 permits — and **every**
    participant, the caller that created it included, joins it through
    :func:`asyncio.shield`. Electing a leader is a single synchronous step
    (:meth:`_claim_or_join`, no ``await`` inside), so asyncio's cooperative
    scheduling makes the check-then-claim atomic and two callers can never
    both start a wire call.

    **Rule 6 invariants (CONTRACT.md §9 rule 6, contract 1.6) — do not
    regress these:**

    * **(6a) publish-before-vacate** — the outcome *is* the task, so it is
      observable the instant the task completes; the slot is cleared by
      :meth:`_vacate`, a **done callback** on that same task, which by
      construction cannot run before the task has settled. The forbidden
      "slot empty, nothing published" instant is therefore structurally
      unreachable — there is no ordering left to get wrong. (The previous
      implementation did the opposite: it cleared ``_pending`` and *then*
      called ``set_result``/``set_exception`` on a bare future — the exact
      shape of the Go bug, and reachable in practice because a joining
      caller's cancellation could make the publication step fail outright.)
    * **(6b) occupancy is not liveness** — a task in the slot may already be
      done (the bookkeeping window before its done callback runs); a caller
      landing there joins that settled outcome instead of starting a second
      wire call. A *cancelled* task, conversely, will never publish
      anything, so it is treated as **absent** and the arriving caller leads
      a fresh attempt rather than inheriting a spurious
      :exc:`asyncio.CancelledError`.
    * **(6c) only the owner vacates** — :meth:`_vacate` clears the slot only
      when it still holds the very task it was attached to, so a task
      unwinding after a newer leader has claimed the slot cannot clear the
      newer one's entry.
    * **(6d) late callers lead** — once vacated, the next caller finds the
      slot empty and performs its own new wire call.

    Cancellation (rule 6c's main source in asyncio): every participant awaits
    ``asyncio.shield(task)``, so cancelling *any* caller — the one that
    created the task included — cancels only that caller's await. The shared
    wire call is never torn down under the other participants, and the
    publication can never be destroyed by a joiner (awaiting a bare
    ``Future`` directly, as the previous implementation did, let a cancelled
    joiner cancel the *shared* future: its waiters got a spurious
    ``CancelledError`` and the leader's own ``set_result`` raised
    ``InvalidStateError``, losing an already-rotated token set).
    """

    def __init__(self) -> None:
        """Build an idle single-flight coalescer with no call in progress."""
        self._pending: dict[str, asyncio.Task[Any]] = {}
        # Test-only seam: invoked inside the publish -> vacate window so a
        # test can deterministically land a caller there (rule 6a). NEVER
        # set in production — nothing in the SDK assigns it.
        self._after_publish: Callable[[], None] | None = None

    def _claim_or_join(self, key: str, fn: Callable[[], Awaitable[Any]]) -> asyncio.Task[Any]:
        """Elect this caller a leader or a waiter of ``key``'s burst and
        return the task carrying that burst's single wire call. A task of
        another key is never joined.

        Fully synchronous — there is no ``await`` between reading the slot
        and claiming it, which is what makes the election atomic under
        asyncio's cooperative scheduling (§9 rule 4).
        """
        task = self._pending.get(key)
        if task is not None and not task.cancelled():
            # Live, or settled-but-not-yet-vacated: join it either way
            # (rules 6a/6b). A cancelled task publishes nothing, so it does
            # not qualify and this caller leads instead.
            return task
        task = asyncio.ensure_future(fn())
        self._pending[key] = task
        # Chaining the clear onto the task itself is what orders publication
        # before vacating (rule 6a) — a done callback cannot run earlier.
        task.add_done_callback(lambda done: self._vacate(key, done))
        return task

    def _vacate(self, key: str, task: asyncio.Task[Any]) -> None:
        """Release ``key``'s slot once ``task`` has settled — clearing it
        only if it is still *our* entry under that key (rule 6c)."""
        if not task.cancelled():
            # Mark a failure as retrieved: every participant re-raises it
            # from its own ``shield``, but a burst whose callers all went
            # away must not log "exception was never retrieved".
            task.exception()
        if self._after_publish is not None:
            self._after_publish()
        if self._pending.get(key) is task:
            del self._pending[key]

    async def run(self, key: str, fn: Callable[[], Awaitable[Any]]) -> Any:
        """Async twin of :meth:`_SyncSingleFlight.run`."""
        return await asyncio.shield(self._claim_or_join(key, fn))


#: The seven endpoint names RFC 8705 §5 ever aliases (CONTRACT.md §21.3 rule 2;
#: the seventh, CIBA's, since contract 1.58).
#: Naming them as a closed set is what makes `authorization_endpoint`,
#: `end_session_endpoint` and `jwks_uri` unreachable through the alias lookup
#: rather than merely unused — rule 2 forbids synthesising an alias for any of
#: the three, and a type error is a better place to learn that than production.
_AliasableEndpoint = Literal[
    "token_endpoint",
    "userinfo_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "device_authorization_endpoint",
    "pushed_authorization_request_endpoint",
    "backchannel_authentication_endpoint",
]


class _OidcMixin:
    """Shared OIDC/SSO logic mixed into
    :class:`~axiam_sdk._client._AxiamClientBase` (CONTRACT.md §12).

    Data attributes below are declared (not assigned) here for ``mypy
    --strict``'s benefit — they are actually initialized by
    :meth:`_init_oidc` and (for ``_session``/``_logger``/tenant-context
    attributes) by ``_AxiamClientBase.__init__`` itself, since a mixin's own
    ``__init__`` is never called directly (multiple inheritance runs
    ``_AxiamClientBase.__init__`` only).
    """

    _session: _Session
    _logger: logging.Logger
    _oidc_client_id: str | None
    _oidc_client_secret: SecretStr | None
    _oidc_discovery_ttl_seconds: float
    _oidc_clock_skew_sec: float | None
    _org_slug: str | None

    def _init_oidc(
        self,
        *,
        client_id: str | None,
        client_secret: str | SecretStr | None,
        discovery_ttl_seconds: float | None,
        clock_skew_sec: float | None,
    ) -> None:
        """Initialize the OIDC-specific instance state (CONTRACT.md §12).

        Called once from ``_AxiamClientBase.__init__`` — a mixin has no
        ``__init__`` of its own that multiple inheritance would invoke.
        """
        self._oidc_client_id = client_id
        self._oidc_client_secret = (
            SecretStr(client_secret) if isinstance(client_secret, str) else client_secret
        )
        self._oidc_discovery_ttl_seconds = discovery_ttl_seconds or MIN_DISCOVERY_TTL_SECONDS
        resolve_clock_skew_sec(clock_skew_sec)  # refuses NaN at construction
        self._oidc_clock_skew_sec = clock_skew_sec
        self._discovery_cache = _DiscoveryCache(self._oidc_discovery_ttl_seconds)
        self._jwks_verifiers: dict[str, JwksVerifier] = {}
        self._oidc_refresh_single_flight_sync = _SyncSingleFlight()
        self._oidc_refresh_single_flight_async = _AsyncSingleFlight()

    # ------------------------------------------------------------------
    # Protocol stubs — provided by ``_AxiamClientBase`` (CONTRACT.md §5.1
    # org-context resolution and §4 post-login cookie-jar sync); declared
    # here only so ``mypy --strict`` can typecheck this mixin standalone.
    # ------------------------------------------------------------------

    @property
    def _resolved_tenant_id(self) -> str | None:
        """The session's tenant UUID, held on the shared session, so that whatever ends the
        session forgets it on every handle."""
        return self._session.tenant_id

    @_resolved_tenant_id.setter
    def _resolved_tenant_id(self, value: str | None) -> None:
        """Record it on the shared session."""
        self._session.tenant_id = value

    def resolved_org_id(self) -> str | None:
        """Provided by ``_AxiamClientBase.resolved_org_id``."""
        raise NotImplementedError

    def _absorb_session_cookies(self) -> None:
        """Provided by ``_AxiamClientBase._absorb_session_cookies``."""
        raise NotImplementedError

    # ------------------------------------------------------------------
    # 1. oidc_discover
    # ------------------------------------------------------------------

    def _discovery_origin_key(self) -> str:
        """The cache key for this client's own base URL (§12.3 rule 6)."""
        return normalize_origin(self._session.base_url)

    @reads_answer("oidc_discovery")
    def _parse_discovery_response(self, response: httpx.Response) -> OidcConfiguration:
        """Parse a ``GET /.well-known/openid-configuration`` response into
        a typed :class:`~axiam_sdk._models.OidcConfiguration`, raising the
        mapped taxonomy error on any non-2xx status."""
        if response.status_code != httpx.codes.OK:
            raise error_from_http_status(
                response.status_code, "oidc discovery request failed", response=response
            )
        return OidcConfiguration.model_validate(response.json())

    # ------------------------------------------------------------------
    # 2. oidc_begin — pure local computation, no network I/O (§12.1)
    # ------------------------------------------------------------------

    def _oidc_begin_impl(
        self,
        *,
        configuration: OidcConfiguration,
        redirect_uri: str,
        scope: str | Sequence[str] | None = None,
        extra_params: dict[str, str] | None = None,
        idp_hint: str | None = None,
    ) -> AuthorizationRequest:
        """Build an :class:`~axiam_sdk._models.AuthorizationRequest`
        (CONTRACT.md §12.1) — pure local computation, no network I/O.

        Generates a 32-byte CSPRNG ``state`` and ``nonce`` (base64url,
        unpadded) and a fresh PKCE verifier/challenge pair using **S256
        only**. The URL is built from the discovery document's
        ``authorization_endpoint`` with exactly the eight parameters §12.1
        rule 5 mandates, plus any ``extra_params`` the caller adds.

        ``idp_hint`` (contract 1.65, §12.1) is emitted as the ninth parameter,
        ``axiam_idp_hint``, only when set. It is the single source of that
        parameter: a caller-supplied ``axiam_idp_hint`` in ``extra_params`` is
        dropped when ``idp_hint`` is set (the server refuses a repeated one) and
        passes through, once, when it is not. There is no ``kc_idp_hint``.

        Nothing is stored: persist the returned ``state``, ``nonce``, and
        ``code_verifier`` yourself (§12.3 rule 1).

        Raises:
            AuthError: if no ``client_id`` was configured at construction
                time.
            ValueError: if ``extra_params`` tries to override one of the
                eight SDK-owned parameters, or ``idp_hint`` is empty or longer
                than 256 bytes (programming errors, per port-brief-addendum
                item 9 — deliberately NOT the auth-error taxonomy).
        """
        client_id = self._require_oidc_client_id()
        idp_hint = _validate_idp_hint(idp_hint)
        state = random_url_safe_token()
        nonce = random_url_safe_token()
        code_verifier = generate_code_verifier()
        code_challenge = compute_code_challenge(code_verifier)

        query: dict[str, str] = {}
        for key, value in (extra_params or {}).items():
            if key in _RESERVED_AUTHORIZE_PARAMS:
                raise ValueError(
                    f"oidc_begin: extra_params may not override the SDK-owned authorization "
                    f'parameter "{key}" (CONTRACT.md §12.1 rule 5).'
                )
            if idp_hint is not None and key == AUTHORIZE_IDP_HINT_PARAM:
                continue
            query[key] = value

        query["response_type"] = "code"
        query["client_id"] = client_id
        query["redirect_uri"] = redirect_uri
        query["scope"] = _normalize_scope(scope)
        query["state"] = state
        query["nonce"] = nonce
        query["code_challenge"] = code_challenge
        query["code_challenge_method"] = CODE_CHALLENGE_METHOD_S256
        if idp_hint is not None:
            query[AUTHORIZE_IDP_HINT_PARAM] = idp_hint

        url = _append_query(
            _discovered(configuration.authorization_endpoint, "authorization_endpoint"), query
        )
        return AuthorizationRequest(
            url=url, state=state, nonce=nonce, code_verifier=SecretStr(code_verifier)
        )

    # ------------------------------------------------------------------
    # 3-5. Token endpoint grants — form bodies + response parsing (shared)
    # ------------------------------------------------------------------

    def _exchange_form(
        self, *, code: str, code_verifier: SecretStr | str, redirect_uri: str
    ) -> dict[str, str]:
        """Build the ``grant_type=authorization_code`` form body (§12.1)."""
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": _expose_secret(code_verifier),
            "redirect_uri": redirect_uri,
            "client_id": self._require_oidc_client_id(),
        }
        self._append_client_secret(form)
        return form

    def _refresh_form(self, *, refresh_token: SecretStr | str, scope: str | None) -> dict[str, str]:
        """Build the ``grant_type=refresh_token`` form body (§12.1)."""
        form = {
            "grant_type": "refresh_token",
            "refresh_token": _expose_secret(refresh_token),
            "client_id": self._require_oidc_client_id(),
        }
        self._append_client_secret(form)
        if scope is not None:
            form["scope"] = scope
        return form

    def _client_credentials_form(self, *, scope: str | None) -> dict[str, str]:
        """Build the ``grant_type=client_credentials`` form body (§12.1)."""
        form = {
            "grant_type": "client_credentials",
            "client_id": self._require_oidc_client_id(),
            "client_secret": self._require_client_secret("login_client_credentials"),
        }
        if scope is not None:
            form["scope"] = scope
        return form

    def _provider_id_token_form(
        self,
        *,
        provider: str,
        id_token: SecretStr | str,
        nonce: SecretStr | str,
        scopes: Sequence[str] | None,
        resource: str | None,
    ) -> dict[str, str]:
        """Build the native sign-in form body (CONTRACT.md §37.1) — and refuse
        an empty ``provider``, ``id_token`` or ``nonce`` locally (§37.2 rule 4).

        Exactly the §37.1 field set: ``grant_type``, ``client_id``, ``provider``,
        ``id_token``, ``nonce``, ``scope`` and ``resource`` when given, and the
        client's credential when it has one. ``nonce`` is the caller's **raw**
        value byte for byte (rule 3); ``scope`` is the space-joined ``scopes``
        and is omitted — never sent empty, and with no ``openid`` added — when
        the caller named none (rule 7).

        Raises:
            ValueError: for an empty ``provider``, ``id_token`` or ``nonce``, or
                a ``nonce`` over the server's 512-byte bound. The messages name
                the argument, never its value.
        """
        raw_id_token = _expose_secret(id_token)
        raw_nonce = _expose_secret(nonce)
        for name, value in (
            ("provider", provider),
            ("id_token", raw_id_token),
            ("nonce", raw_nonce),
        ):
            if value == "":
                raise ValueError(
                    f"login_with_provider_id_token: {name} must not be empty "
                    "(CONTRACT.md §37.2 rule 4)."
                )
        if len(raw_nonce.encode("utf-8")) > PROVIDER_ID_TOKEN_NONCE_MAX_BYTES:
            raise ValueError(
                "login_with_provider_id_token: nonce is longer than the server's "
                f"{PROVIDER_ID_TOKEN_NONCE_MAX_BYTES}-byte bound (CONTRACT.md §37.2 rule 4)."
            )
        form = {
            "grant_type": PROVIDER_ID_TOKEN_GRANT_TYPE,
            "client_id": self._require_oidc_client_id(),
            "provider": provider,
            "id_token": raw_id_token,
            "nonce": raw_nonce,
        }
        self._append_client_secret(form)
        if scopes:
            form["scope"] = " ".join(scopes)
        if resource is not None:
            form["resource"] = resource
        return form

    def native_nonce(self) -> ProviderNonce:
        """A fresh nonce pair for a native sign-in (CONTRACT.md §37.4) — **pure
        local computation, no network I/O**, and synchronous on both clients.

        Give the provider's native SDK ``hashed`` as *its* nonce, then pass
        ``raw`` as the ``nonce`` of :meth:`login_with_provider_id_token` with the
        ID token the provider returns. ``raw`` is 32 CSPRNG bytes in unpadded
        base64url, wrapped in ``SecretStr``; ``hashed`` is ``SHA-256(raw)`` as 64
        lower-case hexadecimal characters. Every call returns a different pair and
        nothing is stored: hold ``raw`` only for the length of the attempt.
        """
        raw, hashed = native_nonce_pair()
        return ProviderNonce(raw=SecretStr(raw), hashed=hashed)

    def _introspect_form(
        self, *, token: SecretStr | str, token_type_hint: str | None
    ) -> dict[str, str]:
        """Build the RFC 7662 introspection form body (§12.1 note 4)."""
        form = {
            "token": _expose_secret(token),
            "client_id": self._require_oidc_client_id(),
            "client_secret": self._require_client_secret("introspect"),
        }
        if token_type_hint is not None:
            form["token_type_hint"] = token_type_hint
        return form

    def _revoke_form(
        self, *, token: SecretStr | str, token_type_hint: str | None
    ) -> dict[str, str]:
        """Build the RFC 7009 revocation form body (§12.1 note 4)."""
        form = {
            "token": _expose_secret(token),
            "client_id": self._require_oidc_client_id(),
        }
        # A public client authenticates with its client_id alone (RFC 7009 §2.1).
        if self._oidc_client_secret is not None:
            form["client_secret"] = self._require_client_secret("revoke")
        if token_type_hint is not None:
            form["token_type_hint"] = token_type_hint
        return form

    # ------------------------------------------------------------------
    # §26 Pushed Authorization Requests (RFC 9126)
    # ------------------------------------------------------------------

    def _par_form(
        self,
        *,
        request: AuthorizationRequest,
        redirect_uri: str,
        scope: str | Sequence[str] | None,
        dpop_jkt: str | None = None,
        idp_hint: str | None = None,
    ) -> dict[str, str]:
        """Build the ``POST /oauth2/par`` form body (§26.1).

        Every value here was computed by ``oidc_begin``. §26.2 rule 1 forbids a
        second generator: two sources for ``state`` or the PKCE pair are two
        things that can disagree, and the ``code_verifier`` the caller must
        keep for ``oidc_exchange`` is the one they already hold.

        ``dpop_jkt`` (RFC 9449 §10.1) is sent **only when the caller supplies
        one**. An absent member and an empty one are different requests: the
        empty string is a thumbprint that matches no key, and it would bind
        the authorization code to a key nobody holds.

        ``request_uri`` is deliberately **not** accepted here. RFC 9126 §2.1
        makes it the one authorization parameter a client MUST NOT push; the
        server models it so it can refuse it, and a client able to send it is
        a client able to chain one pushed request into another.

        ``idp_hint`` (contract 1.65, §26.2 rule 8) rides this body as
        ``axiam_idp_hint`` when set and is absent otherwise. When the argument
        is unset, the ``axiam_idp_hint`` the ``oidc_begin`` URL carries is
        pushed instead (D-N36); the argument wins when both are set.
        """
        form = {
            "client_id": self._require_oidc_client_id(),
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "scope": _normalize_scope(scope),
            "state": request.state,
            "nonce": request.nonce,
            "code_challenge": compute_code_challenge(_expose_secret(request.code_verifier)),
            "code_challenge_method": CODE_CHALLENGE_METHOD_S256,
        }
        if dpop_jkt is not None:
            form["dpop_jkt"] = dpop_jkt
        hint = _validate_idp_hint(idp_hint)
        if hint is None:
            # D-N36 (§26.2 rule 8): with no argument, the hint the begin URL
            # already carries is the one pushed; the argument wins when set.
            hint = _begin_url_idp_hint(request.url)
        if hint is not None:
            # §26.2 rule 8: the pushed body carries the hint, exactly once; the
            # redirect built from the request_uri never does.
            form[AUTHORIZE_IDP_HINT_PARAM] = hint
        self._append_client_secret(form)
        return form

    def _par_url(self, configuration: OidcConfiguration, tenant_id: str | None) -> str:
        """The PAR endpoint URL with the mandatory ``?tenant_id=<uuid>``.

        Raises:
            AuthError: when the discovery document advertises no
                ``pushed_authorization_request_endpoint``. Never built by
                concatenation onto the issuer — that works against AXIAM and
                breaks against every other OP the same code is pointed at.
        """
        endpoint = self._preferred_optional_endpoint(
            configuration,
            "pushed_authorization_request_endpoint",
            configuration.pushed_authorization_request_endpoint,
        )
        if not endpoint:
            raise AuthError(
                "the authorization server's discovery document advertises no "
                "pushed_authorization_request_endpoint: this server does not support "
                "RFC 9126 (CONTRACT.md §26.1)."
            )
        return self._endpoint_url(endpoint, tenant_id)

    @reads_answer("pushed_authorization_request")
    def _build_pushed_request(
        self,
        response: httpx.Response,
        *,
        configuration: OidcConfiguration,
        request: AuthorizationRequest,
    ) -> PushedAuthorizationRequest:
        """Parse the ``201`` and build the redirect URL (§26.1, §26.2 rule 2).

        **201, not 200.** RFC 9126 §2.2 specifies Created, and this is the one
        thing an implementation of this section gets wrong: a success
        predicate written ``== 200`` treats every successful push as a
        failure while passing every other assertion.
        """
        if response.status_code != httpx.codes.CREATED:
            raise error_from_oauth2_response(
                response.status_code, response, "pushed authorization request failed"
            )
        wire = response.json()
        request_uri = wire["request_uri"]

        # Exactly two query parameters. The server REFUSES a request carrying
        # both a `request_uri` and any inline authorization parameter rather
        # than merging them: merging is where parameter confusion lives — an
        # attacker supplies the inline value they want and lets the pushed copy
        # satisfy whichever check reads the other one. Re-adding them "for
        # compatibility" restores the attack.
        url = _append_query(
            _discovered(configuration.authorization_endpoint, "authorization_endpoint"),
            {"client_id": self._require_oidc_client_id(), "request_uri": request_uri},
        )
        return PushedAuthorizationRequest(
            authorization_url=url,
            request_uri=SecretStr(request_uri),
            expires_in=wire["expires_in"],
            state=request.state,
            nonce=request.nonce,
            code_verifier=request.code_verifier,
        )

    def _mtls_alias(
        self,
        configuration: OidcConfiguration,
        name: _AliasableEndpoint,
        replaces: str | None,
    ) -> str | None:
        """The RFC 8705 §5 alias for ``name``, or ``None`` when this call is
        not going over mutual TLS, the document publishes no aliases, or it
        publishes none for this endpoint (CONTRACT.md §21.3 rule 2).

        Three things this deliberately does NOT do, each of them a documented
        way to get rule 2 wrong:

        * An absent ``mtls_endpoint_aliases`` is never an error. It means "no
          separate mTLS host", not "mTLS unsupported" — a deployment running
          ``client_auth = optional`` on one listener serves both populations at
          the conventional endpoints and correctly publishes nothing.
        * ``name`` is looked up on :class:`MtlsEndpointAliases`, which carries
          only the seven aliasable endpoints, so ``authorization_endpoint``,
          ``end_session_endpoint`` and ``jwks_uri`` cannot be reached through
          here: they are front-channel or public, and an mTLS host would raise
          a certificate-chooser dialog in the user's browser.
        * ``issuer`` is untouched. It is an identifier, not an endpoint, and
          §12.4 rule 3 still compares a token's ``iss`` against
          ``configuration.issuer`` by exact string — including for a token
          minted at an alias endpoint.

        An alias that IS present and cannot carry a certificate raises
        (§21.3.1 vector C, contract 1.43) — see :func:`assert_usable_mtls_alias`.
        """
        if not self._session.presents_client_certificate:
            # A client with no certificate does not read the member at all —
            # not even to validate it. A deployment whose aliases are
            # malformed must not break the clients that never use them.
            return None
        aliases = configuration.mtls_endpoint_aliases
        if aliases is None:
            return None
        alias: str | None = getattr(aliases, name)
        if alias is None:
            return None
        assert_usable_mtls_alias(alias, replaces)
        return alias

    def _preferred_endpoint(
        self, configuration: OidcConfiguration, name: _AliasableEndpoint, top_level: str
    ) -> str:
        """An always-advertised endpoint, preferring its §21.3 rule 2 alias."""
        return _discovered(self._mtls_alias(configuration, name, top_level) or top_level, name)

    def _preferred_optional_endpoint(
        self,
        configuration: OidcConfiguration,
        name: _AliasableEndpoint,
        top_level: str | None,
    ) -> str | None:
        """A conditionally-advertised endpoint, preferring its §21.3 rule 2
        alias. ``None`` still means "this server does not support the feature"
        — the caller raises that, and never concatenates a URL onto the issuer.
        """
        endpoint = self._mtls_alias(configuration, name, top_level) or top_level
        return None if endpoint is None else _discovered(endpoint, name)

    def _token_endpoint_url(self, configuration: OidcConfiguration, tenant_id: str | None) -> str:
        """The token endpoint URL with the mandatory ``?tenant_id=<uuid>``
        query parameter (§12.1 note 2)."""
        return self._endpoint_url(
            self._preferred_endpoint(configuration, "token_endpoint", configuration.token_endpoint),
            tenant_id,
        )

    def _endpoint_url(self, endpoint: str, tenant_id: str | None) -> str:
        """Build the final endpoint URL: the discovery document's endpoint
        plus the mandatory ``?tenant_id=<uuid>`` query parameter (§12.1
        note 2). Existing query parameters on the endpoint are preserved."""
        resolved = self._resolve_oauth2_tenant_id(tenant_id)
        url = httpx.URL(endpoint)
        return str(url.copy_merge_params({"tenant_id": resolved}))

    @reads_answer("token")
    def _handle_token_response(
        self,
        response: httpx.Response,
        configuration: OidcConfiguration,
        nonce: str | None,
        *,
        require_id_token: bool = False,
    ) -> OidcTokenSet:
        """Parse ``POST /oauth2/token``'s response into an
        :class:`~axiam_sdk._models.OidcTokenSet`, validating any
        ``id_token`` first (§12.4).

        Validation precedes construction, so a failure discards the whole
        set — the caller never sees the access or refresh token from a
        response whose ID token was rejected (§12.4 rule 7). A non-2xx
        response is mapped via :func:`~axiam_sdk._errors.error_from_oauth2_response`
        (§12.3 rule 3) rather than the generic §2 mapping.
        """
        if response.status_code != httpx.codes.OK:
            # description_optional: AXIAM's route limiters on /oauth2/token answer
            # ``429 {"error":"rate_limit_exceeded"}`` with no description (§12.3
            # rule 3, §37.3); the same mapper serves native sign-in, exchange,
            # refresh and client credentials.
            raise error_from_oauth2_response(
                response.status_code,
                response,
                "token request failed",
                description_optional=True,
            )
        wire = response.json()
        # A code exchange asked for openid: an answer without an id_token would skip the
        # signature, audience and nonce checks (§12.4), so none of it is used.
        if require_id_token and not wire.get("id_token"):
            raise id_token_auth_error("id_token_missing", "the code exchange returned no id_token")
        return self._build_token_set(wire, configuration, nonce)

    def _build_token_set(
        self,
        wire: dict[str, Any],
        configuration: OidcConfiguration,
        nonce: str | None,
    ) -> OidcTokenSet:
        """Convert a raw ``TokenResponse`` JSON body into an
        :class:`~axiam_sdk._models.OidcTokenSet`, running the §12.4
        ID-token checklist first when the response carries an ``id_token``.
        """
        id_claims = None
        id_token = wire.get("id_token")
        if id_token:
            verifier = self._verifier_for(configuration.jwks_uri)
            id_claims = validate_id_token(
                id_token,
                verifier,
                issuer=configuration.issuer,
                client_id=self._require_oidc_client_id(),
                nonce=nonce,
                clock_skew_sec=self._oidc_clock_skew_sec,
            )

        return OidcTokenSet(
            access_token=SecretStr(wire["access_token"]),
            token_type=wire["token_type"],
            expires_in=wire["expires_in"],
            scope=wire.get("scope"),
            refresh_token=SecretStr(wire["refresh_token"]) if wire.get("refresh_token") else None,
            id_token=SecretStr(id_token) if id_token else None,
            id_claims=id_claims,
        )

    def _verifier_for(self, jwks_uri: str) -> JwksVerifier:
        """Lazily build (and reuse) the JWKS verifier for a ``jwks_uri``
        (§12.3 rule 6) — one verifier per URI, never process-global.

        Built against the discovery document's ``jwks_uri`` directly (the
        :class:`~axiam_sdk._jwks.JwksVerifier` ``jwks_url`` override), never
        a re-derived ``base_url + JWKS_PATH`` — the two may legitimately
        differ (§12.3 rule 6).
        """
        existing = self._jwks_verifiers.get(jwks_uri)
        if existing is not None:
            return existing
        # Atomic under threads (the async client validates in worker threads): a racing loser's
        # verifier is discarded, so every caller shares the one that is stored.
        # The JWKS fetch trusts what the REST session trusts (custom_ca); the mTLS identity goes
        # only to a jwks_uri on the client's own origin.
        _discovered(jwks_uri, "jwks_uri")
        verifier = JwksVerifier(jwks_uri, jwks_url=jwks_uri, custom_ca=self._session.custom_ca)
        mtls = self._session.jwks_mtls_context(jwks_uri)
        if mtls is not None:
            verifier._client.ssl_context = mtls
        return self._jwks_verifiers.setdefault(jwks_uri, verifier)

    # ------------------------------------------------------------------
    # 6-7. introspect / revoke — form bodies + response parsing (shared)
    # ------------------------------------------------------------------

    def _endpoint_url_for_introspect(
        self, configuration: OidcConfiguration, tenant_id: str | None
    ) -> str:
        """The introspection endpoint URL with the mandatory ``tenant_id``
        query parameter (§12.1 note 2)."""
        return self._endpoint_url(
            self._preferred_endpoint(
                configuration, "introspection_endpoint", configuration.introspection_endpoint
            ),
            tenant_id,
        )

    def _endpoint_url_for_revoke(
        self, configuration: OidcConfiguration, tenant_id: str | None
    ) -> str:
        """The revocation endpoint URL with the mandatory ``tenant_id``
        query parameter (§12.1 note 2)."""
        return self._endpoint_url(
            self._preferred_endpoint(
                configuration, "revocation_endpoint", configuration.revocation_endpoint
            ),
            tenant_id,
        )

    @reads_answer("introspect")
    def _handle_introspect_response(self, response: httpx.Response) -> IntrospectionResult:
        """Parse ``POST /oauth2/introspect``'s response (§12.1 note 4)."""
        if response.status_code != httpx.codes.OK:
            raise error_from_oauth2_response(
                response.status_code, response, "introspect request failed"
            )
        return IntrospectionResult.model_validate(response.json())

    def _handle_revoke_response(self, response: httpx.Response) -> None:
        """Handle ``POST /oauth2/revoke``'s response.

        Per RFC 7009 the server answers ``200`` for unknown, expired, or
        already-revoked tokens alike, so revocation is **idempotent**: a
        ``200`` MUST be treated as success and no error is raised for a
        token the server has never seen. CONTRACT.md §12.1 note 5 (as
        corrected in contract 1.5) additionally makes any other ``2xx``
        (e.g. a ``204 No Content``) success too — RECOMMENDED, and what
        every sibling SDK's HTTP client reports natively — so this checks
        :attr:`httpx.Response.is_success` rather than pinning the literal
        ``200`` (cross-SDK conformance review F-08). Only a ``401`` (client
        authentication failed) is an error, surfaced as
        :class:`~axiam_sdk._errors.OAuthProtocolError` (§12.3 rule 3). A
        ``5xx`` stays a network error — it does not become "success" just
        because the contract says ``revoke`` returns void
        (port-brief-addendum item 20).
        """
        if not response.is_success:
            raise error_from_oauth2_response(
                response.status_code, response, "revoke request failed"
            )

    # ------------------------------------------------------------------
    # 8-9. Federation SSO — form bodies + response parsing (shared)
    # ------------------------------------------------------------------

    def _sso_start_body(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> dict[str, str]:
        """Build the ``POST /api/v1/auth/federation/oidc/start`` request
        body (CONTRACT.md §12.3 rule 4, §5.1): one tenant form and one org
        form, defaulting to the client's own construction-time / resolved
        context when the caller supplies neither.

        Raises:
            AuthError: client-side, without a wire call, when neither
                tenant nor organization context can be resolved
                (port-brief-addendum item 15).
        """
        resolved_tenant_id = tenant_id or self._resolved_tenant_id
        resolved_tenant_slug = tenant_slug or self._session.tenant_slug
        resolved_org_id = org_id or self.resolved_org_id()
        resolved_org_slug = org_slug or self._org_slug

        if not resolved_tenant_id and not resolved_tenant_slug:
            raise AuthError(
                "sso_start requires tenant context: pass tenant_id or tenant_slug, or "
                "construct the client with one (CONTRACT.md §5.1)."
            )
        if not resolved_org_id and not resolved_org_slug:
            raise AuthError(
                "sso_start requires organization context: pass org_id or org_slug, or "
                "construct the client with one (CONTRACT.md §5.1)."
            )

        body: dict[str, str] = {
            "federation_config_id": federation_config_id,
            "redirect_uri": redirect_uri,
        }
        if resolved_tenant_id:
            body["tenant_id"] = resolved_tenant_id
        elif resolved_tenant_slug:
            body["tenant_slug"] = resolved_tenant_slug
        if resolved_org_id:
            body["org_id"] = resolved_org_id
        elif resolved_org_slug:
            body["org_slug"] = resolved_org_slug
        return body

    @reads_answer("sso_start")
    def _handle_sso_start_response(self, response: httpx.Response) -> SsoStartResult:
        """Parse ``POST /api/v1/auth/federation/oidc/start``'s response.

        Per port-brief-addendum item 12, the federation error body shape is
        undocumented for this endpoint — a non-2xx response falls through
        to the generic §2 status mapping (never
        :class:`~axiam_sdk._errors.OAuthProtocolError`, which is reserved
        for the ``/oauth2/*`` endpoints).
        """
        if response.status_code != httpx.codes.OK:
            raise error_from_http_status(
                response.status_code, "ssoStart request failed", response=response
            )
        return SsoStartResult.model_validate(response.json())

    @reads_answer("sso_complete")
    def _handle_sso_complete_response(self, response: httpx.Response) -> SsoCompleteResult:
        """Parse ``POST /api/v1/auth/federation/oidc/callback``'s response.

        The session arrives as **``Set-Cookie``**, not in the response body
        (§12.1 note 6) — on success this calls the same
        :meth:`_absorb_session_cookies` post-login hook ``login()``/
        ``verify_mfa()`` use, so the session is marked authenticated and the
        cached access token / CSRF state stay in sync (port-brief-addendum
        item 16). §12.4 does not apply here — no ID token ever reaches the
        SDK on the federation path.
        """
        if response.status_code != httpx.codes.OK:
            raise _federation_sign_in_failure(response, "ssoComplete")
        self._absorb_session_cookies()
        return SsoCompleteResult.model_validate(response.json())

    # ------------------------------------------------------------------
    # 10-13. Public "Sign in with X" login providers (contract 1.38)
    # ------------------------------------------------------------------

    def _sso_providers_params(
        self,
        *,
        org_id: str | None = None,
        org_slug: str | None = None,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
    ) -> dict[str, str]:
        """Build the ``GET /api/v1/auth/federation/providers`` **query**
        parameters (CONTRACT.md §12.1).

        The identifiers travel in the query string, not a body — the
        neighbouring start operations take the same four in a JSON body and
        the two are one copy-paste apart.

        Unlike :meth:`_sso_start_body` this raises **nothing** when no
        workspace resolves. §12.1 note 9 makes an unknown organization, a
        known one with nothing configured, and a request naming no workspace
        at all answer identically — ``200`` with an empty list — precisely so
        the endpoint cannot be used to enumerate organization or tenant
        slugs. A client-side refusal here would restore that two-valued
        answer by another route.
        """
        resolved_tenant_id = tenant_id or self._resolved_tenant_id
        resolved_tenant_slug = tenant_slug or self._session.tenant_slug
        resolved_org_id = org_id or self.resolved_org_id()
        resolved_org_slug = org_slug or self._org_slug

        params: dict[str, str] = {}
        if resolved_org_id:
            params["org_id"] = resolved_org_id
        elif resolved_org_slug:
            params["org_slug"] = resolved_org_slug
        if resolved_tenant_id:
            params["tenant_id"] = resolved_tenant_id
        elif resolved_tenant_slug:
            params["tenant_slug"] = resolved_tenant_slug
        return params

    @reads_answer("sso_providers")
    def _handle_sso_providers_response(self, response: httpx.Response) -> FederationProviderList:
        """Parse ``GET /api/v1/auth/federation/providers``'s response.

        An **empty** ``providers`` list is an ordinary success and is
        returned as one (§12.1 note 9). Nothing here synthesises a
        not-found: an SDK that reintroduced the distinction would
        reintroduce the organization-slug oracle the endpoint is shaped to
        deny.
        """
        if response.status_code != httpx.codes.OK:
            raise error_from_http_status(
                response.status_code, "ssoProviders request failed", response=response
            )
        return FederationProviderList.model_validate(response.json())

    def _sso_start_oauth2_body(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> dict[str, str]:
        """Build the ``POST /api/v1/auth/federation/oauth2/start`` request
        body (§12.1, §5.1).

        Identical in shape to :meth:`_sso_start_body`, because the wire
        schemas are: ``OAuth2StartRequest`` and ``OidcStartRequest`` differ
        in name only. There is **no** PKCE field, and there must not be —
        the verifier is generated and held server-side (§12.1 note 11).

        Raises:
            AuthError: client-side, without a wire call, when neither tenant
                nor organization context can be resolved.
        """
        resolved_tenant_id = tenant_id or self._resolved_tenant_id
        resolved_tenant_slug = tenant_slug or self._session.tenant_slug
        resolved_org_id = org_id or self.resolved_org_id()
        resolved_org_slug = org_slug or self._org_slug

        if not resolved_tenant_id and not resolved_tenant_slug:
            raise AuthError(
                "sso_start_oauth2 requires tenant context: pass tenant_id or "
                "tenant_slug, or construct the client with one (CONTRACT.md §5.1)."
            )
        if not resolved_org_id and not resolved_org_slug:
            raise AuthError(
                "sso_start_oauth2 requires organization context: pass org_id or "
                "org_slug, or construct the client with one (CONTRACT.md §5.1)."
            )

        body: dict[str, str] = {
            "federation_config_id": federation_config_id,
            "redirect_uri": redirect_uri,
        }
        if resolved_tenant_id:
            body["tenant_id"] = resolved_tenant_id
        elif resolved_tenant_slug:
            body["tenant_slug"] = resolved_tenant_slug
        if resolved_org_id:
            body["org_id"] = resolved_org_id
        elif resolved_org_slug:
            body["org_slug"] = resolved_org_slug
        return body

    @reads_answer("sso_start_oauth2")
    def _handle_sso_start_oauth2_response(self, response: httpx.Response) -> SsoStartResult:
        """Parse ``POST /api/v1/auth/federation/oauth2/start``'s response.

        The federation endpoints document no error schema, so a non-2xx
        falls through to the generic §2 status mapping — never
        :class:`~axiam_sdk._errors.OAuthProtocolError`, which §12.3 rule 3
        scopes to ``/oauth2/*``.

        One case is worth naming: a **400** can mean the ``redirect_uri`` is
        not on an origin the deployment accepts (§12.1 rule 12a). §2's 400
        row makes that a :class:`~axiam_sdk._errors.NetworkError` — this
        taxonomy's configuration/programming-error member, as distinct from
        the :class:`~axiam_sdk._errors.AuthError` a 401 gets. It is not
        retried, and retrying it cannot help.
        """
        if response.status_code != httpx.codes.OK:
            raise error_from_http_status(
                response.status_code, "ssoStartOauth2 request failed", response=response
            )
        return SsoStartResult.model_validate(response.json())

    @reads_answer("sso_complete")
    def _handle_federation_session_response(
        self, response: httpx.Response, operation: str
    ) -> SsoCompleteResult:
        """Parse the response of a federation call that establishes a
        session — ``sso_complete_oauth2`` or ``sso_complete_handoff``.

        The session arrives as **``Set-Cookie``** (§12.1 note 6), so on
        success this runs the same :meth:`_absorb_session_cookies` post-login
        hook ``login()``/``verify_mfa()``/``sso_complete()`` use.

        §12.4 does not apply to either: the OAuth2 variant issues no ID token
        at all, and the handoff carries no token material — the session is
        minted at redemption.
        """
        if response.status_code != httpx.codes.OK:
            raise _federation_sign_in_failure(response, operation)
        self._absorb_session_cookies()
        return SsoCompleteResult.model_validate(response.json())

    # ------------------------------------------------------------------
    # Shared configuration/resolution helpers
    # ------------------------------------------------------------------

    def _require_oidc_client_id(self) -> str:
        """The relying party's ``client_id``, required by every §12
        operation that builds a request (all except ``oidc_discover``).

        Raises:
            AuthError: client-side, without a wire call, when no
                ``client_id`` was configured at construction time
                (CONTRACT.md T1 reference judgment call #21 — "client_id
                comes from client configuration, not a per-call argument").
        """
        if not self._oidc_client_id:
            raise AuthError(
                "this OIDC operation requires client_id to be configured at AxiamClient "
                "construction time (CONTRACT.md §12)."
            )
        return self._oidc_client_id

    def _append_client_secret(self, form: dict[str, str]) -> None:
        """Add ``client_secret`` to a form body for a confidential client,
        and omit it entirely for a public client — §12.1 forbids sending an
        empty/null value for an absent optional field."""
        if self._oidc_client_secret is not None:
            form["client_secret"] = _expose_secret(self._oidc_client_secret)

    def _require_client_secret(self, operation: str) -> str:
        """The ``client_secret`` for an operation that cannot be performed
        without one (§12.1 note 4: ``introspect``/``revoke``/
        ``login_client_credentials``).

        Raises:
            AuthError: client-side, without a wire call, when no
                ``client_secret`` was configured.
        """
        if self._oidc_client_secret is None:
            raise AuthError(
                f"{operation} requires confidential-client credentials: construct the client "
                "with client_secret (CONTRACT.md §12.1 note 4)."
            )
        return _expose_secret(self._oidc_client_secret)

    def _canonical_oauth2_tenant_id(self, explicit: str | None) -> str:
        """The effective tenant of an ``/oauth2/*`` call, resolved **once** and
        canonicalised to the lower-case hyphenated UUID form. The single-flight
        key and the wire ``tenant_id`` both use this value, so what is coalesced
        is exactly what is sent, whatever the spelling the caller passed."""
        return str(uuid.UUID(self._resolve_oauth2_tenant_id(explicit)))

    def _callback_tenant_id(self, option: str | None) -> str | None:
        """The tenant of a packaged callback handler's code exchange (§12.8 rule 5):
        the handler's ``option``, else the client's configured tenant when that is a
        UUID, else the one an earlier sign-in resolved. ``None`` when there is none,
        or when ``option`` is not a UUID."""
        if option:
            return option if _UUID_RE.match(option) else None
        configured = self._session.tenant_slug
        for candidate in (configured, self._resolved_tenant_id):
            if candidate and _UUID_RE.match(candidate):
                return candidate
        return None

    def _resolve_oauth2_tenant_id(self, explicit: str | None) -> str:
        """Resolve the tenant UUID for the ``/oauth2/*`` ``tenant_id`` query
        parameter (CONTRACT.md §12.3 rule 4): the explicit argument, else
        the tenant UUID resolved from a prior ``login()``/``verify_mfa()``/
        ``refresh()`` — and only ever a UUID.

        Raises:
            AuthError: client-side, without a wire call, when no UUID is
                available, or when the resolved value is not a UUID (a
                tenant slug cannot be substituted).
        """
        candidate = explicit or self._resolved_tenant_id
        if not candidate:
            raise AuthError(
                "this operation requires a tenant_id UUID for the /oauth2 query parameter: "
                "pass tenant_id explicitly, or call login()/verify_mfa() first to resolve one "
                "from the session (CONTRACT.md §12.3 rule 4)."
            )
        if not _UUID_RE.match(candidate):
            raise AuthError(
                "tenant_id must be a UUID for the /oauth2 query parameter; a tenant slug "
                "cannot be substituted (CONTRACT.md §12.3 rule 4)."
            )
        return candidate

    # ------------------------------------------------------------------
    # §14 device authorization grant (RFC 8628)
    # ------------------------------------------------------------------

    def _device_authorize_form(self, *, scope: str | None) -> dict[str, str]:
        """Build the ``POST /oauth2/device_authorization`` form body (§14.1).

        Contract 1.62 (§14.1 rule 2, §34.6 items m and t): a client configured
        with a ``client_secret`` sends it **in the form body**, exactly as at
        ``/oauth2/token`` -- for a ``client_secret_basic`` registration as well,
        because no ``Authorization: Basic`` header is ever sent (§12.1 rule 3).
        A client configured with none -- the usual device, a **public** client --
        sends ``client_id`` and no credential, and is not refused (rule 1). A
        client certificate (§6.1) is the credential of an mTLS client and rides
        on the connection, so nothing is added to the body for it. The SDK never
        invents a credential and never borrows one from another configuration.
        """
        form = {"client_id": self._require_oidc_client_id()}
        if scope is not None:
            form["scope"] = scope
        self._append_client_secret(form)
        return form

    def _device_poll_form(self, *, device_code: SecretStr | str) -> dict[str, str]:
        """Build the device-code ``POST /oauth2/token`` form body (§14.1).

        ``client_id`` rides on **every** poll (rule 3: a poll without one is
        ``400 invalid_request``), and the credential the client is configured with
        is sent here exactly as at :meth:`_device_authorize_form` (rule 2).
        """
        form = {
            "grant_type": DEVICE_CODE_GRANT_TYPE,
            "device_code": _expose_secret(device_code),
            "client_id": self._require_oidc_client_id(),
        }
        self._append_client_secret(form)
        return form

    def _device_authorization_url(
        self, configuration: OidcConfiguration, tenant_id: str | None
    ) -> str:
        """The device authorization endpoint URL with the mandatory
        ``?tenant_id=<uuid>`` query parameter.

        Raises:
            AuthError: when the discovery document advertises no
                ``device_authorization_endpoint``. The URL is never built by
                concatenation onto the issuer — that works against AXIAM and
                breaks against every other OP the same code is pointed at.
        """
        endpoint = self._preferred_optional_endpoint(
            configuration,
            "device_authorization_endpoint",
            configuration.device_authorization_endpoint,
        )
        if not endpoint:
            raise AuthError(
                "the authorization server's discovery document advertises no "
                "device_authorization_endpoint: this server does not support the device "
                "grant (CONTRACT.md §14.1)."
            )
        return self._endpoint_url(endpoint, tenant_id)

    @reads_answer("device_authorize")
    def _build_device_authorization(self, wire: dict[str, Any]) -> DeviceAuthorization:
        """Convert a ``DeviceAuthorizationResponse`` body into the model."""
        interval = wire.get("interval")
        return DeviceAuthorization(
            device_code=SecretStr(wire["device_code"]),
            user_code=wire["user_code"],
            verification_uri=wire["verification_uri"],
            verification_uri_complete=wire.get("verification_uri_complete"),
            expires_in=wire["expires_in"],
            # §14.2 rule 2: the interval comes from the response; only its
            # absence falls back to the RFC default. A server-sent 0 is
            # treated as absent — polling with no delay is never what the
            # server meant, and RFC 8628 §3.2 makes 5 s the floor.
            interval=(
                interval
                if isinstance(interval, int) and interval > 0
                else DEFAULT_POLL_INTERVAL_SECONDS
            ),
        )

    @staticmethod
    def _device_poll_outcome(exc: BaseException) -> str:
        """Classify a failed poll per §14.2.

        Returns ``"pending"``, ``"slow_down"``, ``"rate_limited"`` (a ``429``
        ``rate_limit_exceeded``, which rule 9 makes non-terminal and which does
        **not** raise the interval), ``"retry"`` (a transport or 5xx failure,
        which rule 6 makes non-terminal) or ``"terminal"``.

        §14.2 rule 5: all five RFC 8628 §3.5 answers arrive as ``400``, which
        the §2 taxonomy would map to one indistinguishable error — so this
        dispatches on the ``error`` field *first*.
        """
        code = getattr(exc, "error", None)
        if code == "authorization_pending":
            return "pending"
        if code == "slow_down":
            return "slow_down"
        if code == "rate_limit_exceeded":
            return "rate_limited"
        if code is not None:
            return "terminal"
        if isinstance(exc, NetworkError):
            return "retry"
        return "terminal"

    def _device_poll_absorb(self, exc: BaseException, schedule: PollSchedule) -> bool:
        """Apply the §14.2 reaction to one failed poll; ``True`` to keep polling.

        ``False`` means the failure is terminal and the caller re-raises it. Pure
        schedule bookkeeping, shared by the sync and async device-code loops.
        """
        outcome = self._device_poll_outcome(exc)
        if outcome == "pending":
            return True
        if outcome == "retry":
            # §16.1: a 5xx's Retry-After survives a declined in-poll retry; the next
            # wait is at least that, and tick() ends the grant if it reaches the
            # deadline (C164-48).
            retry_after_ms = getattr(exc, "retry_after_ms", None)
            if retry_after_ms is not None:
                schedule.rate_limited(retry_after_ms / 1000.0)
            return True
        if outcome == "slow_down":
            schedule.slow_down()
            return True
        if outcome == "rate_limited":
            # §14.2 rule 9: waited out as one interval, interval unchanged.
            retry_after_ms = getattr(exc, "retry_after_ms", None)
            schedule.rate_limited(retry_after_ms / 1000.0 if retry_after_ms is not None else None)
            return True
        return False

    def _handle_device_poll_response(
        self, response: httpx.Response, configuration: OidcConfiguration
    ) -> OidcTokenSet:
        """Parse one device-poll answer, reading the **status before the body**
        (§14.2 rules 6 and 9, contract 1.64 amended; C164-01, -03, -04).

        * A ``5xx`` is the §2 :class:`~axiam_sdk.NetworkError` whatever its body
          (AXIAM answers ``500 {"error": "server_error", ...}``): a restart or a
          datastore fault does not end a grant the user has approved.
        * Any ``429`` is ``OAuthProtocolError`` with ``error ==
          "rate_limit_exceeded"`` and ``retry_after_ms`` from ``Retry-After``,
          whatever the body names -- AXIAM's own carries no ``error_description``,
          and a ``429`` that says ``slow_down`` must not raise the interval.
        * Everything else goes through the ``/oauth2/token`` mapping, where the
          ``400`` ``authorization_pending`` / ``slow_down`` / terminal answers
          dispatch on ``error`` (rule 5).
        """
        status = response.status_code
        if status >= 500:
            raise error_from_http_status(status, "token request failed", response=response)
        if status == httpx.codes.TOO_MANY_REQUESTS:
            description = "too many requests"
            mapped = error_from_oauth2_response(
                status, response, "token request failed", description_optional=True
            )
            if isinstance(mapped, OAuthProtocolError) and mapped.error_description:
                description = mapped.error_description
            error = OAuthProtocolError("rate_limit_exceeded", description)
            error.retry_after_ms = retry_after_ms_of(response)
            raise error
        return self._handle_token_response(response, configuration, None)

    @staticmethod
    def _device_expired_error() -> AuthError:
        """The client-side deadline error (§14.2 rule 4).

        Reported under the same ``expired_token`` code the server would have
        used, so a caller's branch does not care which side noticed first.
        """
        return OAuthProtocolError(
            "expired_token",
            "the device authorization expired before the user completed it "
            "(client-side deadline from expires_in; CONTRACT.md §14.2 rule 4)",
        )

    # ------------------------------------------------------------------
    # §33 CIBA (contract 1.58)
    # ------------------------------------------------------------------

    def _ciba_client_auth(self, operation: str) -> dict[str, str]:
        """The client authentication both CIBA wire calls carry (§33.1): the
        ``client_id`` plus, for a ``client_secret_post`` client, the secret.
        A ``tls_client_auth`` client (a §6.1 client certificate) sends
        ``client_id`` only -- its certificate is the credential.

        Raises:
            AuthError: client-side, with no request, when this client has
                neither a secret nor a certificate -- a CIBA client is never
                public -- or no ``client_id``.
        """
        client_id = self._require_oidc_client_id()
        if self._oidc_client_secret is None and not self._session.presents_client_certificate:
            raise AuthError(
                f"{operation} requires client authentication: a CIBA client is never public "
                "-- construct the client with client_secret or a §6.1 client certificate "
                "(CONTRACT.md §33.1)."
            )
        auth = {"client_id": client_id}
        self._append_client_secret(auth)
        return auth

    def _ciba_endpoint_url(self, configuration: OidcConfiguration, tenant_id: str | None) -> str:
        """``backchannel_authentication_endpoint`` (its §21.3 rule 2 alias on an
        mTLS call) with the mandatory ``tenant_id`` query parameter.

        Raises:
            AuthError: when the discovery document advertises none -- the URL
                is never built by concatenation, and no alias is synthesised.
        """
        endpoint = self._preferred_optional_endpoint(
            configuration,
            "backchannel_authentication_endpoint",
            configuration.backchannel_authentication_endpoint,
        )
        if not endpoint:
            raise AuthError(
                "the authorization server's discovery document advertises no "
                "backchannel_authentication_endpoint: this server does not support CIBA "
                "(CONTRACT.md §33.1)."
            )
        return self._endpoint_url(endpoint, tenant_id)

    def ciba_handle_ping(
        self,
        headers: Mapping[str, Any] | Iterable[tuple[Any, Any]],
        body: bytes | str,
        expected_token: SecretStr | str,
    ) -> SecretStr:
        """Check a ping AXIAM delivered to your notification endpoint and
        return the ``auth_req_id`` it names (CIBA Core §10.2, CONTRACT.md
        §33.1). **No I/O**, synchronous on both clients.

        ``headers`` are the request's headers in any framework's shape -- a
        mapping, ``(name, value)`` pairs, or an object with ``multi_items()``
        (Starlette, httpx), which lets a duplicated header be seen; ``body`` is
        the raw body; ``expected_token`` the ``client_notification_token`` you
        sent with the request.

        1. Exactly one ``Authorization`` header: ``Bearer`` (any case), one
           space and the token, compared in constant time
           (:func:`hmac.compare_digest`). Otherwise :class:`~axiam_sdk.AuthError`,
           whose message names no value.
        2. A JSON object with a non-empty string ``auth_req_id``; any other
           member is ignored. Otherwise a local ``ValidationError``.

        It neither answers the HTTP request nor calls the token endpoint:
        answer ``204`` as soon as this returns, **then** ``ciba_poll`` --
        AXIAM retries a ping that is not answered quickly. Nor does it check
        that the ``auth_req_id`` is one you issued: the token endpoint answers
        ``invalid_grant`` for any other.
        """
        return handle_ping(headers, body, expected_token)

    # ------------------------------------------------------------------
    # §15 token exchange (RFC 8693)
    # ------------------------------------------------------------------

    def _token_exchange_form(
        self,
        *,
        subject_token: SecretStr | str,
        subject_token_type: str,
        actor_token: SecretStr | str | None,
        scopes: Sequence[str] | None,
        audience: str | None,
        resource: str | None,
        client_ip: str | None = None,
    ) -> dict[str, str]:
        """Build the RFC 8693 exchange form body (§15.1).

        The exchanging client **authenticates**: unlike §14's device, this is
        a confidential service, so a client with no secret fails here —
        client-side, with no wire call.
        """
        form = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": _expose_secret(subject_token),
            # Whatever the caller named, verbatim. The subject token is NEVER
            # decoded to pick this (§15.7): which kind of token the caller
            # holds is the caller's to know, and a guess here is the
            # difference between a request that is refused and one that is
            # silently reinterpreted.
            "subject_token_type": subject_token_type,
            "client_id": self._require_oidc_client_id(),
            "client_secret": self._require_client_secret("token_exchange"),
        }
        if actor_token is not None:
            form["actor_token"] = _expose_secret(actor_token)
            # Sent exactly when `actor_token` is: RFC 8693 §2.1 requires the
            # pair, and the type alone is a malformed request.
            form["actor_token_type"] = ACCESS_TOKEN_TYPE
        if scopes is not None:
            form["scope"] = " ".join(scopes)
        if audience is not None:
            form["audience"] = audience
        if resource is not None:
            form["resource"] = resource
        if client_ip is not None:
            form["axiam_client_ip"] = client_ip
        return form

    @reads_answer("exchange_token")
    def _handle_exchange_response(self, response: httpx.Response) -> ExchangedToken:
        """Parse a token-exchange response into an :class:`ExchangedToken`.

        §15.3: a non-2xx body is mapped through the same
        ``OAuth2ErrorResponse`` path as every other ``/oauth2/*`` call, so the
        six §15.3 codes reach the caller verbatim in ``error``.
        """
        if response.status_code != httpx.codes.OK:
            raise error_from_oauth2_response(
                response.status_code, response, "token exchange request failed"
            )
        wire = response.json()
        return ExchangedToken(
            access_token=SecretStr(wire["access_token"]),
            issued_token_type=wire["issued_token_type"],
            token_type=wire["token_type"],
            expires_in=wire["expires_in"],
            scope=wire.get("scope"),
        )

    # ------------------------------------------------------------------
    # §20 UMA 2.0 — Protection API and ticket grant
    # ------------------------------------------------------------------

    def _uma_protection_url(self, path: str) -> str:
        """A Protection API URL. These are host-root paths fixed by UMA 2.0
        FedAuthz §2.2, not discovery-provided endpoints."""
        return f"{normalize_origin(self._session.base_url)}{path}"

    def _uma_resource_url(self, resource_id: str) -> str:
        """The URL of one resource set, its id as one path segment."""
        segment = path_segment(resource_id, "resource_id", "uma resource set")
        return self._uma_protection_url(f"/uma2/rreg/resource_set/{segment}")

    def _uma_protection_headers(self, pat: SecretStr | str) -> dict[str, str]:
        """The PAT goes in ``Authorization``.

        It is an explicit argument on every Protection API call rather than
        this client's own session, because a PAT must be a
        **client-credentials** token — a ticket binds to the ``client_id`` that
        minted it — and this client's session is usually a *user* session,
        which names no client to bind to (§20.2 rule 1).
        """
        return {"Authorization": f"Bearer {_expose_secret(pat)}"}

    def _uma_resource_payload(self, resource: ResourceSet) -> dict[str, object]:
        """The wire body for a register/update.

        ``resource_scopes`` is always sent, even when empty: an update
        **replaces** the scope list, and omitting the key would leave the
        server's copy untouched (§20.2 rule 8).
        """
        payload: dict[str, object] = {
            "name": resource.name,
            "resource_scopes": list(resource.resource_scopes),
        }
        if resource.type is not None:
            payload["type"] = resource.type
        return payload

    @reads_answer("uma_protection")
    def _handle_uma_protection_response(self, response: httpx.Response, fallback: str) -> object:
        """Raise on a non-2xx Protection API response, else return the JSON."""
        if response.status_code >= httpx.codes.BAD_REQUEST:
            raise error_from_oauth2_response(response.status_code, response, fallback)
        if response.status_code == httpx.codes.NO_CONTENT or not response.content:
            return None
        return response.json()

    def _resource_set_from_wire(self, wire: object) -> ResourceSet:
        """Map the snake_case wire body onto :class:`ResourceSet`.

        ``_id`` becomes ``id``: it **is** the AXIAM resource id, so the value
        is carried across unchanged rather than translated.
        """
        data = cast("dict[str, object]", wire)
        return ResourceSet(
            id=cast("str | None", data.get("_id")),
            name=cast("str", data["name"]),
            type=cast("str | None", data.get("type")),
            resource_scopes=cast("list[str]", data.get("resource_scopes") or []),
        )

    def _uma_ticket_form(
        self, *, ticket: SecretStr | str, claim_token: SecretStr | str
    ) -> dict[str, str]:
        """Build the uma-ticket grant form body (§20.1).

        ``claim_token`` is a **required** parameter, though UMA 2.0 §3.3.1
        marks it optional: v1 implements neither incremental authorization nor
        claims-gathering, so it is the only channel that names a requesting
        party. Defaulting it to the resource server's own PAT would mint an RPT
        for the resource server instead of for the user (§20.2 rule 2).
        """
        return {
            "grant_type": UMA_TICKET_GRANT_TYPE,
            "ticket": _expose_secret(ticket),
            "claim_token": _expose_secret(claim_token),
            "claim_token_format": UMA_CLAIM_TOKEN_FORMAT,
            "client_id": self._require_oidc_client_id(),
            "client_secret": self._require_client_secret("uma_exchange_ticket"),
        }

    @reads_answer("uma_exchange_ticket")
    def _handle_rpt_response(self, response: httpx.Response) -> RequestingPartyToken:
        """Parse a uma-ticket grant response into a
        :class:`RequestingPartyToken`.

        §20.4: the non-2xx body goes through the same ``OAuth2ErrorResponse``
        path as every other ``/oauth2/*`` call, so ``invalid_grant`` and
        ``access_denied`` reach the caller verbatim in ``error`` — including
        when ``access_denied`` arrives as **403** (UMA 2.0 §3.3.6) rather than
        the 400 every other OAuth2 error uses.
        """
        if response.status_code != httpx.codes.OK:
            raise error_from_oauth2_response(
                response.status_code, response, "uma ticket exchange request failed"
            )
        wire = response.json()
        return RequestingPartyToken(
            access_token=SecretStr(wire["access_token"]),
            token_type=wire["token_type"],
            expires_in=wire["expires_in"],
        )

    # ------------------------------------------------------------------
    # §12.7 logout helpers
    # ------------------------------------------------------------------

    def _logout_url_impl(
        self,
        configuration: OidcConfiguration,
        *,
        id_token: SecretStr | str,
        post_logout_redirect_uri: str | None,
        state: str | None,
    ) -> str:
        """Build the RP-initiated logout URL (§12.7.2).

        ``end_session_endpoint`` is read from discovery and never synthesised
        from the issuer (rule 1). ``post_logout_redirect_uri`` is passed
        through **unvalidated against any local list** (rule 3): the
        allow-list lives in the client's server-side registration, and a
        client-side copy would drift and reject a URI an operator had just
        registered.
        """
        endpoint = configuration.end_session_endpoint
        if not endpoint:
            raise AuthError(
                "the authorization server's discovery document advertises no "
                "end_session_endpoint: this server does not support RP-initiated logout "
                "(CONTRACT.md §12.7.2 rule 1)."
            )
        params = {"id_token_hint": _expose_secret(id_token)}
        if post_logout_redirect_uri is not None:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
        if state is not None:
            params["state"] = state
        endpoint = _discovered(endpoint, "end_session_endpoint")
        return str(httpx.URL(endpoint).copy_merge_params(params))

    def _verify_logout_token_impl(
        self, token: str, configuration: OidcConfiguration
    ) -> VerifiedLogoutToken:
        """Verify a back-channel logout token (§12.7.3).

        Every check exists because skipping it has a name — see the public
        ``verify_logout_token`` docstring on the client classes.
        """
        verifier = self._verifier_for(configuration.jwks_uri)
        try:
            claims = verifier.verify_logout_token_signature(token)
        except AuthError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalized to the §2 taxonomy
            # The message never embeds the token: an unverifiable logout token
            # is exactly the case a naive implementation logs verbatim.
            raise AuthError(f"logout token signature verification failed: {exc}") from None

        if claims.get("iss") != configuration.issuer:
            raise AuthError("logout token issuer does not match the discovery document")
        if claims.get("aud") != self._require_oidc_client_id():
            raise AuthError("logout token audience does not match this client_id")

        # Without this check the whole method is an elaborate way to accept an
        # ID token.
        events = claims.get("events")
        if not isinstance(events, dict) or not isinstance(
            events.get(BACKCHANNEL_LOGOUT_EVENT), dict
        ):
            raise AuthError(
                "not a logout token: the events claim does not carry "
                "http://schemas.openid.net/event/backchannel-logout"
            )

        if "nonce" in claims:
            raise AuthError(
                "logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 forbids: "
                "this is an ID token being replayed as a logout token"
            )

        sid = claims.get("sid")
        sub = claims.get("sub")
        # §12.7.3 rule 5: each of the two that is present is a non-empty string.
        if any(name in claims and not _is_text(claims[name]) for name in ("sid", "sub")):
            raise AuthError("logout token carries a sid or sub that is not a non-empty string")
        if sid is None and sub is None:
            raise AuthError("logout token names neither sid nor sub, so it identifies no session")

        now = int(time.time())
        skew = int(resolve_clock_skew_sec(self._oidc_clock_skew_sec))
        exp = claims.get("exp")
        iat = claims.get("iat")
        if exp is None or math.floor(exp) + skew < now:
            raise AuthError("logout token has expired")
        if iat is None or math.ceil(iat) - skew > now:
            raise AuthError("logout token was issued in the future")
        if now - iat > MAX_LOGOUT_TOKEN_AGE_SECONDS + skew:
            raise AuthError("logout token is too old to be a live delivery")

        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise AuthError("logout token carries no jti, so the RP cannot dedup redeliveries")

        return VerifiedLogoutToken(sid=sid, sub=sub, jti=jti)
