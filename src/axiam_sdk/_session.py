"""Shared REST session: one cookie jar, CSRF capture, tenant header
injection, lazily-built sync+async httpx clients (CF-01/CF-02/CF-03).

Mirrors ``the Go SDK's client.go``'s ``decorateRequest``/``captureCSRFFromResponse``/
``doRequest`` choke-point pattern and
``the TypeScript SDK's src/rest/session.ts``'s shared-session shape, adapted to
Python's sync+async duality (D-01).

CRITICAL — cookie-jar sharing (Assumption A1, empirically verified against
the pinned httpx 0.27.2): passing the SAME httpx cookie-jar wrapper instance
to both ``httpx.Client(cookies=...)`` and ``httpx.AsyncClient(cookies=...)``
does NOT share the underlying jar — the wrapper class's constructor copies
an existing wrapper argument's entries into a brand-new
``http.cookiejar.CookieJar()`` (see httpx's ``_models.py``). The only way to
get genuine sharing is to construct a raw ``http.cookiejar.CookieJar()``
directly and pass THAT to both clients — the wrapper constructor takes a
raw ``CookieJar`` as-is (the ``else`` branch) instead of copying it. This
module therefore owns one ``http.cookiejar.CookieJar`` and passes it,
wrapped once in a single wrapper instance, to both clients' ``cookies=``
kwarg — see ``sync_client``/``async_client`` below.
"""

from __future__ import annotations

import asyncio
import copy
import functools
import http.cookiejar
import os
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx
from pydantic import SecretStr

from axiam_sdk import _send_mark
from axiam_sdk._errors import AuthError, NetworkError
from axiam_sdk._pq_tls import negotiated_group, prefer_hybrid_group
from axiam_sdk._run_gate import RunGate
from axiam_sdk._tls_floor import enforces_tls13, require_tls13
from axiam_sdk._tls_identity import normalize_pem, validate_client_identity
from axiam_sdk._url_policy import require_https
from axiam_sdk.token.refresh_guard import RefreshGuard

if TYPE_CHECKING:
    from http.cookiejar import CookieJar

    from axiam_sdk._client import _PrincipalScope


class _StampingClient(httpx.Client):
    """The session's sync transport. ``build_request`` merges the jar's cookies, so it notes the
    credential epoch first: an answer is committed only under the epoch of the cookies it was
    asked with."""

    def __init__(self, session: _Session, **kwargs: Any) -> None:
        """Bind to ``session``; ``kwargs`` are :class:`httpx.Client`'s."""
        super().__init__(**kwargs)
        self._session = session

    def build_request(self, *args: Any, **kwargs: Any) -> httpx.Request:
        """:meth:`httpx.Client.build_request`, stamped."""
        epoch = self._session.credential_epoch
        request = super().build_request(*args, **kwargs)
        request.extensions.setdefault(_send_mark.EPOCH_EXTENSION, epoch)
        return request


class _StampingAsyncClient(httpx.AsyncClient):
    """Async twin of :class:`_StampingClient`."""

    def __init__(self, session: _Session, **kwargs: Any) -> None:
        """Bind to ``session``; ``kwargs`` are :class:`httpx.AsyncClient`'s."""
        super().__init__(**kwargs)
        self._session = session

    def build_request(self, *args: Any, **kwargs: Any) -> httpx.Request:
        """:meth:`httpx.AsyncClient.build_request`, stamped."""
        epoch = self._session.credential_epoch
        request = super().build_request(*args, **kwargs)
        request.extensions.setdefault(_send_mark.EPOCH_EXTENSION, epoch)
        return request


def validate_custom_ca(custom_ca: object) -> str | ssl.SSLContext | None:
    """The one ``custom_ca`` rule (CONTRACT.md §6): a CA-bundle file path, a CA directory, inline
    PEM text, PEM ``bytes`` (returned as ASCII text), or an ``ssl.SSLContext`` that keeps server
    verification on (``verify_mode == CERT_REQUIRED`` and ``check_hostname``) and refuses TLS 1.2
    and older (``minimum_version == TLSv1_3``, §6.3: the SDK never modifies it). ``None`` and
    ``""`` mean unset. Anything else is a ``ValueError`` that never echoes the value."""
    if custom_ca is None or custom_ca == "":
        return None
    if isinstance(custom_ca, str):
        return custom_ca
    if isinstance(custom_ca, bytes):
        try:
            text = custom_ca.decode("ascii")
        except UnicodeDecodeError:
            text = ""
        if _looks_like_pem(text):
            return text
    if (
        isinstance(custom_ca, ssl.SSLContext)
        and custom_ca.verify_mode == ssl.CERT_REQUIRED
        and custom_ca.check_hostname is True
        and enforces_tls13(custom_ca)
    ):
        return custom_ca
    raise ValueError(
        "custom_ca must be a CA-bundle path or directory, inline PEM (str or bytes), or an "
        "ssl.SSLContext with verify_mode=CERT_REQUIRED, check_hostname=True and "
        "minimum_version=TLSv1_3 (CONTRACT.md §6, §6.3)"
    )


def build_trust_context(custom_ca: str | ssl.SSLContext | None) -> ssl.SSLContext:
    """A strict client-side ``ssl.SSLContext`` (``check_hostname`` on, ``CERT_REQUIRED``) that
    trusts the system store plus ``custom_ca`` — an inline PEM via ``cadata=``, a directory via
    ``capath=``, anything else as a CA-bundle path via ``cafile=`` (CONTRACT.md §6). A validated
    ``SSLContext`` is used as-is: it is the caller's, and is never modified (§6.2 rule 3).
    A context built here offers ``X25519MLKEM768`` first where the runtime can (§6.2 rule 1) and
    never negotiates below TLS 1.3 (§6.3). Never weakens server verification."""
    if isinstance(custom_ca, ssl.SSLContext):
        return custom_ca
    context = require_tls13(prefer_hybrid_group(ssl.create_default_context()))
    if custom_ca:
        if _looks_like_pem(custom_ca):
            context.load_verify_locations(cadata=custom_ca)
        elif os.path.isdir(custom_ca):
            context.load_verify_locations(capath=custom_ca)
        else:
            context.load_verify_locations(cafile=custom_ca)
    return context


def _looks_like_pem(value: str) -> bool:
    """Heuristically decide whether ``custom_ca`` is inline PEM text rather
    than a filesystem path.

    ``custom_ca`` has historically been a CA-bundle *file path* (the existing,
    still-supported form). When the mTLS ``SSLContext`` path is active, the
    same value may instead be inline PEM (``str``/``bytes`` content), which
    must be fed to ``load_verify_locations(cadata=...)`` rather than treated as
    a path. A value containing a PEM ``BEGIN`` armor line is inline data; any
    other value is treated as a path (``cafile``), preserving current
    behavior.

    Args:
        value: The ``custom_ca`` string to classify.

    Returns:
        ``True`` if ``value`` contains a PEM armor line (inline data),
        ``False`` if it should be treated as a filesystem path.
    """
    return "-----BEGIN" in value


# HTTP methods that echo the captured CSRF token per CONTRACT.md §3
# (non-browser: capture-from-response-header, echo-on-state-changing-request).
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_DEFAULT_CONNECT_TIMEOUT = 10.0
_DEFAULT_READ_TIMEOUT = 30.0

#: The cookies that make up a session, replaced as one by a sign-in.
_SESSION_COOKIES = frozenset({"axiam_access", "axiam_refresh", "axiam_csrf"})


def _withhold_session(request: httpx.Request) -> None:
    """§9 rule 10: a sign-in carries nothing of the session before it -- no session cookie, CSRF
    header or bearer. The federation binding cookie is not part of a session and stays."""
    request.headers.pop("X-CSRF-Token", None)
    request.headers.pop("Authorization", None)
    sent = request.headers.pop("Cookie", "")
    kept = [
        pair
        for pair in (part.strip() for part in sent.split(";"))
        if pair and pair.partition("=")[0] not in _SESSION_COOKIES
    ]
    if kept:
        request.headers["Cookie"] = "; ".join(kept)


class _SessionJar(http.cookiejar.CookieJar):
    """The session's jar. ``httpx`` stores a response's cookies as soon as it arrives, whoever
    sent the request; this jar ignores that, and takes cookies only through :meth:`commit`, once
    the SDK has decided that the response belongs to the current session (§9 rule 10)."""

    def __init__(self) -> None:
        """An empty jar that stores nothing by itself."""
        super().__init__()
        self._committing = threading.local()

    def extract_cookies(self, response: Any, request: Any) -> None:
        """Do nothing, unless :meth:`commit` is what asks."""
        if getattr(self._committing, "on", False):
            super().extract_cookies(response, request)

    def commit(self, response: httpx.Response) -> None:
        """Store the cookies ``response`` sets."""
        self._committing.on = True
        try:
            httpx.Cookies(self).extract_cookies(response)
        finally:
            self._committing.on = False


def _best_cookie(jar: http.cookiejar.CookieJar, name: str) -> str | None:
    """The value of the cookie ``name`` with the longest path, if the jar holds one."""
    matches = [cookie for cookie in jar if cookie.name == name]
    if not matches:
        return None
    return max(matches, key=lambda cookie: len(cookie.path or "")).value


class _UntilDeadline(httpx.SyncByteStream):
    """A response body that may not arrive past ``end``. ``httpx``'s read timeout bounds each
    read only, so a server that trickles bytes would otherwise never be given up on."""

    def __init__(self, stream: httpx.SyncByteStream, end: float, request: httpx.Request) -> None:
        """Read ``stream`` until ``end``, on the monotonic clock."""
        self._stream, self._end, self._request = stream, end, request

    def __iter__(self) -> Iterator[bytes]:
        """The body's chunks, giving up once the deadline has passed."""
        for chunk in self._stream:
            if time.monotonic() > self._end:
                raise httpx.ReadTimeout("the total deadline passed", request=self._request)
            yield chunk

    def close(self) -> None:
        """Close the wrapped stream."""
        self._stream.close()


@dataclass
class _Detached:
    """The credentials a logout took with it (§9 rule 9). Nothing here goes back into the
    session."""

    jar: http.cookiejar.CookieJar
    csrf: str | None
    #: The session held a device token, which names no session at the server.
    sessionless: bool
    org_id: str | None
    tenant_id: str | None
    #: The refresh of this session that was on the wire, if one was.
    inflight: Future[httpx.Response] | None

    def access_cookie(self) -> str | None:
        """The detached access cookie, expired or not."""
        return _best_cookie(self.jar, "axiam_access")

    def live_cookie(self, name: str) -> str | None:
        """The detached cookie ``name``, unless it has expired."""
        now = time.time()
        live = [c for c in self.jar if c.name == name and not c.is_expired(int(now))]
        return live[0].value if live else None

    def absorb(self, response: httpx.Response) -> None:
        """Take a private refresh's cookies and CSRF token, for this logout only."""
        httpx.Cookies(self.jar).extract_cookies(response)
        self.csrf = response.headers.get("X-CSRF-Token") or self.csrf


def _refusing_jar() -> http.cookiejar.CookieJar:
    """A cookie jar whose policy accepts no domain, so it never stores a cookie."""
    return http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))


class _Session:
    """Shared REST session state. Not part of the public API (PEP 8
    leading-underscore convention — see the Phase 19 research notes
    Recommended Project Structure).

    Owns:
    - the single shared cookie jar (``http.cookiejar.CookieJar``), passed to
      BOTH the lazily-built sync ``httpx.Client`` and async
      ``httpx.AsyncClient`` (Assumption A1, see module docstring);
    - CSRF token capture/echo, guarded by a ``threading.Lock`` since it is
      touched from both the sync and async request-issuing code paths;
    - the ``RefreshGuard`` (from 19-02) — a single instance shared by both
      the sync and async call paths on this session;
    - TLS config: ``verify=True`` hardcoded unless ``custom_ca`` is
      supplied — NEVER ``False`` (CF-03/SC#3). There is no parameter on this
      class, or on ``AxiamClient``, that could carry a boolean TLS bypass.
    """

    def __init__(
        self,
        base_url: str,
        tenant_slug: str,
        *,
        custom_ca: str | bytes | ssl.SSLContext | None = None,
        client_cert: str | bytes | None = None,
        client_key: str | bytes | None = None,
        timeout: httpx.Timeout | None = None,
        logger: Any = None,
    ) -> None:
        """Build the session state shared by the lazily-constructed sync and
        async httpx clients.

        Args:
            base_url: The AXIAM server's base URL; also used to derive
                the origin of the header-injection guard in
                :meth:`_prepare_request`.
            tenant_slug: Injected as ``X-Tenant-ID`` on every same-origin
                request (CONTRACT.md §5).
            custom_ca: The sole *server*-trust override (§6) — a PEM CA
                bundle file path, a CA directory, inline PEM (``str`` or ``bytes``), an
                ``ssl.SSLContext`` with
                ``verify_mode=CERT_REQUIRED``, ``check_hostname=True`` and
                ``minimum_version=TLSv1_3`` (not combinable with a client identity), or ``None`` for
                strict default verification. Never a boolean; anything
                else is a ``ValueError``.
            client_cert: Optional PEM client-certificate chain (``str`` or
                ``bytes``) presented for mTLS client authentication
                (CONTRACT.md §6.1). Must be given together with
                ``client_key``. Presenting it never relaxes server
                verification.
            client_key: Optional PEM private key (``str`` or ``bytes``)
                matching ``client_cert`` (CONTRACT.md §6.1). Secret material:
                it is loaded straight into the TLS stack and is never stored
                as an attribute, logged, or exposed via a getter (§7).
            timeout: Overrides the default httpx connect/read/write/pool
                timeouts when supplied.
            logger: An injectable logger (D-15); stored as-is, not wrapped.

        Raises:
            ValueError: if exactly one of ``client_cert``/``client_key`` is
                supplied, or if the supplied client identity is not valid PEM.
        """
        self.base_url = require_https(base_url, "base_url")
        # Host of our own origin — used to gate tenant/CSRF header injection
        # so those secrets never travel to a different host (defense in depth
        # against a cross-origin request or a followed redirect).
        own = httpx.URL(base_url)
        self._origin = (own.scheme, own.host, own.port)
        self.tenant_slug = tenant_slug
        self._timeout = timeout or httpx.Timeout(
            connect=_DEFAULT_CONNECT_TIMEOUT,
            read=_DEFAULT_READ_TIMEOUT,
            write=_DEFAULT_READ_TIMEOUT,
            pool=_DEFAULT_CONNECT_TIMEOUT,
        )
        # SC#3/CF-03: the ONLY TLS escape hatch is a custom-CA path/bundle —
        # never a boolean. When no client certificate is configured, `_verify`
        # is a strict context: httpx's own default (certifi roots) without a
        # custom CA, else one trusting the custom CA. A boolean bypass value is
        # never assigned here.
        #
        # When a client certificate IS configured (mTLS, §6.1), `_verify`
        # becomes a strict `ssl.SSLContext` that (a) keeps full server
        # verification on and (b) additionally loads the client identity via
        # `load_cert_chain`. Server-trust and client-identity code stay in
        # separate methods so the CI TLS-bypass lint gate is never tripped.
        validate_client_identity(client_cert, client_key)
        #: The raw server-trust override, kept so a JWKS fetch can trust it without the identity.
        trust = validate_custom_ca(custom_ca)
        self.custom_ca = trust
        # CONTRACT.md §6.2: without a custom CA the context is httpx's own default (certifi
        # roots, SSL_CERT_FILE / SSL_CERT_DIR honoured), built here rather than by httpx so that
        # the SDK owns it: one context for its four transports, the one §6.2's capability query
        # inspects, and the one `prefer_hybrid_group` may configure; `require_tls13` gives every
        # SDK-built context the §6.3 TLS 1.3 floor. A caller's `ssl.SSLContext` is used untouched
        # (`validate_custom_ca` has checked it already carries that floor).
        self._verify: ssl.SSLContext
        if client_cert is not None and client_key is not None:
            if isinstance(trust, ssl.SSLContext):
                # load_cert_chain would put the identity on the caller's own context, which a
                # JWKS fetch (or anything else holding it) would then present to any host.
                raise ValueError(
                    "custom_ca as an ssl.SSLContext cannot be combined with client_cert/"
                    "client_key: pass a CA path or inline PEM (CONTRACT.md §6.1)"
                )
            self._verify = self._build_mtls_context(trust, client_cert, client_key)
        else:
            # A str is built into a context here: handing httpx the string would make it a
            # cafile and fail an inline PEM at the first request.
            self._verify = (
                build_trust_context(trust)
                if trust
                else require_tls13(prefer_hybrid_group(httpx.create_ssl_context()))
            )

        # Whether this session presents a §6.1 client certificate, and so
        # whether CONTRACT.md §21.3 rule 2 applies to the calls it makes. The
        # identity is configured once and presented on every request, so "is
        # this call going over mutual TLS" has a whole-session answer here
        # rather than a per-call one.
        self.presents_client_certificate: bool = client_cert is not None and client_key is not None

        # Assumption A1: share ONE raw http.cookiejar.CookieJar between both
        # clients by wrapping it in exactly one cookie-jar wrapper instance
        # and handing that same instance's `.jar` to both — see module
        # docstring for why constructing a fresh wrapper per client does
        # NOT share state.
        self._jar = _SessionJar()
        self._cookies = httpx.Cookies(self._jar)
        # The bound on a whole sign-in, refresh or logout, body included (§9 rule 10).
        connect = self._timeout.connect or _DEFAULT_CONNECT_TIMEOUT
        self.deadline: float = connect + (self._timeout.read or _DEFAULT_READ_TIMEOUT)

        self._csrf_token: str | None = None
        self._csrf_lock = threading.Lock()

        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None
        # The session-free transports (CONTRACT.md §28.12.2 rule 3, §32.7):
        # same TLS policy, no shared cookie jar, no redirects. Lazily built.
        self._bare_sync_client: httpx.Client | None = None
        self._bare_async_client: httpx.AsyncClient | None = None

        # CONTRACT.md §18 shutdown flag, shared by every AxiamClient/
        # AsyncAxiamClient handle over this session (CONTRACT.md §5.2 rule 1
        # -- `acting_tenant()`/`clear_acting_tenant()` return a new handle
        # over the SAME session). A handle keeps its own `_closed` too, for
        # `close()` called on that handle directly; this one is what makes a
        # close on ANY handle close the shared httpx transport for all of
        # them, so a sibling handle fails with the clean `_ensure_open`
        # NetworkError rather than a raw closed-transport error from httpx.
        self.closed = False

        # Shared single-flight refresh guard (19-02) — one instance for
        # both the sync and async REST call paths on this session.
        self.refresh_guard = RefreshGuard()

        # CONTRACT.md §9 rules 8 and 10: every request belongs to the session it was sent
        # under. The epoch moves at each session change: a sign-in adopted, a logout, a close.
        self._epoch_lock = threading.RLock()
        #: ``manifest.plan`` and ``apply`` of this session take turns (§27.6.1).
        self.run_gate = RunGate()
        self.credential_epoch = 0
        self.changed_at = 0
        #: How often the session was ended (logout, close): a sign-in begun before is refused.
        self.ended = 0
        # Sign-ins are ordered by their start: `_adopted` is that of the one adopted last.
        self._started = 0
        self._adopted = 0
        #: When a refresh last renewed the session's access token (the send clock).
        self.renewed_at = 0
        #: The signed-in account's own tenant, where its sign-in named one (§5.2.2).
        self.principal_tenant_id: str | None = None
        #: Set by a logout, cleared by the next credential: authenticated calls are then
        #: refused without a wire call.
        self.signed_out = False
        #: The organization UUID of the session, from its access token.
        self.org_id: str | None = None
        #: The tenant UUID of the session, from the same token.
        self.tenant_id: str | None = None
        #: The session refresh on the wire, for a logout to take its result.
        self._inflight: Future[httpx.Response] | None = None

        self._logger = logger

        #: CONTRACT.md §6.2 rule 5 — the key-exchange group of the most recent REST response's
        #: TLS connection, where the runtime reports it (Python 3.15+); else ``None``.
        self.negotiated_key_exchange_group: str | None = None

        # CONTRACT.md §6.1 rule 6 (contract 1.51) — the mTLS device login's
        # adopted credential, sent as `Authorization: Bearer` on every
        # subsequent request rather than through the cookie jar. `None`
        # until `authenticate_device()` adopts one. Held here, not on the
        # AxiamClient/AsyncAxiamClient handle, for the same reason the
        # cookie jar is: it names the SESSION's identity, and every handle
        # sharing this session (CONTRACT.md §5.2 rule 1) shares one identity.
        self.bearer_token: SecretStr | None = None

        # CONTRACT.md §5.2 rule 1 (contract 1.51; CONTRACT 1.52 N5.3) — what
        # the last completed login on ANY handle over this session reported
        # about the principal's reach. Held on the session, not on a
        # handle: "one gate per session" — a login on any handle changes
        # what every handle sharing this session gates `acting_tenant()`
        # on. `_AxiamClientBase._principal_scope` (`_client.py`) is a
        # property that reads/writes this field, so every existing
        # `self._principal_scope = ...` call site already writes through
        # to here rather than to a per-handle copy.
        self.principal_scope: _PrincipalScope | None = None

    def adopt_bearer_credential(self, token: SecretStr) -> None:
        """Adopt *token* as this session's credential (§6.1 rule 6) in place
        of the cookie jar.

        The jar is cleared first. The server sets no cookie on
        ``POST /api/v1/auth/device``, and REST authentication until 1.51 was
        cookie-only — so a cookie left from an EARLIER session would
        otherwise silently win over the bearer header at the point the
        request actually reaches the server (§4/§5's own choke point merges
        jar cookies into every request at build time), and the request would
        run as that earlier session's principal. Clearing removes that
        possibility rather than relying on every call site to override it;
        :meth:`~axiam_sdk._client._AxiamClientBase._apply_bearer_credential`
        additionally sends an explicit empty ``Cookie`` header on every
        request while a bearer credential is held, so the two defences do
        not depend on each other. The refresh guard is reset too: §6.1 rule
        6 gives this credential no refresh token, so an earlier session's
        `observed` baseline must not survive into one that has nothing to
        refresh against.
        """
        ticket = _send_mark.signing_in.get()
        with self._epoch_lock:
            if ticket is not None:
                self.require_live(ticket)
                self._adopted = ticket.started
            self.principal_tenant_id = None
            self._bump()
            self._cookies.jar.clear()
            with self._csrf_lock:
                self._csrf_token = None
            self.refresh_guard.reset()
            self._inflight = None
            self.org_id = None
            self.tenant_id = None
            self.bearer_token = token
            self.signed_out = False

    @property
    def lock(self) -> threading.RLock:
        """Held while the session changes, so that nothing is committed in between."""
        return self._epoch_lock

    def _bump(self) -> None:
        """Note a session change. Called with the lock held."""
        self.credential_epoch += 1
        self.changed_at = _send_mark.tick()

    def signing_in_now(self) -> bool:
        """Whether the caller is inside a sign-in of this session."""
        ticket = _send_mark.signing_in.get()
        return ticket is not None and ticket.session is self

    @contextmanager
    def signing_in(self) -> Iterator[None]:
        """Surround a sign-in: its answer is held back until :meth:`adopt` takes it. A sign-in
        that falls back to another one stays the same sign-in."""
        outer = _send_mark.signing_in.get()
        if outer is not None and outer.session is self:
            yield
            return
        with self._epoch_lock:
            self._started += 1
            ticket = _send_mark.SignIn(self, self.ended, self._started)
        reset = _send_mark.signing_in.set(ticket)
        try:
            yield
        finally:
            _send_mark.signing_in.reset(reset)

    def require_live(self, ticket: _send_mark.SignIn) -> None:
        """Raise if a logout or close happened since the sign-in began, or if a sign-in started
        after it has been adopted."""
        if self.closed or ticket.ended != self.ended:
            raise AuthError("the session was ended while the sign-in was in flight")
        if ticket.started < self._adopted:
            raise AuthError("a sign-in started after this one has already been adopted")

    def adopt(
        self, ticket: _send_mark.SignIn, decode: Callable[[str], dict[str, Any]]
    ) -> dict[str, Any]:
        """Make the sign-in's answer the session, in one step, and return its access claims.

        Everything that can fail is checked before anything changes, so an answer that yields
        no session leaves the previous one whole.
        """
        response = ticket.response
        with self._epoch_lock:
            self.require_live(ticket)
            received = http.cookiejar.CookieJar()
            if response is not None:
                httpx.Cookies(received).extract_cookies(response)
            access = _best_cookie(received, "axiam_access")
            if response is None or not access:
                raise AuthError("server response did not set the axiam_access cookie")
            claims = decode(access)
            self._adopted = ticket.started
            self.principal_tenant_id = None
            self._bump()
            for cookie in list(self._jar):
                if cookie.name in _SESSION_COOKIES:
                    self._jar.clear(cookie.domain, cookie.path, cookie.name)
            self._jar.commit(response)
            with self._csrf_lock:
                self._csrf_token = response.headers.get("X-CSRF-Token") or None
            self.refresh_guard.reset()
            self.refresh_guard.seed(
                access, _best_cookie(received, "axiam_refresh"), claims.get("exp")
            )
            self._inflight = None
            self.org_id = claims.get("org_id")
            self.tenant_id = claims.get("tenant_id")
            self.bearer_token = None
            self.signed_out = False
            return claims

    def bind_to_sender(self) -> None:
        """Refuse a refresh asked for on behalf of a request sent under an earlier session,
        and leave the sender a check to run again right before it repeats the request."""
        mark = _send_mark.current.get()
        if mark is None:
            return
        with self._epoch_lock:
            if self.changed_at > mark.sent_at:
                raise AuthError("the session changed while the request was in flight")
            mark.still = functools.partial(self.require_current, self.credential_epoch)

    def refresh_epoch(self) -> int:
        """The epoch a refresh starting now belongs to."""
        return self.credential_epoch

    def require_same_session(self, epoch: int, attempt: int) -> None:
        """Before a §16 attempt: a repeat is only sent under the session the first one was."""
        if attempt > 1:
            self.require_current(epoch)

    def require_current(self, epoch: int) -> None:
        """Raise ``AuthError`` if the session changed, or closed, since ``epoch``."""
        if epoch != self.credential_epoch or self.closed:
            raise AuthError("the session changed while the request was in flight")

    def sending_refresh(self, epoch: int) -> Future[httpx.Response]:
        """The last step before a refresh is sent: check that its session is still the current
        one, and note that its refresh token is now in use."""
        flight: Future[httpx.Response] = Future()
        flight.set_running_or_notify_cancel()
        with self._epoch_lock:
            self.require_current(epoch)
            self._inflight = flight
        return flight

    def refresh_failed(
        self, epoch: int, flight: Future[httpx.Response], error: BaseException
    ) -> None:
        """The refresh got no answer."""
        flight.set_exception(
            error if isinstance(error, Exception) else AuthError("the refresh was abandoned")
        )
        with self._epoch_lock:
            if epoch == self.credential_epoch:
                self._inflight = None

    def commit_refresh(self, epoch: int, response: httpx.Response) -> None:
        """Take a refresh response's cookies and CSRF token into the session, unless it is
        late, in which case nothing of it is kept."""
        with self._epoch_lock:
            self.require_current(epoch)
            self._inflight = None
            self._jar.commit(response)
            self._capture_csrf(response)
            self.renewed_at = _send_mark.tick()

    def store(self, epoch: int, response: httpx.Response) -> None:
        """Take the cookies and CSRF token of an answer into the session, if it was sent under
        the current one (§9 rule 10)."""
        with self._epoch_lock:
            if epoch == self.credential_epoch and not self.closed:
                self._jar.commit(response)
                self._capture_csrf(response)

    def _received(
        self, ticket: _send_mark.SignIn | None, epoch: int, response: httpx.Response
    ) -> None:
        """Hold a sign-in's answer for :meth:`adopt`; store any other one, if it is current."""
        if ticket is not None and ticket.session is self:
            ticket.response = response
        else:
            self.store(epoch, response)

    def send_refresh_sync(self, request: httpx.Request) -> httpx.Response:
        """Send the refresh on the transport that stores no cookie, under the total deadline."""
        self._prepare_request(request)
        return self.exchange_sync(self.bare_sync_client, request)

    async def send_refresh_async(self, request: httpx.Request) -> httpx.Response:
        """Async twin of :meth:`send_refresh_sync`."""
        self._prepare_request(request)
        return await self.exchange_async(self.bare_async_client, request)

    def exchange_sync(self, client: httpx.Client, request: httpx.Request) -> httpx.Response:
        """Send ``request`` and read the answer, body included, within the total deadline."""
        end = time.monotonic() + self.deadline
        response = client.send(request, stream=True)
        try:
            if isinstance(response.stream, httpx.SyncByteStream):
                response.stream = _UntilDeadline(response.stream, end, request)
            response.read()
        finally:
            response.close()
        return response

    async def exchange_async(
        self, client: httpx.AsyncClient, request: httpx.Request
    ) -> httpx.Response:
        """Async twin of :meth:`exchange_sync`."""
        try:
            return await asyncio.wait_for(client.send(request), self.deadline)
        except TimeoutError:
            raise httpx.ReadTimeout("the total deadline passed", request=request) from None

    def is_own_origin(self, url: httpx.URL) -> bool:
        """Whether ``url`` is relative or on the client's own scheme, host and port: the only
        place the session's headers go."""
        return not url.host or (url.scheme, url.host, url.port) == self._origin

    def url(self, path: str) -> httpx.URL:
        """``path`` under this session's base URL."""
        return httpx.URL(self.base_url.rstrip("/") + path)

    def detach(self) -> _Detached:
        """End the session here: take its credentials out, for a logout to send."""
        with self._epoch_lock:
            jar = http.cookiejar.CookieJar()
            for cookie in self._jar:
                jar.set_cookie(copy.copy(cookie))
            detached = _Detached(
                jar=jar,
                csrf=self._get_csrf_token(),
                sessionless=self.bearer_token is not None,
                org_id=self.org_id,
                tenant_id=self.tenant_id,
                inflight=self._inflight,
            )
            self.end()
            self.signed_out = True
            return detached

    def end(self) -> None:
        """Forget the session; a sign-in or request still in flight can no longer restore it."""
        with self._epoch_lock:
            self.ended += 1
            self._bump()
            self.forget_session()

    def forget_session(self) -> None:
        """Drop the cookies, the CSRF token, the cached tokens and any device credential."""
        with self._epoch_lock:
            self._jar.clear()
            with self._csrf_lock:
                self._csrf_token = None
            self.refresh_guard.reset()
            self.bearer_token = None
            self.org_id = None
            self.tenant_id = None
            self.principal_tenant_id = None
            self._inflight = None

    def drop_bearer_credential(self, token: SecretStr) -> bool:
        """Drop ``token``, ended at the server, if it is still the one held. A session change,
        not an end: a sign-in already in flight still counts (§9 rule 10)."""
        with self._epoch_lock:
            if self.bearer_token is not token:
                return False
            self._bump()
            self.bearer_token = None
            self.principal_tenant_id = None
            return True

    def clear_bearer_credential(self) -> None:
        """Forget the adopted device credential, if any."""
        self.bearer_token = None

    def _build_mtls_context(
        self,
        custom_ca: str | None,
        client_cert: str | bytes,
        client_key: str | bytes,
    ) -> ssl.SSLContext:
        """Build a strict ``ssl.SSLContext`` that keeps full server
        verification on AND presents the configured client identity (mTLS,
        CONTRACT.md §6.1).

        Starts from :func:`ssl.create_default_context` (``check_hostname`` on,
        ``verify_mode=CERT_REQUIRED``) so server verification is never weakened
        by presenting a client certificate (§6.1 rule 2). The existing
        ``custom_ca`` server-trust override is preserved: an inline PEM value
        is added via ``load_verify_locations(cadata=...)`` and a path value via
        ``cafile=...``. The client identity is then loaded with
        ``load_cert_chain``.

        The PEM cert/key are written to files only because ``load_cert_chain``
        requires paths; they live in a ``0o700`` temporary directory with
        ``0o600`` files for the duration of the load and are unlinked
        immediately afterward (the context holds the parsed identity in
        memory). The private key is never retained on ``self`` (§7).

        Args:
            custom_ca: Optional server-trust override (path or inline PEM).
            client_cert: PEM client-certificate chain (``str`` or ``bytes``).
            client_key: PEM private key (``str`` or ``bytes``).

        Returns:
            A configured strict ``ssl.SSLContext`` suitable for httpx
            ``verify=``.

        Raises:
            ValueError: if the supplied client identity is not valid PEM.
        """
        context = build_trust_context(custom_ca)

        cert_pem = normalize_pem(client_cert)
        key_pem = normalize_pem(client_key)
        # load_cert_chain needs file paths; hold the secret key on disk for the
        # shortest possible window — a 0o700 tempdir with 0o600 files, unlinked
        # as soon as the context has parsed the identity into memory.
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = os.path.join(tmpdir, "client_cert.pem")
            key_path = os.path.join(tmpdir, "client_key.pem")
            for path, data in ((cert_path, cert_pem), (key_path, key_pem)):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
            try:
                context.load_cert_chain(certfile=cert_path, keyfile=key_path)
            except ssl.SSLError as exc:
                raise ValueError(
                    "client_cert/client_key is not a valid PEM client identity (CONTRACT.md §6.1)"
                ) from exc
        return context

    def jwks_mtls_context(self, jwks_uri: str) -> ssl.SSLContext | None:
        """The context carrying this session's §6.1 client identity, but only for a ``jwks_uri``
        on the same origin as ``base_url``: a discovery document may name another host
        (§12.3 rule 6), which must not receive the identity. ``None`` otherwise."""
        if not self.presents_client_certificate or not isinstance(self._verify, ssl.SSLContext):
            return None
        try:
            own, other = httpx.URL(self.base_url), httpx.URL(jwks_uri)
        except httpx.InvalidURL:
            return None  # fail closed: an unparseable origin never receives the identity
        if (own.scheme, own.host, own.port) != (other.scheme, other.host, other.port):
            return None
        return self._verify

    def _require_open(self) -> None:
        """CONTRACT.md §18.1 rule 4: after a close no transport is handed out or built again."""
        if self.closed:
            raise NetworkError("client is closed: this client was shut down with close()")

    @property
    def sync_client(self) -> httpx.Client:
        """Lazily-built sync httpx client — constructed on first use, not
        in ``__init__`` (avoids opening a sync connection pool a purely
        async caller never needs)."""
        self._require_open()
        if self._sync_client is None:
            self._sync_client = _StampingClient(
                self,
                base_url=self.base_url,
                cookies=self._shared_jar(),
                timeout=self._timeout,
                verify=self._verify,
                event_hooks={"response": [self._record_negotiated_group]},
            )
        return self._sync_client

    @property
    def async_client(self) -> httpx.AsyncClient:
        """Lazily-built async httpx client — constructed on first use, not
        in ``__init__``."""
        self._require_open()
        if self._async_client is None:
            self._async_client = _StampingAsyncClient(
                self,
                base_url=self.base_url,
                cookies=self._shared_jar(),
                timeout=self._timeout,
                verify=self._verify,
                event_hooks={"response": [self._arecord_negotiated_group]},
            )
        return self._async_client

    @property
    def bare_sync_client(self) -> httpx.Client:
        """A sync transport that carries **none** of this session's state.

        For requests that authenticate with a bearer of their own and must not
        be mistaken for the SDK's session (CONTRACT.md §28.12.2 rule 3: the RFC
        7592 registration access token; §32.7: the SSF poll bearer). It shares
        this session's TLS policy (§6 — the custom CA and, when configured, the
        §6.1 client identity) and timeouts, and nothing else:

        * its cookie jar refuses every cookie (``allowed_domains=[]``), so no
          ``Set-Cookie`` it receives is ever stored, let alone sent; the
          session's own jar is never reached;
        * ``follow_redirects`` is off, so a bearer is never replayed to the
          host a ``3xx`` names;
        * it is never routed through :meth:`_prepare_request`, so no
          ``X-Tenant-ID`` or CSRF token rides along.
        """
        self._require_open()
        if self._bare_sync_client is None:
            self._bare_sync_client = httpx.Client(
                cookies=_refusing_jar(),
                timeout=self._timeout,
                verify=self._verify,
                follow_redirects=False,
                event_hooks={"response": [self._record_negotiated_group]},
            )
        return self._bare_sync_client

    @property
    def bare_async_client(self) -> httpx.AsyncClient:
        """Async twin of :attr:`bare_sync_client`."""
        self._require_open()
        if self._bare_async_client is None:
            self._bare_async_client = httpx.AsyncClient(
                cookies=_refusing_jar(),
                timeout=self._timeout,
                verify=self._verify,
                follow_redirects=False,
                event_hooks={"response": [self._arecord_negotiated_group]},
            )
        return self._bare_async_client

    @property
    def tls_context(self) -> ssl.SSLContext:
        """The ``ssl.SSLContext`` every REST transport of this session uses (§6.2 rule 4)."""
        return self._verify

    def _record_negotiated_group(self, response: httpx.Response) -> None:
        """Response hook: note the key-exchange group the response's connection negotiated.

        CONTRACT.md §6.2 rule 5. Reads the TLS object of the connection the response came over;
        a stack that cannot name the group (Python before 3.15) gives ``"unknown"``. A response
        without a TLS connection (plain HTTP, a mocked transport) changes nothing. Never fails the
        request.
        """
        stream = response.extensions.get("network_stream")
        get_extra_info = getattr(stream, "get_extra_info", None)
        if get_extra_info is None:
            return
        try:
            ssl_object = get_extra_info("ssl_object")
        except Exception:  # noqa: BLE001 - a diagnostic must never fail a request
            return
        if ssl_object is not None:
            self.negotiated_key_exchange_group = negotiated_group(ssl_object)

    async def _arecord_negotiated_group(self, response: httpx.Response) -> None:
        """Async twin of :meth:`_record_negotiated_group` (httpx awaits async-client hooks)."""
        self._record_negotiated_group(response)

    def _shared_jar(self) -> CookieJar:
        """Return the single raw ``http.cookiejar.CookieJar`` backing this
        session's cookie-jar wrapper (Assumption A1). Handing this raw jar
        to ``httpx.Client(cookies=...)``/``httpx.AsyncClient`` makes both
        clients wrap the SAME jar object (the wrapper constructor takes a
        raw ``CookieJar`` as-is instead of copying it), so a cookie set via
        one paradigm is visible via the other."""
        return self._cookies.jar

    def _prepare_request(self, request: httpx.Request) -> None:
        """Single choke-point request decorator (mirrors Go's
        ``decorateRequest``): sets ``X-Tenant-ID`` on every request and
        echoes the captured CSRF token on state-changing methods.

        Defense in depth: if the request targets a host other than this
        session's own origin (e.g. a request built against an absolute
        third-party URL, or a followed redirect), skip injection so the
        tenant identifier and CSRF token are never leaked cross-origin. A
        relative/host-less request (the normal case, merged against
        ``base_url``) is treated as same-origin and decorated as before."""
        if request.url.path.startswith("/oauth2/"):
            # CONTRACT.md §6.1 rule 11, §12.1 rule 3, §14.6 (contract 1.63): no
            # ``axiam_*`` session cookie and no ``X-CSRF-Token`` on ``/oauth2/*``. The
            # endpoint authenticates its own client and ignores both, so a session
            # cookie sent there is a credential leaked to a route with no use for it.
            # The jar merged its cookies into the request when it was built.
            request.headers.pop("Cookie", None)
            request.headers.pop("X-CSRF-Token", None)
            if self.is_own_origin(request.url):
                request.headers["X-Tenant-ID"] = self.tenant_slug
            return
        if not self.is_own_origin(request.url):
            return
        request.headers["X-Tenant-ID"] = self.tenant_slug
        ticket = _send_mark.signing_in.get()
        if ticket is not None and ticket.session is self:
            # §9 rule 9: an overtaken sign-in sends nothing more, and a closed client none.
            self.require_live(ticket)
            _withhold_session(request)
            return
        if request.headers.get("Cookie") == "":
            # An explicit empty ``Cookie`` withholds the session (§6.1 rule 6, §20.2
            # rule 1): its CSRF half goes with it -- a request authenticating by an
            # ``Authorization`` header has no cookie for the token to protect.
            return
        if request.method.upper() in _STATE_CHANGING_METHODS:
            token = self._get_csrf_token()
            if token:
                request.headers["X-CSRF-Token"] = token

    def _capture_csrf(self, response: httpx.Response) -> None:
        """Capture a freshly observed ``X-CSRF-Token`` response header
        value (CONTRACT.md §3 non-browser CSRF capture), guarded by a lock
        since this is called from both sync and async request paths."""
        token = response.headers.get("X-CSRF-Token")
        if token:
            with self._csrf_lock:
                self._csrf_token = token

    def _get_csrf_token(self) -> str | None:
        """Read the most recently captured CSRF token, if any, guarded by
        the same lock as :meth:`_capture_csrf` (called from both sync and
        async request paths). Returns ``None`` before any response has set
        the ``X-CSRF-Token`` header."""
        with self._csrf_lock:
            return self._csrf_token

    def _send_sync(self, request: httpx.Request) -> httpx.Response:
        """Single choke point for every sync REST call (mirrors Go's
        ``doRequest``): decorate -> send -> capture CSRF.

        Structural invariant (cross-SDK conformance review F-14, CONTRACT.md
        §12.3 rule 3): this choke point contains **no 401-to-refresh
        interceptor**. A 401 is returned to the caller exactly as received.
        401-triggers-refresh is opt-in and lives one layer *above* this
        method, at individual call sites such as
        ``AxiamClient._authz_post_sync_once`` /
        ``_retry_after_refresh_sync``. Every ``§12`` OIDC/SSO operation
        (``oidc_exchange``/``oidc_refresh``/``introspect``/``revoke``/...)
        calls :meth:`_send_sync` directly and is never wrapped in that
        retry-on-401 helper, so a 401 from ``/oauth2/*`` structurally cannot
        reach the §9 single-flight refresh guard — there is nothing here to
        route it there. This is intentionally fragile to a *future* generic
        interceptor added at this choke point rather than at a call site: if
        one is ever added here, it must exclude ``/oauth2/*`` explicitly, or
        this invariant (and the regression tests in
        ``tests/test_oidc_introspect_revoke.py``) will silently break.
        """
        self._prepare_request(request)
        ticket = _send_mark.signing_in.get()
        # The epoch the request was built under, with its cookies: not the one current now.
        epoch = request.extensions.get(_send_mark.EPOCH_EXTENSION, self.credential_epoch)
        if ticket is None:
            response = self.sync_client.send(request)
        else:
            response = self.exchange_sync(self.sync_client, request)
        # An anonymous call's answer is not this session's: no cookie, no CSRF token.
        if not request.extensions.get(_send_mark.DETACHED_EXTENSION):
            self._received(ticket, epoch, response)
        return response

    async def _send_async(self, request: httpx.Request) -> httpx.Response:
        """Async twin of :meth:`_send_sync` — same structural invariant
        (F-14): no 401-to-refresh interceptor lives at this choke point, so
        every §12 OIDC/SSO operation's 401 from ``/oauth2/*`` structurally
        cannot reach the §9 single-flight refresh guard. See
        :meth:`_send_sync` for the full explanation."""
        self._prepare_request(request)
        ticket = _send_mark.signing_in.get()
        # The epoch the request was built under, with its cookies: not the one current now.
        epoch = request.extensions.get(_send_mark.EPOCH_EXTENSION, self.credential_epoch)
        if ticket is None:
            response = await self.async_client.send(request)
        else:
            response = await self.exchange_async(self.async_client, request)
        # An anonymous call's answer is not this session's: no cookie, no CSRF token.
        if not request.extensions.get(_send_mark.DETACHED_EXTENSION):
            self._received(ticket, epoch, response)
        return response

    def _credential_free_request(
        self, method: str, path: str, json_body: dict[str, Any]
    ) -> httpx.Request:
        """Build a request that carries none of this session's own state
        (CONTRACT.md §24.1, contract 1.45): the ``webauthn/setup/register/*``
        pair, whose only credential is the setup token already inside
        ``json_body``.

        Built as a bare ``httpx.Request`` rather than through
        ``Client.build_request()`` — the client's cookie-jar merge
        (Assumption A1's *shared* jar between the sync and async clients)
        happens inside ``build_request()`` itself, so there is no way to opt
        one call out of it once that method has run. A caller who already
        holds a session when it calls one of these two — an unusual case,
        since the entire point of the setup token is to work without one —
        must not have that session's cookie ride along beside it (§24.8).

        ``X-Tenant-ID`` is still set by hand: §5 rule 2 admits no exceptions,
        and it is not a credential — it names a workspace, not a principal.

        Joins against ``httpx.URL(self.base_url)`` rather than
        ``self.sync_client.base_url`` so a purely async caller does not pay
        for a sync connection pool it will never use (the reason
        :attr:`sync_client` is a lazily-built property in the first place).
        """
        url = httpx.URL(self.base_url).join(path)
        request = httpx.Request(method, url, json=json_body)
        request.headers["X-Tenant-ID"] = self.tenant_slug
        return request

    def _send_sync_credential_free(self, request: httpx.Request) -> httpx.Response:
        """Send a :meth:`_credential_free_request`, sync.

        Deliberately does not go through :meth:`_send_sync`: that choke
        point's ``_prepare_request`` step is where this SDK's *own* session
        state (the CSRF echo) is attached to an outgoing request, and a
        credential-free call must carry none of it. The answer is treated as
        :meth:`_send_sync` treats one.
        """
        ticket = _send_mark.signing_in.get()
        epoch = request.extensions.get(_send_mark.EPOCH_EXTENSION, self.credential_epoch)
        response = self.exchange_sync(self.sync_client, request)
        self._received(ticket, epoch, response)
        return response

    async def _send_async_credential_free(self, request: httpx.Request) -> httpx.Response:
        """Async twin of :meth:`_send_sync_credential_free`."""
        ticket = _send_mark.signing_in.get()
        epoch = request.extensions.get(_send_mark.EPOCH_EXTENSION, self.credential_epoch)
        response = await self.exchange_async(self.async_client, request)
        self._received(ticket, epoch, response)
        return response

    def cookie_value(self, name: str) -> str | None:
        """Read a named cookie's current value out of the shared jar.

        The server sets ``axiam_refresh`` (and, on a refresh response, a
        fresh ``axiam_access``) Path-scoped to ``/api/v1/auth/refresh``
        (Pitfall 4) while the initial login sets ``axiam_access`` at
        ``Path=/`` — the jar can therefore legitimately hold two distinct
        cookie entries with the same name at different paths, which
        ``httpx.Cookies.get()`` rejects as ambiguous (``CookieConflict``).
        Disambiguate by preferring the entry with the MOST SPECIFIC
        (longest) path, since that is always the one the most recent
        request/response actually targeted.
        """
        return _best_cookie(self._jar, name)

    def close(self) -> None:
        """Close the sync httpx client, if constructed (D-19). Never
        constructs a client merely to close it."""
        self.closed = True
        self.end()
        if self._sync_client is not None:
            self._sync_client.close()
        if self._bare_sync_client is not None:
            self._bare_sync_client.close()

    async def aclose(self) -> None:
        """Close the async httpx client, if constructed (D-19). Never
        constructs a client merely to close it."""
        self.closed = True
        self.end()
        if self._async_client is not None:
            await self._async_client.aclose()
        if self._bare_async_client is not None:
            await self._bare_async_client.aclose()
