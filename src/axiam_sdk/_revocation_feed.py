"""CONTRACT.md §10.4 — the optional session-revocation feed poller
(contract 1.44; AXIAM threats T-39 and T-143).

What this narrows, and what it is not
-------------------------------------

An AXIAM access token is self-contained and valid for up to fifteen minutes,
and :meth:`~axiam_sdk._jwks.JwksVerifier.verify_access_token` verifies it
locally. A logout, a role removal or an account disable therefore does not
reach a token already in a caller's hands until it expires — §10.2 records
that, and the documented answer has been "route the decision through gRPC
introspection instead", which is correct and costs a round trip **per
request**.

A deployment may publish ``GET /oauth2/revocations``: the base64url-unpadded
SHA-256 of every session id revoked within the last access-token lifetime. A
guard that polls it rejects a revoked session within **one poll interval**
instead, for one cacheable fetch per interval.

It is **not a control**, and every rule below follows from that:

* **Default off.** Nothing polls unless a caller attaches one.
* **Never on the request path** (contract 1.77). Fetches run in a thread of the
  feed's own, never two at once. A guard that finds the set due starts one and
  is answered from the set that is held; only the guards that arrive before the
  first attempt has ended wait for it, and no longer than its timeout.
* **Never fail closed.** An unreachable feed, a non-200, a body that does not
  parse, an ``alg`` this build does not know — every one behaves exactly as no
  feed at all. Not as an empty list: an empty list asserts that nothing has
  been revoked, which is a guard silently honouring no revocations while
  appearing to honour them.
* **It only ever rejects.** Every §10.1 rule runs first and still decides.
* **A token with no ``sid`` is never matched.** There is no session behind a
  client-credentials token, an RPT or a token exchange, and hashing ``jti``
  instead would match nothing while looking like it worked.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx

from axiam_sdk._url_policy import require_https

__all__ = [
    "DEFAULT_POLL_INTERVAL_SECONDS",
    "MAX_ENTRIES",
    "MIN_POLL_INTERVAL_SECONDS",
    "REVOCATION_FEED_PATH",
    "RevocationFeed",
]

#: Where the feed is published, relative to the AXIAM base URL.
REVOCATION_FEED_PATH = "/oauth2/revocations"

#: The only digest the feed publishes, and the only one this poller accepts.
#:
#: A document naming anything else is treated as unusable — exactly as an
#: unreachable feed is — rather than as a list of entries that happen not to
#: match. Silently matching nothing is how a guard ends up reporting that it
#: honours revocations while honouring none.
_SUPPORTED_ALG = "SHA-256"

#: The shortest interval a caller may configure (§10.4 rule 2).
#:
#: Bounded because the feed is one deployment-wide document and a fleet of
#: guards polling it ten times a second is a load source rather than a security
#: improvement. Applied by clamping, not by refusing: a caller who asked for
#: something faster gets the fastest thing on offer.
MIN_POLL_INTERVAL_SECONDS = 15.0

#: The default interval, and the one §10.4 recommends.
DEFAULT_POLL_INTERVAL_SECONDS = 30.0

#: The largest number of entries kept in the cache (§10.4 rule 2).
#:
#: The server bounds the document by its own revocation rate over one token
#: lifetime, so this is defence against a server that stops doing so — a cache
#: with no ceiling is an allocation an unauthenticated endpoint controls.
#: Overflow drops the **whole** set rather than truncating it: a truncated set
#: is a guard that admits some revoked sessions and reports none, which is
#: worse than one that admits all of them and says the feed is unusable.
MAX_ENTRIES = 100_000

#: The overall time one fetch may take: connect, headers and body (§10.4 rule 2).
FETCH_TIMEOUT_SECONDS = 10.0
#: The time one connect or read of a fetch may take.
_IO_TIMEOUT_SECONDS = 5.0
#: A document this large is not the feed (:data:`MAX_ENTRIES` entries take about 4.6 MB).
_MAX_BODY_BYTES = 8 * 1024 * 1024
#: How long the held set lives when the document states no usable ``ttl``.
_DEFAULT_TTL_SECONDS = 900.0
#: The longest a ``Retry-After`` or ``max-age`` may put the next poll off.
_MAX_DEFERRAL_SECONDS = 300.0
#: How many failures in a row are reported, once (§10.4 rule 2).
_REPORT_AFTER_FAILURES = 3

_LOGGER = logging.getLogger("axiam_sdk.revocation_feed")
_LOGGER.addHandler(logging.NullHandler())


def revocation_entry_for(sid: str) -> str:
    """The feed entry for a ``sid``, as the server computes it.

    Base64url without padding over the claim's **exact string** — never a
    parsed and re-rendered UUID, or the answer depends on this SDK's parser
    rather than on the feed.
    """
    digest = hashlib.sha256(sid.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


@dataclass
class _Fetched:
    """What one fetch brought: a new set, a ``304``, or the reason it failed."""

    entries: set[str] | None = None
    ttl: float = _DEFAULT_TTL_SECONDS
    etag: str | None = None
    not_modified: bool = False
    failure: str | None = None
    defer: float = 0.0


def _header_seconds(value: str | None) -> float:
    """A header holding a number of seconds, capped; ``0`` for anything else."""
    value = (value or "").strip()
    if not (value.isascii() and value.isdigit()):
        return 0.0
    return min(float(value), _MAX_DEFERRAL_SECONDS)


def _deferral(headers: httpx.Headers) -> float:
    """The wait that ``Retry-After`` or ``Cache-Control: max-age`` asks for (§10.4 rule 5)."""
    max_age = ""
    for directive in headers.get("Cache-Control", "").split(","):
        name, _, value = directive.strip().partition("=")
        if name.lower() == "max-age":
            max_age = value
    return max(_header_seconds(headers.get("Retry-After")), _header_seconds(max_age))


class RevocationFeed:
    """A poller for one deployment's revocation feed.

    Share one instance across the guards that should poll once between them,
    rather than once each. Thread-safe. Three failed fetches in a row are
    reported once on the ``axiam_sdk.revocation_feed`` logger, and so is the
    next success.
    """

    def __init__(
        self,
        base_url: str,
        *,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        client: httpx.Client | None = None,
        custom_ca: str | bytes | ssl.SSLContext | None = None,
        now: Any = time.monotonic,
    ) -> None:
        """Build a poller against ``{base_url}/oauth2/revocations``.

        Args:
            base_url: The AXIAM server's base URL;
                :data:`REVOCATION_FEED_PATH` is appended after stripping any
                trailing slash.
            poll_interval_seconds: How old the last attempt may be before a
                guard starts the next. Raised to
                :data:`MIN_POLL_INTERVAL_SECONDS` if lower — the server caches
                the feed for that long, so polling faster costs requests and
                buys no freshness.
            client: An ``httpx.Client`` to fetch through (you then answer for its host name
                verification, TLS 1.3 floor and redirects; CONTRACT.md §6), for callers that
                pin a transport, a proxy or a CA bundle. Its TLS settings are
                then the caller's.
            custom_ca: Without ``client``: a CA to trust beside the system
                roots, as for the SDK's clients (§6). TLS 1.3 is the floor.
            now: The monotonic clock, injected so tests can pin staleness
                without sleeping.

        Raises:
            ValueError: both ``client`` and ``custom_ca`` are given, or
                ``custom_ca`` is not usable.
        """
        from axiam_sdk._session import build_trust_context, validate_custom_ca

        if client is not None and custom_ca:
            raise ValueError("pass either client or custom_ca to RevocationFeed, not both")
        self._feed_url = require_https(base_url, "base_url").rstrip("/") + REVOCATION_FEED_PATH
        self._poll_interval = max(poll_interval_seconds, MIN_POLL_INTERVAL_SECONDS)
        self._client = client or httpx.Client(
            verify=build_trust_context(validate_custom_ca(custom_ca)),
            follow_redirects=False,
        )
        self._owns_client = client is None
        self._now = now
        self._fetch_timeout = FETCH_TIMEOUT_SECONDS
        # ``None`` means "never successfully fetched", which is NOT the same as
        # an empty set — and is why this is not a bare ``set``.
        self._entries: set[str] | None = None
        self._expires_at = 0.0
        self._ttl = _DEFAULT_TTL_SECONDS
        self._etag: str | None = None
        self._next_poll: float | None = None
        self._attempted = False
        self._failures = 0
        self._flight: threading.Event | None = None
        self._lock = threading.Lock()

    def is_revoked(self, sid: str) -> bool:
        """Has this session been revoked, as far as this poller knows?

        ``False`` whenever the answer is not a confident yes — a feed never
        fetched, unreachable, malformed, older than its ``ttl``, or simply not
        listing this session. The caller admits the request in all of those
        cases, which is §10.4 rule 3 and is the whole reason the feature is safe
        to turn on.

        Starts a fetch in the background when one is due, and does not wait for
        it, except before the first attempt has ended.
        """
        with self._lock:
            if self._next_poll is None or self._now() >= self._next_poll:
                self._start_locked()
            waiting_for = None if self._attempted else self._flight
        if waiting_for is not None:
            waiting_for.wait(self._fetch_timeout)
        with self._lock:
            if self._entries is None or self._now() >= self._expires_at:
                return False
            return revocation_entry_for(sid) in self._entries

    def refresh(self) -> None:
        """Fetch now, whatever the interval says, and wait for it. For tests, and for warming."""
        with self._lock:
            flight = self._start_locked()
        flight.wait(self._fetch_timeout + 1)

    def close(self) -> None:
        """Close the HTTP client this feed built. A client passed in stays open."""
        if self._owns_client:
            self._client.close()

    def _start_locked(self) -> threading.Event:
        """The running fetch, or a new one. The caller holds the lock."""
        if self._flight is None:
            self._flight = threading.Event()
            threading.Thread(
                target=self._run,
                args=(self._flight,),
                name="axiam-revocation-feed",
                daemon=True,
            ).start()
        return self._flight

    def _run(self, flight: threading.Event) -> None:
        """One flight: fetch within the timeout, then take the result."""
        box: list[_Fetched] = []
        worker = threading.Thread(
            target=lambda: box.append(self._fetch_once()),
            name="axiam-revocation-fetch",
            daemon=True,
        )
        worker.start()
        worker.join(self._fetch_timeout)
        result = box[0] if box else _Fetched(failure="timeout")
        report: str | None = None
        with self._lock:
            now = self._now()
            self._attempted = True
            self._next_poll = now + max(self._poll_interval, result.defer)
            # On failure the previous set is deliberately left in place, until its ttl ends: a
            # blip must not un-revoke a session the guard already knows about.
            if result.failure is None:
                if self._failures >= _REPORT_AFTER_FAILURES:
                    report = "the revocation feed is being fetched again"
                self._failures = 0
                if not result.not_modified:
                    self._entries, self._etag = result.entries, result.etag
                    self._ttl = result.ttl
                self._expires_at = now + self._ttl
            else:
                self._failures += 1
                if self._failures == _REPORT_AFTER_FAILURES:
                    report = (
                        f"the revocation feed could not be fetched {_REPORT_AFTER_FAILURES} "
                        f"times in a row ({result.failure})"
                    )
            self._flight = None
        flight.set()
        if report is not None:
            _LOGGER.warning("axiam_sdk: %s", report)

    def _fetch_once(self) -> _Fetched:
        """One fetch. Every kind of failure leaves the held set alone — see the module
        docstring on why "unusable" must not collapse into "empty"."""
        try:
            return self._get()
        except Exception as exc:  # noqa: BLE001 - a fetch that fails is a fetch that failed.
            return _Fetched(failure=type(exc).__name__)

    def _get(self) -> _Fetched:
        """Request the document and judge it."""
        deadline = time.monotonic() + self._fetch_timeout
        headers = {} if self._etag is None else {"If-None-Match": self._etag}
        body = bytearray()
        with self._client.stream(
            "GET",
            self._feed_url,
            headers=headers,
            timeout=_IO_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as response:
            defer = _deferral(response.headers)
            if response.status_code == 304 and self._etag is not None:
                return _Fetched(not_modified=True, defer=defer)
            if response.status_code != 200:
                return _Fetched(failure=f"HTTP {response.status_code}", defer=defer)
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _MAX_BODY_BYTES or time.monotonic() > deadline:
                    return _Fetched(failure="too large or too slow")
            etag = response.headers.get("ETag")
        document = json.loads(bytes(body))
        if not isinstance(document, dict) or document.get("alg") != _SUPPORTED_ALG:
            return _Fetched(failure="not a SHA-256 revocation document", defer=defer)
        revoked = document.get("revoked")
        if not isinstance(revoked, list) or len(revoked) > MAX_ENTRIES:
            return _Fetched(failure="no usable revocation list", defer=defer)
        ttl = document.get("ttl")
        if not isinstance(ttl, int | float) or isinstance(ttl, bool) or not ttl > 0:
            ttl = _DEFAULT_TTL_SECONDS
        entries = {entry for entry in revoked if isinstance(entry, str)}
        return _Fetched(entries=entries, ttl=float(ttl), etag=etag, defer=defer)
