"""Cross-paradigm single-flight refresh guard (CONTRACT.md §9, SC#2, CF-05).

Exactly one in-flight ``POST /api/v1/auth/refresh`` call across any number of concurrent callers
observing the same expired access token, with no retry loop on failure (§9.3).

Mirrors ``the Go SDK's internal/refreshguard/guard.go`` and
``the Rust SDK's src/token/refresh_guard.rs``, adapted to Python's sync+async duality (D-01).
The one call in progress is published as a :class:`concurrent.futures.Future`, which a thread can
block on and a coroutine of any event loop can await, so sync and async callers share one flight
(CR-01). Its outcome, failure included, reaches every caller waiting for it.

**Cancellation (§9 rule 8).** No caller holds a lock across the refresh, and no thread is spent
waiting on behalf of a coroutine. An async refresh runs in its own task, which every async caller
(the one that started it included) only waits for, through :func:`asyncio.shield`: cancelling a
caller cancels its wait and nothing else. A task that is torn down from outside (the event loop
shutting down) abandons its flight, and the next waiter leads a fresh one.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable
from concurrent.futures import Future
from typing import Any

from axiam_sdk._errors import AuthError


class _Abandoned(Exception):
    """The flight's refresh never reached an outcome; a waiter starts another."""


class RefreshGuard:
    """Single-flight refresh guard shared across sync and async entry points, so a concurrent
    sync caller and async caller collapse to exactly one refresh.

    ``cached_access_token()``/``cached_refresh_token()``/``cached_exp()`` are
    non-blocking plain-attribute reads — they back the gRPC interceptor's
    hot-path token function (19-04), which must never wait on a refresh.
    """

    def __init__(self) -> None:
        """Build an empty guard with no cached tokens yet — the first
        ``refresh_if_needed_sync``/``refresh_if_needed_async`` call always
        performs a real refresh (:meth:`_should_skip_refresh` is ``False``
        until ``_has_any`` is set by :meth:`_store_refreshed`/:meth:`seed`)."""
        # Guards only the check-then-claim of the flight slot; never held across a refresh.
        self._lock = threading.Lock()
        self._flight: Future[str] | None = None
        # Keeps the running async refresh task referenced while callers come and go.
        self._tasks: set[asyncio.Task[str]] = set()
        self._cached_access: str | None = None
        self._cached_refresh: str | None = None
        self._cached_exp: int | None = None
        self._has_any = False
        # Moved by reset(): a refresh begun before it stores nothing afterwards.
        self._generation = 0

    def _should_skip_refresh(self, observed_access: str | None) -> bool:
        """Double-check predicate. Returns ``True`` when a concurrent caller already
        refreshed and the current caller can safely return the cached token WITHOUT
        calling ``do_refresh``.

        ``observed_access is None`` (WR-03) is treated as "no observed
        baseline — always attempt a refresh", so a ``None`` observation never
        silently returns a stale cached token."""
        return (
            self._has_any and observed_access is not None and self._cached_access != observed_access
        )

    def _claim_or_join(self, observed_access: str | None) -> tuple[Future[str] | None, bool]:
        """``(None, False)`` when the cached token will do; otherwise the flight to wait for, and
        whether this caller is the one that must run its refresh."""
        with self._lock:
            if self._should_skip_refresh(observed_access):
                return None, False
            if self._flight is not None:
                return self._flight, False
            flight: Future[str] = Future()
            flight.set_running_or_notify_cancel()  # a waiter's cancellation cannot cancel it
            self._flight = flight
            return flight, True

    def _land(self, flight: Future[str], token: str | None, error: BaseException | None) -> None:
        """Publish the flight's outcome, then free the slot: a caller arriving in between joins
        the settled outcome rather than starting a second call (§9 rule 6)."""
        if error is None and token is not None:
            flight.set_result(token)
        else:
            flight.set_exception(error if isinstance(error, Exception) else _Abandoned())
        with self._lock:
            if self._flight is flight:
                self._flight = None

    def reset(self) -> None:
        """Forget every cached token, and detach the refresh in progress."""
        with self._lock:
            self._flight = None
            self._generation += 1
            self._cached_access = None
            self._cached_refresh = None
            self._cached_exp = None
            self._has_any = False

    async def refresh_if_needed_async(
        self,
        observed_access: str | None,
        do_refresh: Callable[[], Awaitable[Any]],
    ) -> str:
        """Async entry point, sharing one flight with the sync path (CR-01).

        ``do_refresh`` is a caller-supplied zero-arg async callable returning
        an object exposing ``access``/``refresh``/``exp`` (or a mapping with
        those keys) — this module has no import of the REST session, keeping
        it transport-independent.

        Exactly one of the concurrent callers' ``do_refresh`` runs; every other
        caller receives that call's outcome. Cancelling a caller cancels only
        its wait.

        ``do_refresh`` failures propagate as-is — no retry loop (§9.3).
        """
        while True:
            flight, leads = self._claim_or_join(observed_access)
            if flight is None:
                return self._require_cached_access()
            if leads:
                self._start_task(flight, do_refresh)
            waiter = asyncio.wrap_future(flight)
            # A cancelled caller leaves `waiter` behind; its outcome is then nobody's to read.
            waiter.add_done_callback(lambda done: done.cancelled() or done.exception())
            try:
                return await asyncio.shield(waiter)
            except _Abandoned:
                continue

    def _start_task(self, flight: Future[str], do_refresh: Callable[[], Awaitable[Any]]) -> None:
        """Run the flight's refresh in a task of its own and publish what comes of it."""

        async def refresh() -> str:
            """The flight's one call."""
            generation = self._generation
            result = await do_refresh()
            self._store_refreshed(result, generation)
            return self._require_cached_access()

        def landed(task: asyncio.Task[str]) -> None:
            """Publish the task's outcome, a cancellation included."""
            # A done callback also runs for a task cancelled before its first step.
            self._tasks.discard(task)
            if task.cancelled():
                self._land(flight, None, None)
            elif (error := task.exception()) is not None:
                self._land(flight, None, error)
            else:
                self._land(flight, task.result(), None)

        task = asyncio.ensure_future(refresh())
        self._tasks.add(task)
        task.add_done_callback(landed)

    def refresh_if_needed_sync(
        self,
        observed_access: str | None,
        do_refresh: Callable[[], Any],
    ) -> str:
        """Sync entry point, sharing one flight with the async path (CR-01). Mirrors
        :meth:`refresh_if_needed_async` exactly, but for the sync REST/gRPC call paths."""
        while True:
            flight, leads = self._claim_or_join(observed_access)
            if flight is None:
                return self._require_cached_access()
            if leads:
                try:
                    generation = self._generation
                    result = do_refresh()
                    self._store_refreshed(result, generation)
                    token = self._require_cached_access()
                except BaseException as exc:
                    self._land(flight, None, exc)
                    raise
                self._land(flight, token, None)
                return token
            try:
                return flight.result()
            except _Abandoned:
                continue

    def _require_cached_access(self) -> str:
        """Enforce the ``-> str`` return-type invariant at runtime (WR-04).

        Uses an explicit ``raise`` rather than ``assert`` so the guarantee
        survives ``python -O``/``PYTHONOPTIMIZE`` (which strips ``assert``).
        A caller-supplied ``do_refresh`` that fails to populate an access
        token is a contract violation surfaced loudly here instead of
        silently returning ``None`` typed as ``str``."""
        if self._cached_access is None:
            raise RuntimeError(
                "refresh guard invariant violated: do_refresh did not populate an access token"
            )
        return self._cached_access

    def _store_refreshed(self, result: Any, generation: int) -> None:
        """Extract access/refresh/exp from ``do_refresh``'s return value and
        cache them. Accepts either an object with ``access``/``refresh``/
        ``exp`` attributes or an equivalent mapping."""
        if isinstance(result, dict):
            access = result.get("access")
            refresh = result.get("refresh")
            exp = result.get("exp")
        else:
            access = getattr(result, "access", None)
            refresh = getattr(result, "refresh", None)
            exp = getattr(result, "exp", None)

        if generation != self._generation:
            raise AuthError("the session changed while the request was in flight")
        self._cached_access = access
        if refresh:
            self._cached_refresh = refresh
        self._cached_exp = exp
        self._has_any = True

    def cached_access_token(self) -> str | None:
        """Non-blocking read of the most recently cached access token.
        Acquires no lock — safe to call from a hot RPC/interceptor path."""
        return self._cached_access

    def cached_refresh_token(self) -> str | None:
        """Non-blocking read of the most recently cached refresh token.
        Acquires no lock."""
        return self._cached_refresh

    def cached_exp(self) -> int | None:
        """Non-blocking read of the most recently cached access token
        expiry (unix seconds). Acquires no lock."""
        return self._cached_exp

    def seed(self, access: str, refresh: str | None, exp: int | None) -> None:
        """Prime the guard's cache with an already-known token triple, used
        by the client after a successful ``login``/``verify_mfa`` — before
        any refresh has run — so a subsequent 401 sees the correct
        ``observed_access`` baseline."""
        self._cached_access = access
        if refresh:
            self._cached_refresh = refresh
        self._cached_exp = exp
        self._has_any = True
