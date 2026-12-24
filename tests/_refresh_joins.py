"""Holds a single-flight call open until every caller has joined it.

A fixed sleep only hopes that the other callers have reached the guard; these wait until they
have. The timeouts only bound a failure.
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest

from axiam_sdk._oidc import _AsyncSingleFlight, _SyncFlight

TIMEOUT = 5.0


class SyncWaiters:
    """Counts sync callers that joined a flight and are about to block on its outcome. The
    leader is not one of them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._joined = threading.Semaphore(0)
        original = _SyncFlight.outcome

        def outcome(flight: _SyncFlight) -> Any:
            self._joined.release()
            return original(flight)

        monkeypatch.setattr(_SyncFlight, "outcome", outcome)

    def wait_for(self, count: int) -> None:
        for number in range(count):
            assert self._joined.acquire(timeout=TIMEOUT), f"only {number} of {count} joined"


class AsyncCallers:
    """Counts async callers that reached a flight, the leader included."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.count = 0
        original = _AsyncSingleFlight._claim_or_join

        def claim_or_join(flights: _AsyncSingleFlight, key: str, fn: Any) -> Any:
            task = original(flights, key, fn)
            self.count += 1
            return task

        monkeypatch.setattr(_AsyncSingleFlight, "_claim_or_join", claim_or_join)

    async def wait_for(self, count: int) -> None:
        deadline = time.monotonic() + TIMEOUT
        while self.count < count:
            assert time.monotonic() < deadline, f"only {self.count} of {count} joined"
            await asyncio.sleep(0)
