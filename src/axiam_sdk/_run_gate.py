"""One ``manifest.plan`` or ``manifest.apply`` at a time for a client (CONTRACT.md §27.6.1,
"Two runs on one client").

A run that reads between another run's unassign and assign sees no binding, and assigns one
without the ``tenant_scope``.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar

#: How often a waiting task looks again.
_POLL_SECONDS = 0.01

_held: ContextVar[object | None] = ContextVar("axiam_run_gate", default=None)


class RunGate:
    """The gate of one client session, and of every handle that shares it."""

    def __init__(self) -> None:
        """Make an open gate. Nothing here is bound to an event loop."""
        self._threads = threading.RLock()
        self._tasks = threading.Lock()
        self._holder: object | None = None

    @contextmanager
    def thread(self) -> Iterator[None]:
        """Hold the gate for a blocking run; the holding thread may enter again."""
        with self._threads:
            yield

    @asynccontextmanager
    async def task(self) -> AsyncIterator[None]:
        """Hold the gate for an ``async`` run; the run that holds it may enter again.

        The wait looks again rather than sleeping on an ``asyncio.Lock``, which belongs to
        one event loop. It can be cancelled, and a cancelled waiter holds nothing.
        """
        if self._holder is not None and _held.get() is self._holder:
            yield
            return
        while not self._tasks.acquire(blocking=False):
            await asyncio.sleep(_POLL_SECONDS)
        reset = None
        try:
            self._holder = object()
            reset = _held.set(self._holder)
            yield
        finally:
            if reset is not None:
                _held.reset(reset)
            self._holder = None
            self._tasks.release()
