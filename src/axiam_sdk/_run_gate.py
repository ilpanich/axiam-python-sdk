"""One ``manifest.plan`` or ``manifest.apply`` at a time for a client (CONTRACT.md §27.6.1,
"Two runs on one client").

A run that reads between another run's unassign and assign sees no binding, and assigns one
without the ``tenant_scope``.
"""

from __future__ import annotations

import asyncio
import threading
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

#: How often a waiting task looks again.
_POLL_SECONDS = 0.01


class RunGate:
    """The gate of one client session, and of every handle that shares it."""

    def __init__(self) -> None:
        """Make an open gate. Nothing here is bound to an event loop."""
        self._threads = threading.RLock()
        self._tasks = threading.Lock()
        #: The task holding the gate, weakly: a pending run nobody refers to is finalised.
        self._owner: weakref.ref[asyncio.Task[Any]] | None = None

    @contextmanager
    def thread(self) -> Iterator[None]:
        """Hold the gate for a blocking run; the holding thread may enter again."""
        with self._threads:
            yield

    def task(self) -> _TaskHold:
        """Hold the gate for an ``async`` run; the task that holds it may enter again. A
        task that run creates is another one, and waits.

        The wait looks again rather than sleeping on an ``asyncio.Lock``, which belongs to
        one event loop. It can be cancelled, and a cancelled waiter holds nothing.
        """
        return _TaskHold(self)


class _TaskHold:
    """One ``async`` hold of a :class:`RunGate`.

    A class, not an async generator: a run left pending on a closed event loop is finalised
    wherever the garbage collector runs, and must still release.
    """

    def __init__(self, gate: RunGate) -> None:
        """A hold of ``gate``, not yet taken."""
        self._gate = gate
        self._taken = False

    async def __aenter__(self) -> None:
        """Wait for the gate, unless this task holds it."""
        gate = self._gate
        task = asyncio.current_task()
        if task is not None and gate._owner is not None and gate._owner() is task:
            return
        while not gate._tasks.acquire(blocking=False):
            await asyncio.sleep(_POLL_SECONDS)
        gate._owner = None if task is None else weakref.ref(task)
        self._taken = True

    async def __aexit__(self, *exc_info: object) -> None:
        """Open the gate if this hold took it. Nothing here can fail or needs a loop."""
        if self._taken:
            self._taken = False
            self._gate._owner = None
            self._gate._tasks.release()
