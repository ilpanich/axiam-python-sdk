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
        #: Re-entrant: a finaliser may release while this thread is inside.
        self._mutex = threading.RLock()
        #: The ``async`` hold that has the gate.
        self._hold: _TaskHold | None = None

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
        #: The holding task, weakly: a pending run nobody refers to is finalised.
        self._task: weakref.ref[asyncio.Task[Any]] | None = None

    async def __aenter__(self) -> None:
        """Wait for the gate, unless this task holds it."""
        gate = self._gate
        task = asyncio.current_task()
        while True:
            with gate._mutex:
                holder = gate._hold
                owner = None if holder is None or holder._task is None else holder._task()
                if task is not None and owner is task:
                    return
                # A run whose event loop is closed never goes on: the gate is taken over.
                if holder is None or (owner is not None and owner.get_loop().is_closed()):
                    self._task = None if task is None else weakref.ref(task)
                    gate._hold = self
                    return
            await asyncio.sleep(_POLL_SECONDS)

    async def __aexit__(self, *exc_info: object) -> None:
        """Open the gate if this hold still has it. Nothing here can fail or needs a loop."""
        with self._gate._mutex:
            if self._gate._hold is self:
                self._gate._hold = None
