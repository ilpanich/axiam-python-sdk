"""Ties a refresh made on behalf of a request already sent (the gRPC clients, after
UNAUTHENTICATED) to the session that request was sent under (CONTRACT.md §9 rule 8).

The transport takes a :class:`Mark` before its first send and makes it current around the
caller-supplied refresh function; the REST client's ``refresh`` reads it there.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_clock = itertools.count(1)


def tick() -> int:
    """Advance the process-wide logical clock."""
    return next(_clock)


class Mark:
    """Taken before the first send of a request."""

    def __init__(self) -> None:
        self.sent_at = tick()
        #: Set by the refresh: raises if the session has changed since.
        self.still: Callable[[], None] | None = None


current: ContextVar[Mark | None] = ContextVar("axiam_send_mark", default=None)


@contextmanager
def refreshing_for(mark: Mark) -> Iterator[None]:
    """Make ``mark`` current while the refresh function runs."""
    reset = current.set(mark)
    try:
        yield
    finally:
        current.reset(reset)
