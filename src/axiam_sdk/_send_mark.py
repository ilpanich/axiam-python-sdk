"""Ties a refresh made on behalf of a request already sent (the gRPC clients, after
UNAUTHENTICATED) to the session that request was sent under (CONTRACT.md §9 rule 8).

The transport takes a :class:`Mark` before its first send and makes it current around the
caller-supplied refresh function; the REST client's ``refresh`` reads it there.
"""

from __future__ import annotations

import functools
import inspect
import itertools
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, TypeVar, cast

import httpx

_clock = itertools.count(1)

#: Request extension naming the credential epoch a request was built under.
EPOCH_EXTENSION = "axiam_credential_epoch"
#: Set on a request that carries an id taken from the session: it is sent only while the epoch
#: in :data:`EPOCH_EXTENSION` is still the current one (§27.4 rule 3).
PINNED_EXTENSION = "axiam_pinned"
#: Set on a request whose answer the session does not adopt.
DETACHED_EXTENSION = "axiam_detached"


def pinned_to(epoch: int) -> dict[str, Any]:
    """The extensions of a request that is sent only under the session of ``epoch``."""
    return {EPOCH_EXTENSION: epoch, PINNED_EXTENSION: True}


def tick() -> int:
    """Advance the process-wide logical clock."""
    return next(_clock)


class Mark:
    """Taken before the first send of a request."""

    def __init__(self) -> None:
        """Note when the request is about to be sent."""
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


@dataclass
class SignIn:
    """One sign-in in progress (§9 rule 10). Its answer is held here, and the session takes it in
    one step, or not at all."""

    #: The session signing in.
    session: Any
    #: How often the session had been ended (logout, close) when the sign-in began.
    ended: int
    #: Its place in the order sign-ins were started.
    started: int
    #: The latest answer received for this sign-in; nothing of it is stored yet.
    response: httpx.Response | None = None


signing_in: ContextVar[SignIn | None] = ContextVar("axiam_sign_in", default=None)


@dataclass(frozen=True)
class Refused:
    """What the request that was answered ``401`` was sent with."""

    epoch: int
    token: str | None


#: Set around the refresh a REST ``401`` asks for; an explicit ``refresh()`` finds nothing.
refused: ContextVar[Refused | None] = ContextVar("axiam_refused", default=None)


@contextmanager
def refreshing_after(request: Refused) -> Iterator[None]:
    """Make ``request`` current while the refresh it asks for runs."""
    reset = refused.set(request)
    try:
        yield
    finally:
        refused.reset(reset)


_operation: ContextVar[dict[int, int] | None] = ContextVar("axiam_operation", default=None)


@contextmanager
def one_session() -> Iterator[None]:
    """Surround an operation of several requests: all of them belong to the session the first one
    was sent under (§9 rule 10)."""
    if _operation.get() is not None:
        yield
        return
    reset = _operation.set({})
    try:
        yield
    finally:
        _operation.reset(reset)


_Poll = TypeVar("_Poll", bound=Callable[..., Any])


def bound_to_session(poll: _Poll) -> _Poll:
    """A device or CIBA poll acts for the session it began under: nothing more is sent, and
    nothing is returned, once that session changes (§9 rule 10)."""

    if inspect.iscoroutinefunction(poll):

        @functools.wraps(poll)
        async def run_async(client: Any, *args: Any, **kwargs: Any) -> Any:
            """``poll``, pinned to one session (coroutine form)."""
            with one_session():
                client._require_poll_allowed()
                result = await poll(client, *args, **kwargs)
                client._require_poll_allowed()
                return result

        return cast("_Poll", run_async)

    @functools.wraps(poll)
    def run(client: Any, *args: Any, **kwargs: Any) -> Any:
        """``poll``, pinned to one session."""
        with one_session():
            client._require_poll_allowed()
            result = poll(client, *args, **kwargs)
            client._require_poll_allowed()
            return result

    return cast("_Poll", run)


def operation_epoch(session: Any, current_epoch: int) -> int:
    """The epoch the running operation belongs to: ``current_epoch`` for its first request."""
    pinned = _operation.get()
    if pinned is None:
        return current_epoch
    return pinned.setdefault(id(session), current_epoch)
