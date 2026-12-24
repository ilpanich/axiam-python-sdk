"""CONTRACT.md §9 rule 8 (contract 1.75 draft): a cancelled caller does not take the guard with it.

Every wait here is on an event or on the guard's own state; nothing sleeps for a fixed time. The
timeouts only bound a failure.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from axiam_sdk.token.refresh_guard import RefreshGuard

TIMEOUT = 5


class Wire:
    """A refresh call held on the wire until :attr:`release` is set."""

    def __init__(self, *, fail: Exception | None = None, resolve_in_executor: bool = False) -> None:
        self.calls = 0
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.fail = fail
        self.resolve_in_executor = resolve_in_executor

    async def __call__(self) -> dict[str, Any]:
        self.calls += 1
        number = self.calls
        self.started.set()
        await self.release.wait()
        if self.resolve_in_executor:  # what a real client does for a DNS lookup
            await asyncio.get_running_loop().run_in_executor(None, lambda: None)
        if self.fail is not None:
            raise self.fail
        return {"access": f"new-{number}", "refresh": "r", "exp": 1}


async def spin() -> None:
    """Let every ready coroutine run as far as it can."""
    for _ in range(20):
        await asyncio.sleep(0)


def start(guard: RefreshGuard, wire: Wire, observed: str = "old") -> asyncio.Task[str]:
    return asyncio.create_task(guard.refresh_if_needed_async(observed, wire))


async def outcome(*tasks: asyncio.Task[str]) -> list[Any]:
    return await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), TIMEOUT)


async def assert_a_later_refresh_completes(guard: RefreshGuard) -> None:
    wire = Wire()
    wire.release.set()
    observed = guard.cached_access_token()
    assert await asyncio.wait_for(guard.refresh_if_needed_async(observed, wire), TIMEOUT)
    assert wire.calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled", [0, 1], ids=["leader", "waiter"])
async def test_a_cancelled_caller_leaves_the_others_their_outcome(cancelled: int) -> None:
    guard, wire = RefreshGuard(), Wire()
    callers = [start(guard, wire) for _ in range(3)]
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    await spin()
    callers[cancelled].cancel()
    await spin()
    wire.release.set()

    results = await outcome(*callers)

    assert isinstance(results[cancelled], asyncio.CancelledError)
    assert [r for i, r in enumerate(results) if i != cancelled] == ["new-1", "new-1"]
    assert wire.calls == 1
    await assert_a_later_refresh_completes(guard)


@pytest.mark.asyncio
async def test_a_failure_reaches_every_remaining_caller_once() -> None:
    boom = RuntimeError("refused")
    guard, wire = RefreshGuard(), Wire(fail=boom)
    callers = [start(guard, wire) for _ in range(4)]
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    await spin()
    callers[0].cancel()
    wire.release.set()

    results = await outcome(*callers)

    assert results[1:] == [boom, boom, boom]
    assert wire.calls == 1
    await assert_a_later_refresh_completes(guard)


@pytest.mark.asyncio
async def test_fifty_callers_do_not_occupy_the_executor() -> None:
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=2)
    loop.set_default_executor(executor)
    guard, wire = RefreshGuard(), Wire(resolve_in_executor=True)
    callers = [start(guard, wire) for _ in range(50)]
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    await spin()
    wire.release.set()

    assert await outcome(*callers) == ["new-1"] * 50
    assert wire.calls == 1


class Joins:
    """Counts the callers that have joined the guard's flight, so a test can wait for all."""

    def __init__(self, guard: RefreshGuard) -> None:
        self._all = threading.Semaphore(0)
        claim: Callable[[str | None], Any] = guard._claim_or_join

        def counted(observed: str | None) -> Any:
            joined = claim(observed)
            self._all.release()
            return joined

        guard._claim_or_join = counted  # type: ignore[method-assign]

    def wait_for(self, count: int) -> None:
        for _ in range(count):
            assert self._all.acquire(timeout=TIMEOUT)


@pytest.mark.asyncio
async def test_sync_and_async_callers_share_one_refresh_and_its_outcome() -> None:
    guard, wire = RefreshGuard(), Wire()
    joins = Joins(guard)
    sync_calls: list[int] = []
    results: list[str] = []

    def sync_refresh() -> dict[str, Any]:
        sync_calls.append(1)
        return {"access": "sync", "refresh": "r", "exp": 1}

    callers = [start(guard, wire) for _ in range(3)]
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    threads = [
        threading.Thread(
            target=lambda: results.append(guard.refresh_if_needed_sync("old", sync_refresh)),
            daemon=True,
        )
        for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    await asyncio.to_thread(joins.wait_for, 6)
    callers[0].cancel()
    wire.release.set()

    await outcome(*callers)
    for thread in threads:
        await asyncio.to_thread(thread.join, TIMEOUT)

    assert results == ["new-1"] * 3
    assert wire.calls == 1
    assert sync_calls == []


@pytest.mark.asyncio
async def test_an_async_caller_waits_for_a_sync_refresh_and_may_be_cancelled() -> None:
    guard, wire = RefreshGuard(), Wire()
    started, release = threading.Event(), threading.Event()
    results: list[str] = []

    def sync_refresh() -> dict[str, Any]:
        started.set()
        assert release.wait(TIMEOUT)
        return {"access": "sync", "refresh": "r", "exp": 1}

    thread = threading.Thread(
        target=lambda: results.append(guard.refresh_if_needed_sync("old", sync_refresh)),
        daemon=True,
    )
    thread.start()
    assert await asyncio.to_thread(started.wait, TIMEOUT)
    cancelled, waiting = start(guard, wire), start(guard, wire)
    await spin()
    cancelled.cancel()
    await spin()
    release.set()

    assert (await outcome(cancelled, waiting))[1] == "sync"
    await asyncio.to_thread(thread.join, TIMEOUT)
    assert results == ["sync"]
    assert wire.calls == 0
    await assert_a_later_refresh_completes(guard)


@pytest.mark.asyncio
async def test_a_logout_during_a_refresh_leaves_both_guards_usable() -> None:
    """Logout swaps the guard for a new one while the old one's call is still on the wire."""
    old, wire = RefreshGuard(), Wire()
    callers = [start(old, wire) for _ in range(2)]
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    new = type(old)()
    await assert_a_later_refresh_completes(new)
    fresh = new.cached_access_token()
    wire.release.set()

    assert await outcome(*callers) == ["new-1", "new-1"]
    assert new.cached_access_token() == fresh
    await assert_a_later_refresh_completes(old)


@pytest.mark.asyncio
async def test_a_refresh_torn_down_from_outside_is_started_again() -> None:
    guard, wire = RefreshGuard(), Wire()
    caller = start(guard, wire)
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    for task in guard._tasks:
        task.cancel()
    wire.started.clear()
    await asyncio.wait_for(wire.started.wait(), TIMEOUT)
    wire.release.set()

    assert await outcome(caller) == ["new-2"]
