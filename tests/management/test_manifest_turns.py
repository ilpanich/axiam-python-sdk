"""CONTRACT §27.6.1, "Two runs on one client": ``plan`` and ``apply`` of one client wait for each
other. A run that reads between another's unassign and assign sees no binding, and assigns one
without the ``tenant_scope``."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any

import httpx
import respx

from axiam_sdk._run_gate import RunGate
from tests.management.test_manifest_additions import (
    BASE_URL,
    GROUP_ID,
    RESOURCE_ID,
    ROLE_ID,
    _group,
    _manifest_with_scoped_binding,
    _tenant_with_one_role_group_and_resource,
)
from tests.management_support import with_async_client, with_client

BINDINGS = f"{BASE_URL}/api/v1/roles/{ROLE_ID}/groups"


class _Tenant:
    """One group binding with a ``tenant_scope``, held as the server would hold it."""

    def __init__(self, router: respx.MockRouter) -> None:
        self.held: list[dict[str, Any]] = [{"inherit": True, "tenant_scope": [RESOURCE_ID]}]
        self.seen: list[str] = []
        _tenant_with_one_role_group_and_resource(router)
        router.get(BINDINGS).mock(side_effect=self.read)

    def read(self, request: httpx.Request) -> httpx.Response:
        self.seen.append("read")
        group = _group(GROUP_ID, "Staff", "Everyone")
        rows = [{"group": group, "resource_id": RESOURCE_ID, **row} for row in self.held]
        return httpx.Response(200, json=rows)

    def assign(self, request: httpx.Request) -> httpx.Response:
        self.seen.append("assign")
        sent = json.loads(request.content)
        self.held.append(
            {"inherit": sent.get("inherit", True), "tenant_scope": sent.get("tenant_scope")}
        )
        return httpx.Response(204)

    def check(self) -> None:
        assert self.seen == ["read", "unassign", "assign", "read"]
        assert self.held == [{"inherit": False, "tenant_scope": [RESOURCE_ID]}]


async def test_a_second_async_apply_waits_for_one_the_caller_stopped_waiting_for() -> None:
    async with with_async_client() as (router, client):
        tenant = _Tenant(router)
        arrived, release = asyncio.Event(), asyncio.Event()

        async def unassign(request: httpx.Request) -> httpx.Response:
            tenant.seen.append("unassign")
            tenant.held.clear()
            arrived.set()
            await release.wait()
            return httpx.Response(204)

        router.delete(f"{BINDINGS}/{GROUP_ID}").mock(side_effect=unassign)
        router.post(BINDINGS).mock(side_effect=tenant.assign)
        manifest = _manifest_with_scoped_binding(inherit=False)

        first = asyncio.create_task(client.manifest.apply(manifest))
        await asyncio.wait_for(arrived.wait(), 5)
        given_up = asyncio.create_task(client.manifest.plan(manifest))
        second = asyncio.create_task(client.manifest.apply(manifest))
        await asyncio.sleep(0.05)
        given_up.cancel()
        await asyncio.wait({given_up})
        assert tenant.seen == ["read", "unassign"]
        release.set()
        await asyncio.wait_for(asyncio.gather(first, second), 5)

        tenant.check()


def test_a_second_thread_waits_for_the_running_apply() -> None:
    with with_client() as (router, client):
        tenant = _Tenant(router)
        arrived, release = threading.Event(), threading.Event()

        def unassign(request: httpx.Request) -> httpx.Response:
            tenant.seen.append("unassign")
            tenant.held.clear()
            arrived.set()
            assert release.wait(5)
            return httpx.Response(204)

        router.delete(f"{BINDINGS}/{GROUP_ID}").mock(side_effect=unassign)
        router.post(BINDINGS).mock(side_effect=tenant.assign)
        manifest = _manifest_with_scoped_binding(inherit=False)

        first = threading.Thread(target=client.manifest.apply, args=(manifest,))
        second = threading.Thread(target=client.manifest.apply, args=(manifest,))
        first.start()
        assert arrived.wait(5)
        second.start()
        second.join(0.2)
        assert tenant.seen == ["read", "unassign"]
        release.set()
        first.join(5)
        second.join(5)

        tenant.check()


def test_the_gate_lets_its_holder_in_again_and_serves_another_event_loop() -> None:
    gate = RunGate()

    async def nested() -> None:
        async with gate.task():
            async with gate.task():
                await asyncio.sleep(0)

    async def contended() -> None:
        async def one() -> None:
            async with gate.task():
                await asyncio.sleep(0.01)

        await asyncio.gather(one(), one())

    for body in (nested, contended, contended):
        asyncio.run(asyncio.wait_for(body(), 5))
    with gate.thread(), gate.thread():
        pass


async def test_the_gate_is_released_when_a_run_fails() -> None:
    gate = RunGate()
    try:
        async with gate.task():
            raise KeyError("a run that failed")
    except KeyError:
        pass

    async def next_run() -> None:
        async with gate.task():
            pass

    await asyncio.wait_for(asyncio.create_task(next_run()), 5)
