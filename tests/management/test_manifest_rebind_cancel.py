"""CONTRACT §27.6.1: cancelling ``apply`` in the middle of a role rebind.

The fake applies a write when it receives it (or never, for a request that hangs), so
``held`` is what the group holds once ``apply`` has ended.
"""

from __future__ import annotations

import asyncio
import json

import httpx

from tests.management.test_manifest_additions import (
    BASE_URL,
    GROUP_ID,
    RESOURCE_ID,
    ROLE_ID,
    _group,
    _manifest_with_scoped_binding,
    _tenant_with_one_role_group_and_resource,
)
from tests.management_support import with_async_client


async def _cancel_apply_during(
    unassign: str = "ok", posts: tuple[str, ...] = ()
) -> tuple[list[bool], bool]:
    """Apply a manifest that flips ``inherit`` to false, cancelling it when the write
    marked ``"cancel"`` arrives. Returns the ``inherit`` of every assignment held
    afterwards and whether ``apply`` ended as cancelled."""
    held = [True]
    arrived = asyncio.Event()
    script = list(posts)

    async def delete(request: httpx.Request) -> httpx.Response:
        held.clear()  # the server has it, whether or not the client hears back
        if unassign == "cancel":
            arrived.set()
            await asyncio.sleep(0.2)
        return httpx.Response(204)

    async def post(request: httpx.Request) -> httpx.Response:
        step = script.pop(0) if script else "ok"
        if step == "refuse":
            return httpx.Response(500, json={"error": "internal"})
        if step in ("hang", "cancel-hang"):
            arrived.set()
            await asyncio.sleep(3600)
        if step == "cancel":
            arrived.set()
            await asyncio.sleep(0.2)
        held.append(json.loads(request.content).get("inherit", True))
        return httpx.Response(204)

    async with with_async_client() as (router, client):
        client._session.deadline = 1.0
        _tenant_with_one_role_group_and_resource(router)
        router.get(f"{BASE_URL}/api/v1/roles/{ROLE_ID}/groups").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "group": _group(GROUP_ID, "Staff", "Everyone"),
                        "resource_id": RESOURCE_ID,
                        "inherit": True,
                        "tenant_scope": None,
                    }
                ],
            )
        )
        router.delete(f"{BASE_URL}/api/v1/roles/{ROLE_ID}/groups/{GROUP_ID}").mock(
            side_effect=delete
        )
        router.post(f"{BASE_URL}/api/v1/roles/{ROLE_ID}/groups").mock(side_effect=post)

        task = asyncio.create_task(
            client.manifest.apply(_manifest_with_scoped_binding(inherit=False))
        )
        await asyncio.wait_for(arrived.wait(), 5)
        task.cancel()
        done, _ = await asyncio.wait({task}, timeout=5)
        assert done, "apply did not end"
        return held, task.cancelled()


async def test_cancelled_while_the_unassign_is_in_flight_restores() -> None:
    assert await _cancel_apply_during(unassign="cancel") == ([True], True)


async def test_cancelled_after_the_removal_restores() -> None:
    assert await _cancel_apply_during(posts=("hang",)) == ([True], True)


async def test_cancelled_while_the_restore_runs_still_restores() -> None:
    assert await _cancel_apply_during(posts=("refuse", "cancel")) == ([True], True)


async def test_a_restore_that_never_answers_is_given_up() -> None:
    assert await _cancel_apply_during(posts=("refuse", "cancel-hang")) == ([], True)
