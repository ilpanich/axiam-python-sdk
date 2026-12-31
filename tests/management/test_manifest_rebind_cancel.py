"""CONTRACT §27.6.1: cancelling ``apply`` in the middle of a role rebind.

The fake applies a write when it receives it (or never, for a request that hangs), so
``held`` is what the group holds once ``apply`` has ended.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from axiam_sdk._send_mark import one_session
from axiam_sdk.management.manifest._engine import Resolved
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


# --- contract 1.76: every subject kind, on the rebind itself -----------------------------------

KINDS = [("group", "groups"), ("user", "users"), ("service_account", "service-accounts")]
SUBJECT_ID = "99999999-9999-4999-8999-999999999999"
_PAYLOAD = {
    "role": "r",
    "subject": "s",
    "resource": "res",
    "inherit": False,
    "previous_resource_id": RESOURCE_ID,
    "previous_inherit": True,
    "tenant_scope": None,
}


def _answer(status: int, message: str = "no") -> httpx.Response:
    if status == 204:
        return httpx.Response(204)
    return httpx.Response(status, json={"error": "refused", "message": message})


async def _rebind(
    kind: str,
    segment: str,
    *,
    delete: int | None = 204,
    posts: tuple[int, ...] = (),
    cancel_at: str = "delete",
    end_session: bool = False,
    check_held: bool = False,
) -> tuple[list[dict[str, object]], BaseException | None, list[str]]:
    """Run one rebind, cancelling it while the request named ``cancel_at`` is held. Returns the
    bodies POSTed, what the rebind raised, and the errors logged. ``delete=None``: never answered.
    """
    arrived, release = asyncio.Event(), asyncio.Event()
    script = list(posts)
    sent: list[dict[str, object]] = []
    logged: list[str] = []

    class _Log:
        def error(self, message: str, *args: object) -> None:
            logged.append(message % args)

        def __getattr__(self, name: str) -> object:
            return lambda *args, **kwargs: None

    async def on_delete(request: httpx.Request) -> httpx.Response:
        if cancel_at == "delete":
            arrived.set()
            await release.wait()
        if delete is None:
            await asyncio.sleep(3600)
        return _answer(delete)

    async def on_post(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        status = script.pop(0) if script else 204
        if cancel_at == f"post{len(sent)}":
            arrived.set()
            await release.wait()
        return _answer(status, f"post {len(sent)} refused")

    async with with_async_client() as (router, client):
        client._session.deadline = 0.5
        client._logger = _Log()
        route = f"{BASE_URL}/api/v1/roles/{ROLE_ID}/{segment}"
        router.delete(f"{route}/{SUBJECT_ID}").mock(side_effect=on_delete)
        router.post(route).mock(side_effect=on_post)
        router.post(f"{BASE_URL}/api/v1/auth/refresh").mock(return_value=_answer(401))
        ids = {"s": SUBJECT_ID}
        resolved = Resolved(
            roles={"r": ROLE_ID},
            resources={"res": RESOURCE_ID},
            groups=ids,
            users=ids,
            service_accounts=ids,
        )

        async def run() -> None:
            with one_session():
                payload = {**_PAYLOAD, "subject_kind": kind}
                await client.manifest._rebind_role(payload, resolved)

        before = len(router.calls)
        task = asyncio.create_task(run())
        await asyncio.wait_for(arrived.wait(), 5)
        if end_session:
            client._session.end()
        task.cancel()
        await asyncio.sleep(0.05)
        if check_held:
            # CONTRACT §27.6.1: the cancellation neither aborts the unassign nor overtakes it.
            assert sent == [] and not task.done()
            assert len(router.calls) == before
        release.set()
        done, _ = await asyncio.wait({task}, timeout=5)
        assert done, "the rebind did not end"
        try:
            task.result()
        except BaseException as err:  # noqa: BLE001 -- the cancellation is what is under test
            return sent, err, logged
        return sent, None, logged


def _previous(sent: list[dict[str, object]]) -> list[bool]:
    """Whether each POST asked for the previous (inheritable) binding."""
    return [body.get("resource_id") == RESOURCE_ID and "inherit" not in body for body in sent]


@pytest.mark.parametrize(("kind", "segment"), KINDS)
async def test_cancelled_while_the_unassign_is_held_restores(kind: str, segment: str) -> None:
    sent, raised, logged = await _rebind(kind, segment)
    assert isinstance(raised, asyncio.CancelledError)
    assert _previous(sent) == [True]
    assert logged == []


@pytest.mark.parametrize(("kind", "segment"), KINDS)
async def test_cancelled_while_the_assign_is_held_restores(kind: str, segment: str) -> None:
    sent, raised, logged = await _rebind(kind, segment, cancel_at="post1")
    assert isinstance(raised, asyncio.CancelledError)
    assert _previous(sent) == [False, True]
    assert logged == []


@pytest.mark.parametrize("status", [400, 401, 403, 429])
async def test_cancelled_and_the_unassign_refused_restores_nothing(status: int) -> None:
    sent, raised, logged = await _rebind("group", "groups", delete=status)
    assert isinstance(raised, asyncio.CancelledError)
    assert sent == [] and logged == []


async def test_cancelled_and_the_unassign_outcome_unknown_restores() -> None:
    for delete in (500, None):
        sent, raised, logged = await _rebind("group", "groups", delete=delete)
        assert isinstance(raised, asyncio.CancelledError)
        assert _previous(sent) == [True]


async def test_a_restore_refused_as_already_assigned_is_not_a_failure() -> None:
    _, raised, logged = await _rebind("group", "groups", cancel_at="post1", posts=(204, 409))
    assert isinstance(raised, asyncio.CancelledError)
    assert logged == []


@pytest.mark.parametrize("delete", [408, 500, None])
async def test_already_assigned_proves_nothing_while_the_removal_is_unknown(
    delete: int | None,
) -> None:
    sent, raised, logged = await _rebind("group", "groups", delete=delete, posts=(409,))
    assert isinstance(raised, asyncio.CancelledError)
    assert _previous(sent) == [True]
    assert len(logged) == 1


async def test_nothing_is_sent_while_the_unassign_is_unanswered() -> None:
    sent, raised, logged = await _rebind("group", "groups", check_held=True)
    assert isinstance(raised, asyncio.CancelledError)
    assert _previous(sent) == [True] and logged == []


async def test_a_lost_binding_nobody_hears_of_is_logged_once() -> None:
    _, raised, logged = await _rebind("group", "groups", posts=(403,))
    assert isinstance(raised, asyncio.CancelledError)
    assert len(logged) == 1
    assert ROLE_ID in logged[0] and SUBJECT_ID in logged[0] and RESOURCE_ID in logged[0]


async def test_a_session_ended_meanwhile_ends_the_pair() -> None:
    sent, _, logged = await _rebind("group", "groups", end_session=True)
    assert sent == []
    assert len(logged) == 1


@pytest.mark.parametrize(("kind", "segment"), KINDS)
async def test_both_errors_of_a_failed_rebind_are_data(kind: str, segment: str) -> None:
    async with with_async_client() as (router, client):
        route = f"{BASE_URL}/api/v1/roles/{ROLE_ID}/{segment}"
        router.delete(f"{route}/{SUBJECT_ID}").mock(return_value=httpx.Response(204))
        router.post(route).mock(
            side_effect=[_answer(400, "assign refused"), _answer(403, "restore refused")]
        )
        ids = {"s": SUBJECT_ID}
        resolved = Resolved(
            roles={"r": ROLE_ID},
            resources={"res": RESOURCE_ID},
            groups=ids,
            users=ids,
            service_accounts=ids,
        )
        with pytest.raises(Exception) as excinfo:
            await client.manifest._rebind_role({**_PAYLOAD, "subject_kind": kind}, resolved)
    failed = excinfo.value
    assert "assign refused" in str(failed) and "restore refused" not in str(failed)
    assert "restore refused" in failed.restore_error  # type: ignore[attr-defined]
    assert failed.restore_succeeded is False  # type: ignore[attr-defined]
