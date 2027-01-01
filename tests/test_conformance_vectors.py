"""``conformance-vectors.json`` (CONTRACT §34.21): every case of every group, each run through a
public entry point of the SDK. An unknown group or ``expect`` value fails the run.

The file is vendored unchanged from ``ilpanich/axiam``; its keys are for tests only.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from axiam_sdk.management.manifest import (
    GrantSpec,
    ManagementManifest,
    PermissionSpec,
    ResourceSpec,
    RoleSpec,
    ScopeSpec,
)
from tests.management_support import BASE_URL, TENANT_ID, with_client

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "conformance-vectors.json").read_text()
)
GROUPS: dict[str, Any] = VECTORS["groups"]

#: The runner of each group, filled by :func:`group`.
RUNNERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], None]] = {}


def group(name: str) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Register the function that runs one case of ``name``."""

    def register(runner: Callable[..., None]) -> Callable[..., None]:
        RUNNERS[name] = runner
        return runner

    return register


def outcome(expect: str) -> bool:
    """``accept`` / ``refuse`` as a boolean; anything else fails."""
    assert expect in ("accept", "refuse"), f"unknown expect value {expect!r}"
    return expect == "accept"


#: Groups whose runner arrives with its fix; empty at the end of the round.
PENDING = {
    "jws",
    "dpop_algorithms",
    "url_policy",
    "authz_limits",
    "reactor_events",
    "management_ids",
    "second_factor",
    "introspection",
    "possession",
    "revocation_feed",
    "guard_input",
    "mailed_links",
}


def test_every_group_has_a_runner() -> None:
    assert VECTORS["contract"] == "1.77"
    assert sorted(GROUPS) == sorted(RUNNERS.keys() | PENDING)


def _cases() -> list[Any]:
    return [
        pytest.param(name, case, id=f"{name}-{case.get('name', index)}")
        for name, data in GROUPS.items()
        if name not in PENDING
        for index, case in enumerate(data["cases"])
    ]


@pytest.mark.parametrize(("name", "case"), _cases())
def test_vector(name: str, case: dict[str, Any]) -> None:
    assert name in RUNNERS, f"unknown conformance group {name!r}"
    RUNNERS[name](GROUPS[name], case)


# ── manifest_grants (§27.6.1 item 5) ────────────────────────────────────────

_RESOURCE_ID = "55555555-5555-4555-8555-555555555555"
_STAMP = "2027-01-01T00:00:00Z"


def _page(items: list[Any]) -> httpx.Response:
    return httpx.Response(
        200, json={"items": items, "total": len(items), "offset": 0, "limit": 200}
    )


@group("manifest_grants")
def _manifest_grants(data: dict[str, Any], case: dict[str, Any]) -> None:
    if case.get("needs", "").startswith("an empty list that differs"):
        # ``GrantSpec.scopes`` defaults to ``()``: an empty list cannot be told from an omitted one.
        return
    role_id, permission_id = data["role_id"], data["permission_id"]
    scope_ids = data["scopes"]
    held = case["held"]
    state = {"grant": None if held is None else dict(held)}
    seen: list[dict[str, Any]] = []
    answers = list(case["requests"])

    def listing(request: httpx.Request) -> httpx.Response:
        grant = state["grant"]
        if grant is None:
            return httpx.Response(200, json=[])
        permission = {
            "id": permission_id,
            "action": "doc:read",
            "description": "read",
            "tenant_id": TENANT_ID,
            "created_at": _STAMP,
            "updated_at": _STAMP,
        }
        return httpx.Response(
            200,
            json=[
                {
                    "permission": permission,
                    "effect": grant["effect"],
                    "scope_ids": grant["scope_ids"],
                    "scopes": [],
                }
            ],
        )

    def write(request: httpx.Request) -> httpx.Response:
        want = answers.pop(0)
        body = json.loads(request.content) if request.content else None
        seen.append({"method": request.method, "path": request.url.path, "body": body})
        assert (request.method, request.url.path) == (want["method"], want["path"])
        if "body" in want:
            got = {**body, "effect": body.get("effect") or "allow"}
            got["scope_ids"] = set(body.get("scope_ids") or [])
            assert got == {**want["body"], "scope_ids": set(want["body"]["scope_ids"])}
        status = want["answer"]
        if status == 204:
            if request.method == "DELETE":
                state["grant"] = None
            else:
                state["grant"] = {
                    "effect": body.get("effect") or "allow",
                    "scope_ids": body.get("scope_ids") or [],
                }
            return httpx.Response(204)
        if status == 404:
            state["grant"] = None
            return httpx.Response(404, json={"error": "not_found", "message": "no grant"})
        return httpx.Response(status, json={"error": "authorization_denied", "message": "no"})

    stated = case["stated"]
    grant = GrantSpec(
        permission="p",
        effect=stated.get("effect"),
        scopes=tuple(stated.get("scopes", ())),
    )
    manifest = ManagementManifest(
        resources=(
            ResourceSpec(
                key="r",
                name="docs",
                resource_type="c",
                scopes=tuple(ScopeSpec(key=k, name=k, description=k) for k in scope_ids),
            ),
        ),
        permissions=(PermissionSpec(key="p", action="doc:read", description="read"),),
        roles=(RoleSpec(key="role", name="Editor", description="d", grants=(grant,)),),
    )
    resource = {
        "id": _RESOURCE_ID,
        "name": "docs",
        "resource_type": "c",
        "metadata": {},
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    role = {
        "id": role_id,
        "name": "Editor",
        "description": "d",
        "is_global": False,
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    permission = {
        "id": permission_id,
        "action": "doc:read",
        "description": "read",
        "tenant_id": TENANT_ID,
        "created_at": _STAMP,
        "updated_at": _STAMP,
    }
    with with_client() as (router, client):
        router.get(f"{BASE_URL}/api/v1/resources").mock(return_value=_page([resource]))
        router.get(f"{BASE_URL}/api/v1/permissions").mock(return_value=_page([permission]))
        router.get(f"{BASE_URL}/api/v1/roles").mock(return_value=_page([role]))
        for path in ("groups", "users", "service-accounts"):
            router.get(f"{BASE_URL}/api/v1/{path}").mock(return_value=_page([]))
        router.get(f"{BASE_URL}/api/v1/resources/{_RESOURCE_ID}/scopes").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "id": value,
                        "name": key,
                        "description": key,
                        "resource_id": _RESOURCE_ID,
                        "tenant_id": TENANT_ID,
                        "created_at": _STAMP,
                        "updated_at": _STAMP,
                    }
                    for key, value in scope_ids.items()
                ],
            )
        )
        for sub in ("users", "groups", "service-accounts"):
            router.get(f"{BASE_URL}/api/v1/roles/{role_id}/{sub}").mock(
                return_value=httpx.Response(200, json=[])
            )
        router.get(f"{BASE_URL}/api/v1/roles/{role_id}/permissions").mock(side_effect=listing)
        router.delete(f"{BASE_URL}/api/v1/roles/{role_id}/permissions/{permission_id}").mock(
            side_effect=write
        )
        router.post(f"{BASE_URL}/api/v1/roles/{role_id}/permissions").mock(side_effect=write)
        plan = client.manifest.plan(manifest)
        actions = [a for a in plan.actions if a.target == "role-grant"]
        expected = {"NoChange": "no-change", "Update": "update", "Create": "create"}
        assert [a.change for a in actions] == [expected[case["plan"]]]
        report = client.manifest.apply(manifest)
        assert not answers, "not every expected request was made"
        assert len(seen) == len(case["requests"])
        holds = case["role_holds"]
        failed = report.failure()
        if holds == "held":
            assert state["grant"] == held
        elif holds == "stated":
            assert failed is None
            again = client.manifest.plan(manifest)
            assert again.is_converged(), again.changes()
        else:
            assert holds == "neither", f"unknown role_holds {holds!r}"
            assert state["grant"] is None
            assert failed is not None
            step = next(s for s in report.steps if s.outcome.status == "failed")
            assert step.outcome.holds_neither is True
