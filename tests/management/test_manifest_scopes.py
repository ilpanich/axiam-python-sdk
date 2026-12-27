"""CONTRACT §27.6.1 and §27.9 (contract 1.75 draft, RS-1): one role on several scopes.

The key of a binding is ``(subject, role, resource)``; the scopes a manifest lists for a subject
and role are the complete list. Every scenario runs for each of the three subject kinds.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import NetworkError
from axiam_sdk.management import NotFoundError
from axiam_sdk.management.manifest import (
    GroupSpec,
    ManagementManifest,
    ResourceSpec,
    RoleSpec,
    ScopedRoleBinding,
    ServiceAccountSpec,
    UserSpec,
)
from tests.management.test_manifest_additions import (
    GROUP_ID,
    ROLE_ID,
    SA_ID,
    USER_ID,
    _empty_tenant,
    _group,
    _page,
    _resource,
    _role,
    _service_account,
    _user,
)
from tests.management_support import BASE_URL, with_async_client, with_client

A = "77777777-7777-4777-8777-77777777777a"
B = "77777777-7777-4777-8777-77777777777b"
T1 = "99999999-9999-4999-8999-999999999991"
T2 = "99999999-9999-4999-8999-999999999992"


@dataclass(frozen=True)
class Kind:
    name: str
    path: str
    subject_id: str

    def row(self, resource: str | None, inherit: bool = True, tenants: Any = None) -> dict:
        subject = {
            "group": lambda: _group(GROUP_ID, "Staff", "Everyone"),
            "user": lambda: _user(USER_ID, "ann", "ann@example.com"),
            "service_account": lambda: _service_account(SA_ID, "worker"),
        }[self.name]()
        row = {self.name: subject, "resource_id": resource, "inherit": inherit}
        return row if tenants is None else {**row, "tenant_scope": tenants}


KINDS = [
    Kind("group", "groups", GROUP_ID),
    Kind("user", "users", USER_ID),
    Kind("service_account", "service-accounts", SA_ID),
]
every_kind = pytest.mark.parametrize("kind", KINDS, ids=lambda k: k.name)


def manifest(kind: Kind, *bindings: Any) -> ManagementManifest:
    subjects: dict[str, Any] = {
        "group": {"groups": (GroupSpec("s", "Staff", "Everyone", roles=bindings),)},
        "user": {"users": (UserSpec("s", "ann", "ann@example.com", roles=bindings),)},
        "service_account": {
            "service_accounts": (ServiceAccountSpec("s", "worker", roles=bindings),)
        },
    }
    return ManagementManifest(
        resources=(
            ResourceSpec(key="a", name="a", resource_type="collection"),
            ResourceSpec(key="b", name="b", resource_type="collection"),
        ),
        roles=(RoleSpec(key="editor", name="Editor", description="Edits"),),
        **subjects[kind.name],
    )


def at(resource: str, **kwargs: Any) -> ScopedRoleBinding:
    return ScopedRoleBinding(role="editor", resource=resource, **kwargs)


class Tenant:
    """A mocked tenant whose one role's assignments are kept and changed by the calls."""

    def __init__(self, router: respx.MockRouter, kind: Kind, *held: dict) -> None:
        self.router, self.kind, self.rows = router, kind, list(held)
        self.writes: list[tuple[str, str | None]] = []
        self.bodies: list[dict[str, Any]] = []
        self.refuse: dict[str, int] = {}
        self.unassign_page: str | None = None
        """The raw body of a refused unassign, in place of AXIAM's JSON."""
        _empty_tenant(
            router,
            resources=[
                _resource(A, "a", "collection", {}),
                _resource(B, "b", "collection", {}),
            ],
        )
        listings = {
            "roles": [_role(ROLE_ID, "Editor", "Edits")],
            "groups": [_group(GROUP_ID, "Staff", "Everyone")],
            "users": [_user(USER_ID, "ann", "ann@example.com")],
            "service-accounts": [_service_account(SA_ID, "worker")],
        }
        for path, items in listings.items():
            router.get(f"{BASE_URL}/api/v1/{path}").mock(
                return_value=httpx.Response(200, json=_page(items))
            )
        router.get(f"{BASE_URL}/api/v1/groups/{GROUP_ID}/members").mock(
            return_value=httpx.Response(200, json=_page([]))
        )
        base = f"{BASE_URL}/api/v1/roles/{ROLE_ID}"
        for path in ("permissions", "groups", "users", "service-accounts"):
            if path != kind.path:
                router.get(f"{base}/{path}").mock(return_value=httpx.Response(200, json=[]))
        router.get(f"{base}/{kind.path}").mock(
            side_effect=lambda _: httpx.Response(200, json=self.rows)
        )
        router.post(f"{base}/{kind.path}").mock(side_effect=self._assign)
        router.delete(url__startswith=f"{base}/{kind.path}/").mock(side_effect=self._unassign)

    def _assign(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.writes.append(("assign", body.get("resource_id")))
        self.bodies.append(body)
        if "assign" in self.refuse:
            return httpx.Response(self.refuse["assign"], json={"error": "already_exists"})
        self.rows.append(
            self.kind.row(
                body.get("resource_id"), body.get("inherit", True), body.get("tenant_scope")
            )
        )
        return httpx.Response(204)

    def _unassign(self, request: httpx.Request) -> httpx.Response:
        resource = request.url.params.get("resource_id")
        self.writes.append(("unassign", resource))
        if "unassign" in self.refuse:
            status = self.refuse["unassign"]
            if self.unassign_page is not None:
                return httpx.Response(status, text=self.unassign_page)
            return httpx.Response(status, json={"error": "not_found" if status == 404 else "no"})
        self.rows = [r for r in self.rows if r["resource_id"] != resource]
        return httpx.Response(204)


def changes(plan: Any) -> list[str]:
    return [a.change for a in plan.changes()]


@every_kind
def test_three_scopes_on_an_empty_role_are_three_creates(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind)
        wanted = manifest(kind, at("a"), at("b"), "editor")
        assert changes(client.manifest.plan(wanted)) == ["create"] * 3
        assert client.manifest.apply(wanted).is_complete()
        assert tenant.writes == [("assign", A), ("assign", B), ("assign", None)]
        assert all("tenant_scope" not in body for body in tenant.bodies)
        assert client.manifest.plan(wanted).is_converged()


@every_kind
def test_moving_a_role_adds_first_and_removes_after(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        wanted = manifest(kind, at("b"))
        plan = client.manifest.plan(wanted)
        assert changes(plan) == ["create", "remove"]
        scopes = [a.summary.rsplit(" on ", 1)[1] for a in plan.changes()]
        assert scopes == ["resource 'b'", "resource 'a'"]
        assert tenant.writes == []
        report = client.manifest.apply(wanted)
        assert [s.outcome.status for s in report.steps if s.action.change != "no-change"] == [
            "created",
            "removed",
        ]
        assert report.changed_count() == 2
        assert tenant.writes == [("assign", B), ("unassign", A)]
        assert client.manifest.plan(wanted).is_converged()


@every_kind
def test_a_refused_assign_leaves_the_old_assignment(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["assign"] = 409
        report = client.manifest.apply(manifest(kind, at("b")))
        assert tenant.writes == [("assign", B)]
        failure = report.failure()
        assert failure is not None and "AXIAM 1.8.0 or later" in failure.message


@every_kind
def test_a_refused_unassign_says_what_remains(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"] = 403
        report = client.manifest.apply(manifest(kind, at("b")))
        assert tenant.writes == [("assign", B), ("unassign", A)]
        failure = report.failure()
        assert failure is not None and "on resource 'a' remains" in failure.message


@every_kind
def test_the_list_is_complete(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(B), kind.row(A), kind.row(None))
        wanted = manifest(kind, at("b"))
        assert changes(client.manifest.plan(wanted)) == ["remove", "remove"]
        assert client.manifest.apply(wanted).is_complete()
        assert tenant.writes == [("unassign", None), ("unassign", A)]


@every_kind
def test_a_subject_that_names_no_role_loses_nothing(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        assert client.manifest.apply(manifest(kind)).is_complete()
        assert tenant.writes == []


@every_kind
def test_a_resource_the_manifest_does_not_declare_is_named_by_id(kind: Kind) -> None:
    other = "77777777-7777-4777-8777-77777777777f"
    with with_client() as (router, client):
        Tenant(router, kind, kind.row(A), kind.row(other))
        plan = client.manifest.plan(manifest(kind, at("a")))
        assert [a.change for a in plan.changes()] == ["remove"]
        assert other in plan.changes()[0].summary


@every_kind
def test_another_inherit_on_one_of_two_scopes_is_one_update(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A), kind.row(B))
        wanted = manifest(kind, at("a"), at("b", inherit=False))
        assert changes(client.manifest.plan(wanted)) == ["update"]
        assert client.manifest.apply(wanted).is_complete()
        assert tenant.writes == [("unassign", B), ("assign", B)]


@every_kind
def test_an_added_scope_carries_the_common_tenant_scope(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(
            router, kind, kind.row(A, tenants=[T1, T2]), kind.row(None, tenants=[T2, T1])
        )
        wanted = manifest(kind, at("a"), "editor", at("b"))
        plan = client.manifest.plan(wanted)
        assert T1 in plan.changes()[0].summary
        assert client.manifest.apply(wanted).is_complete()
        assert tenant.bodies[0]["tenant_scope"] == [T1, T2]


@every_kind
def test_differing_tenant_scopes_fail_the_plan_before_any_write(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A, tenants=[T1]), kind.row(None))
        with pytest.raises(NetworkError, match="tenant_scope") as refused:
            client.manifest.apply(manifest(kind, at("a"), "editor", at("b")))
        assert "'editor'" in str(refused.value) and kind.name in str(refused.value)
        assert tenant.writes == []
        # Only removing a scope needs no choice.
        assert changes(client.manifest.plan(manifest(kind, at("a")))) == ["remove"]


@every_kind
def test_the_same_scope_twice_is_refused_before_any_request(kind: Kind) -> None:
    for bindings, where in (
        (("editor", "editor"), "tenant-wide"),
        ((at("a"), at("a", inherit=False)), "resource 'a'"),
    ):
        with with_client() as (router, client):
            with pytest.raises(NetworkError) as refused:
                client.manifest.plan(manifest(kind, *bindings))
            message = str(refused.value)
            assert "'s'" in message and "'editor'" in message and where in message
            assert len(router.calls) == 1, "only the login"


@pytest.mark.asyncio
@every_kind
async def test_the_async_reconciler_moves_a_role_the_same_way(kind: Kind) -> None:
    async with with_async_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A, tenants=[T1]), kind.row(None, tenants=[T1]))
        wanted = manifest(kind, at("b"))
        report = await client.manifest.apply(wanted)
        assert report.is_complete()
        assert tenant.writes == [("assign", B), ("unassign", None), ("unassign", A)]
        assert tenant.bodies[0]["tenant_scope"] == [T1]
        assert (await client.manifest.plan(wanted)).is_converged()
        tenant.rows, tenant.writes = [kind.row(A)], []
        tenant.refuse["assign"] = 409
        assert not (await client.manifest.apply(wanted)).is_complete()
        assert tenant.writes == [("assign", B)]


# S2-R6: AXIAM 1.8.0 or later answers 404 to an unassign that removed nothing.


@every_kind
def test_a_404_on_a_remove_counts_as_done_and_the_run_goes_on(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(B), kind.row(A), kind.row(None))
        tenant.refuse["unassign"] = 404
        report = client.manifest.apply(manifest(kind, at("b")))
        assert tenant.writes == [("unassign", None), ("unassign", A)]
        assert report.is_complete()
        assert [s.outcome.status for s in report.steps].count("removed") == 2


@every_kind
def test_an_update_goes_on_to_the_assign_after_a_404(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"] = 404
        report = client.manifest.apply(manifest(kind, at("a", inherit=False)))
        assert tenant.writes == [("unassign", A), ("assign", A)]
        assert report.is_complete()


@every_kind
def test_after_a_404_a_failed_assign_restores_nothing(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse.update(unassign=404, assign=409)
        report = client.manifest.apply(manifest(kind, at("a", inherit=False)))
        assert tenant.writes == [("unassign", A), ("assign", A)]
        (failed,) = [s.outcome for s in report.steps if s.outcome.status == "failed"]
        assert failed.restore_succeeded is None


@every_kind
def test_another_error_on_an_update_unassign_is_still_reported(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"] = 500
        report = client.manifest.apply(manifest(kind, at("a", inherit=False)))
        assert tenant.writes == [("unassign", A)]
        assert report.failure() is not None


@every_kind
def test_a_direct_unassign_still_raises_not_found(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"] = 404
        call = getattr(client.roles, f"unassign_from_{kind.name}")
        with pytest.raises(NotFoundError):
            call(ROLE_ID, kind.subject_id, A)


@every_kind
async def test_the_async_reconciler_treats_404_the_same_way(kind: Kind) -> None:
    async with with_async_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A), kind.row(B, inherit=True))
        tenant.refuse["unassign"] = 404
        report = await client.manifest.apply(manifest(kind, at("b", inherit=False)))
        assert report.is_complete()
        assert tenant.writes == [("unassign", B), ("assign", B), ("unassign", A)]


# Review F1: only AXIAM's own 404 (a JSON body whose "error" is "not_found") says the
# assignment is gone. A proxy's or an ingress's 404 removed nothing.
FOREIGN_404 = [
    "<html>default backend - 404</html>",
    "",
    '{"error":"no_route"}',
    '["not_found"]',
    '{"error":404}',
]


@every_kind
@pytest.mark.parametrize("page", FOREIGN_404, ids=["html", "empty", "other", "array", "number"])
def test_a_foreign_404_does_not_count_as_removed(kind: Kind, page: str) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(B), kind.row(A))
        tenant.refuse["unassign"], tenant.unassign_page = 404, page
        report = client.manifest.apply(manifest(kind, at("b")))
        assert not report.is_complete()
        assert report.failure() is not None
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"], tenant.unassign_page = 404, page
        report = client.manifest.apply(manifest(kind, at("a", inherit=False)))
        assert not report.is_complete()
        assert tenant.writes == [("unassign", A)]


@every_kind
async def test_the_async_reconciler_does_not_take_a_foreign_404(kind: Kind) -> None:
    async with with_async_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse["unassign"], tenant.unassign_page = 404, FOREIGN_404[0]
        report = await client.manifest.apply(manifest(kind, at("a", inherit=False)))
        assert not report.is_complete()
        assert tenant.writes == [("unassign", A)]


# Review F7: after a 404 the run removed nothing, so a failed assign leaves the subject
# with neither binding, and the failure says so.
NEITHER = "the previous assignment was already gone; the subject holds no such binding"


@every_kind
def test_a_failed_assign_after_a_404_says_neither_binding_is_held(kind: Kind) -> None:
    with with_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse.update(unassign=404, assign=409)
        report = client.manifest.apply(manifest(kind, at("a", inherit=False)))
        failure = report.failure()
        assert failure is not None and NEITHER in failure.message


@every_kind
async def test_the_async_failure_after_a_404_says_it_too(kind: Kind) -> None:
    async with with_async_client() as (router, client):
        tenant = Tenant(router, kind, kind.row(A))
        tenant.refuse.update(unassign=404, assign=409)
        report = await client.manifest.apply(manifest(kind, at("a", inherit=False)))
        failure = report.failure()
        assert failure is not None and NEITHER in failure.message
