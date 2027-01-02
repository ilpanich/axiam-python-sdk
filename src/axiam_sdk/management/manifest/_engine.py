"""Reconciling a manifest against a live tenant — CONTRACT.md §27.6, §27.6.1.

The split here is deliberate. Everything that *decides* — matching specs against
the tenant's current state, ordering the work, resolving manifest keys to server
ids — is pure and lives in :func:`_compute`, so ``plan`` and ``apply`` cannot
disagree about what would happen: ``apply`` runs exactly the steps ``plan``
reported. Only reading the snapshot and running a step touch the network, and
those are the two things that exist in a sync and an async form.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pydantic import SecretStr

from axiam_sdk._errors import AuthError, AuthzError, NetworkError
from axiam_sdk._run_gate import RunGate
from axiam_sdk._send_mark import one_session, operation_epoch
from axiam_sdk.management import models
from axiam_sdk.management._errors import (
    ConflictError,
    NotFoundError,
    ValidationError,
    local_refusal,
)
from axiam_sdk.management._page import PageRequest
from axiam_sdk.management.manifest._plan import (
    AppliedStep,
    ApplyReport,
    Change,
    ManagementPlan,
    PlannedAction,
    StepOutcome,
    Target,
    resource_key,
    role_key,
    topological_order,
    validate,
)
from axiam_sdk.management.manifest._spec import (
    UNSET,
    GrantSpec,
    ManagementManifest,
    NetworkProfileSpec,
    NetworkSegmentSpec,
    NetworkSpec,
    ResourceSpec,
    RoleBinding,
    ScopedRoleBinding,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from axiam_sdk._async_client import AsyncAxiamClient
    from axiam_sdk._client import AxiamClient
    from axiam_sdk._session import _Session

__all__ = ["AsyncManifestApi", "ManifestApi"]

PLAN_PAGE = PageRequest(limit=200)
"""How many items a planning read asks for per page."""


def _unassigned(unassign: Callable[..., None], *args: Any) -> bool:
    """Unassign for ``apply`` (contract 1.75, S2-R6). AXIAM's own ``404`` says the
    subject no longer holds what the plan wanted gone, so it counts as done and gives
    ``False``; every other error propagates, a ``404`` without AXIAM's ``not_found``
    body (a proxy's or an ingress's) included. AXIAM's body does not tell an unknown
    role or subject from an assignment already removed: in either case nothing is left
    to remove."""
    try:
        unassign(*args)
    except NotFoundError as err:
        if err.code != "not_found":
            raise
        return False
    return True


async def _unassigned_async(unassign: Callable[..., Awaitable[None]], *args: Any) -> bool:
    """Async twin of :func:`_unassigned`."""
    try:
        await unassign(*args)
    except NotFoundError as err:
        if err.code != "not_found":
            raise
        return False
    return True


async def _uncancelled(
    run: Callable[[], Awaitable[Any]], limit: float
) -> tuple[asyncio.Future[Any], asyncio.CancelledError | None]:
    """Run a request of a rebind where cancelling the caller cannot stop it, and wait for it.

    Returns the finished task and the caller's cancellation, if one arrived meanwhile. From
    that moment the request has ``limit`` seconds left, so that a server that never answers
    does not hold the caller."""
    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(run())
    cancelled: asyncio.CancelledError | None = None
    end: float | None = None
    while not task.done():
        try:
            await asyncio.wait({task}, timeout=None if end is None else max(0, end - loop.time()))
        except asyncio.CancelledError as err:
            cancelled = err
            if end is None:
                end = loop.time() + limit
        if end is not None and not task.done() and loop.time() >= end:
            task.cancel()
            end = None
    return task, cancelled


def _failure(task: asyncio.Future[Any]) -> BaseException | None:
    """What a finished task raised, or a ``CancelledError`` if it was given up."""
    return asyncio.CancelledError() if task.cancelled() else task.exception()


async def _restore_uncancelled(
    restore: Callable[[], Awaitable[None]], limit: float
) -> tuple[BaseException | None, asyncio.CancelledError | None]:
    """Run the restore of a rebind where cancelling the caller cannot stop it, for at most
    ``limit`` seconds. Returns its error, and the cancellation that arrived meanwhile."""
    task, cancelled = await _uncancelled(lambda: asyncio.wait_for(restore(), limit), limit)
    return _failure(task), cancelled


def _refused(err: BaseException | None) -> bool:
    """Whether an unassign's error says for certain that the binding was not removed: AXIAM or
    the SDK refused it. A ``404`` that is not AXIAM's, a timeout, a ``408`` or a ``5xx`` says
    nothing."""
    if isinstance(err, (AuthError, AuthzError, ValidationError, ConflictError)):
        return True
    status = getattr(err, "_status", 0)
    return 400 <= status < 500 and status != 408


def _note_nothing_held(err: Exception) -> None:
    """The unassign found nothing and the assign then failed: the subject holds neither
    binding, and the failure must say so."""
    err.args = (
        f"{err} (the previous assignment was already gone; the subject holds no such binding)",
    )


class _RebindFailed(NetworkError):
    """Raised by ``_rebind_role`` when the new assign fails after the old
    binding has already been unassigned. Carries the restore attempt's
    outcome as structured attributes — not only inside the message string —
    so ``_execute`` can put ``restore_succeeded``/``restore_error`` on the
    ``StepOutcome`` (CONTRACT §27.6.1: "report both outcomes")."""

    def __init__(self, message: str, *, restore_succeeded: bool, restore_error: str | None) -> None:
        """Build the exception with ``message`` plus the restore attempt's
        own outcome, exposed as :attr:`restore_succeeded`/
        :attr:`restore_error` for :func:`_failed_outcome` to read."""
        super().__init__(message)
        self.restore_succeeded = restore_succeeded
        self.restore_error = restore_error


def _failed_outcome(err: Exception, step: Step) -> StepOutcome:
    """The ``StepOutcome`` for a step that raised ``err``. A
    :class:`_RebindFailed` additionally carries its restore attempt's
    outcome as structured fields (§27.6.1); every other failure leaves them
    ``None``, as before."""
    if isinstance(err, _GrantLost):
        return StepOutcome("failed", str(err), holds_neither=True)
    if isinstance(err, _RebindFailed):
        return StepOutcome(
            "failed",
            str(err),
            restore_succeeded=err.restore_succeeded,
            restore_error=err.restore_error,
        )
    if isinstance(err, ConflictError):
        # §27.6.2 item 5: a 409 is that action's failure, and its sub-code is data on
        # the outcome -- a caller branches on it, never on the message.
        message = str(err)
        if step.payload.get("holds_role"):
            message += (
                " (holding one role on several scopes needs AXIAM 1.8.0 or later; "
                "nothing was unassigned)"
            )
        return StepOutcome("failed", message, reason_code=err.reason_code)
    if step.kind.startswith("remove-role"):
        p = step.payload
        return StepOutcome(
            "failed", f"{err}; the assignment of role {p['role']!r} {p['where']} remains"
        )
    return StepOutcome("failed", str(err))


_SUBJECT_KINDS = ("group", "user", "service_account")
"""The three kinds of subject a :data:`RoleBinding` can bind a role to."""


@dataclass
class Resolved:
    """Manifest keys resolved to server ids, filled in during planning and applying."""

    resources: dict[str, str] = field(default_factory=dict)
    """Resource key to resource id."""

    scopes: dict[str, str] = field(default_factory=dict)
    """Scope key to scope id."""

    permissions: dict[str, str] = field(default_factory=dict)
    """Permission key to permission id."""

    roles: dict[str, str] = field(default_factory=dict)
    """Role key to role id."""

    groups: dict[str, str] = field(default_factory=dict)
    """Group key to group id."""

    users: dict[str, str] = field(default_factory=dict)
    """User key to user id."""

    service_accounts: dict[str, str] = field(default_factory=dict)
    """Service account key to service account id (CONTRACT §27.6.1
    addition 3, contract 1.51)."""

    network_segments: dict[str, str] = field(default_factory=dict)
    """Network segment key to segment id (CONTRACT §27.6.2, contract 1.62)."""

    network_segment_versions: dict[str, int] = field(default_factory=dict)
    """Network segment key to the segment's **latest known** ``version``: the one ``plan``
    read, replaced by the ``version`` of the response of this ``apply``'s own segment
    write (§27.6.2 item 4), because that write moved it and a profile that follows must
    carry the new one as its ``segment_version``."""


@dataclass(frozen=True)
class HeldGrant:
    """What the server holds of one role → permission grant (§27.6.1 item 5)."""

    effect: str
    """``allow`` or ``deny``."""

    scope_ids: tuple[str, ...] = ()
    """The scopes the grant is narrowed to; empty is the whole resource."""


def _held_grants(listing: list[models.ResolvedPermissionGrant]) -> dict[str, HeldGrant]:
    """A role's grants, as ``list_permissions`` returned them, by permission id."""
    return {g.permission.id: HeldGrant(g.effect, tuple(g.scope_ids)) for g in listing}


def _plan_grant(
    grant: GrantSpec, held: HeldGrant, resolved: Resolved, summary: str
) -> tuple[str, dict[str, Any] | None]:
    """The drift of one held grant against what the manifest states (§27.6.1 item 5): the
    summary naming held and stated values, and the payload that replaces the grant, or ``None``
    when nothing stated differs. An omitted member is silent, and the new grant carries the
    held value."""
    changes = []
    effect = held.effect
    if grant.effect is not None and grant.effect != held.effect:
        changes.append(f"effect {held.effect!r} -> {grant.effect!r}")
        effect = grant.effect
    scope_keys = list(grant.scopes)
    if scope_keys:
        wanted = {resolved.scopes.get(key) for key in scope_keys}
        if wanted != set(held.scope_ids):
            changes.append(f"scopes {sorted(held.scope_ids)} -> {sorted(scope_keys)}")
    if not changes:
        return summary, None
    payload = {"effect": effect, "scopes": scope_keys, "held_scope_ids": list(held.scope_ids)}
    return f"{summary} ({', '.join(changes)})", payload


def _grant_request(p: dict[str, Any], r: Resolved) -> models.GrantPermissionRequest:
    """The grant a step asks for. Scopes the manifest is silent about are the held ones."""
    return models.GrantPermissionRequest(
        permission_id=r.permissions[p["permission"]],
        effect=p["effect"],
        scope_ids=[r.scopes[s] for s in p["scopes"]] or p.get("held_scope_ids", []),
    )


class _GrantLost(NetworkError):
    """The old grant was revoked and the new one could not be made: the role holds neither."""

    def __init__(self, cause: BaseException) -> None:
        """Keep the grant's error in the message."""
        super().__init__(
            f"granting failed after the revoke: {cause}; the role now holds neither the old "
            "nor the new grant"
        )


def _log_grant_lost(client: Any, role_id: str, permission_id: str) -> None:
    """Log a cancelled re-grant that ended with the role holding neither; ids only."""
    client._logger.error(
        "axiam_sdk: apply was cancelled and a role grant was revoked without the new one: "
        "role=%s permission=%s",
        role_id,
        permission_id,
    )


@dataclass
class Snapshot:
    """The current state a plan is computed against."""

    resources: list[models.Resource] = field(default_factory=list)
    """Every resource in the tenant."""

    scopes: dict[str, list[models.Scope]] = field(default_factory=dict)
    """Scopes, keyed by resource id, for the resources the manifest could match."""

    permissions: list[models.Permission] = field(default_factory=list)
    """Every permission in the tenant."""

    roles: list[models.Role] = field(default_factory=list)
    """Every role in the tenant."""

    groups: list[models.Group] = field(default_factory=list)
    """Every group in the tenant."""

    users: list[models.UserResponse] = field(default_factory=list)
    """Every user in the tenant."""

    service_accounts: list[models.ServiceAccountResponse] = field(default_factory=list)
    """Every service account in the tenant (CONTRACT §27.6.1 addition 3,
    contract 1.51) — read in full, not filtered by the manifest's names, so
    an ambiguous ``name`` (the server enforces no uniqueness on it) can be
    detected before any write."""

    role_grants: dict[str, dict[str, HeldGrant]] = field(default_factory=dict)
    """Held grants by permission id, keyed by role id."""

    role_user_bindings: dict[str, list[models.RoleUserAssignment]] = field(default_factory=dict)
    """The full role-side user-assignment listing, keyed by role id — not
    just ids: reconciling ``resource_id``/``inherit``/``tenant_scope``
    (CONTRACT §27.6.1 addition 2) needs the whole assignment."""

    role_group_bindings: dict[str, list[models.RoleGroupAssignment]] = field(default_factory=dict)
    """As :attr:`role_user_bindings`, for groups."""

    role_service_account_bindings: dict[str, list[models.RoleServiceAccountAssignment]] = field(
        default_factory=dict
    )
    """As :attr:`role_user_bindings`, for service accounts (CONTRACT
    §27.6.1 addition 3)."""

    group_members: dict[str, list[str]] = field(default_factory=dict)
    """Member user ids, keyed by group id."""

    network_policy: models.NetworkPolicyResponse | None = None
    """The tenant's cap as read, when the manifest states one (§27.6.2 item 3)."""

    network_segments: list[models.NetworkSegmentResponse] = field(default_factory=list)
    """Every segment of the tenant, walked to exhaustion, when the manifest states any."""

    network_profiles: list[models.NetworkReplyProfile] = field(default_factory=list)
    """Every reply profile of the tenant -- the **effective** ones -- walked to exhaustion,
    when the manifest states any."""


@dataclass(frozen=True)
class Step:
    """One executable step, carrying manifest keys rather than ids.

    Ids are deliberately absent: a step that creates a child resource is planned
    before its parent exists, so it can only name the parent by key and resolve
    it when the parent's own step has run.
    """

    kind: str
    """Which operation to run, e.g. ``create-resource``."""

    key: str
    """The manifest key this step acts on."""

    payload: dict[str, Any] = field(default_factory=dict)
    """Everything else the step needs, by name."""


def _metadata_differs(existing: Any, stated: dict[str, Any] | None) -> bool:
    """Whether an ``Update`` must carry ``metadata`` (CONTRACT §27.6.1
    addition 1): ``stated is None`` means the spec is silent, never a
    request to clear it (rule 3). Otherwise it is JSON equality of the
    *whole* object against the server's value — never a key-by-key merge,
    or ``apply`` could never remove a key."""
    return stated is not None and stated != existing


def _inherit_wire(inherit: bool) -> bool | None:
    """CONTRACT §27.6.1 addition 2 rule: ``inherit`` reaches the wire only
    as ``False`` — an inheritable binding's body stays byte-for-byte a
    pre-1.51 body."""
    return False if not inherit else None


def _binding_resource_and_inherit(
    binding: RoleBinding, resolved: Resolved
) -> tuple[str | None, bool]:
    """The resolved resource id (or ``None``) and the stated ``inherit`` a
    :data:`RoleBinding` names — the shape both the plan comparison and the
    wire-request builders need."""
    if isinstance(binding, ScopedRoleBinding):
        return resolved.resources.get(binding.resource), binding.inherit
    return None, True


def _scope_name(resolved: Resolved, resource_id: str | None) -> str:
    """How a plan names a scope: the manifest key of a declared resource, else the id."""
    if resource_id is None:
        return "tenant-wide"
    keys = (key for key, known in resolved.resources.items() if known == resource_id)
    return next((f"on resource {key!r}" for key in keys), f"on resource {resource_id}")


def _common_tenant_scope(held: list[Any], summary: str) -> list[str] | None:
    """The ``tenant_scope`` a new assignment of a role the subject already holds carries: the one
    all of those assignments have (§27.6.1). Being silent about it must not widen anybody's reach,
    so differing ones leave no value to carry.

    Raises:
        ValidationError: the assignments do not all have the same ``tenant_scope``.
    """
    distinct = {None if a.tenant_scope is None else frozenset(a.tenant_scope) for a in held}
    if len(distinct) > 1:
        raise local_refusal(
            "manifest.plan",
            "tenant_scope",
            f"{summary}: the existing assignments have different tenant_scope values, so there "
            "is none to give a new one. Make that assignment with roles.assign_to_*",
        )
    return held[0].tenant_scope if held else None


def _plan_role_bindings(
    push: Any,
    subject_kind: str,
    subject_key: str,
    subject_id: str | None,
    subject_name: str,
    role: str,
    bindings: list[RoleBinding],
    resolved: Resolved,
    role_side_listing: list[Any],
    subject_attr: str,
    target: Target,
) -> None:
    """Reconcile every scope of one subject and role (CONTRACT §27.6.1, contract 1.75).

    The natural key is ``(subject, role, resource)`` and the manifest's scopes are the complete
    list. A scope listed and held is ``NoChange``, or an ``Update`` when ``inherit`` differs; one
    listed and not held is a ``Create``; one held and not listed is a ``Remove``. The steps run
    creates first, then updates, then removes (tenant-wide first, then by resource id), so that
    access both states give is never lost in between.
    """
    role_id = resolved.roles.get(role)
    held = {
        a.resource_id: a
        for a in role_side_listing
        if role_id and getattr(a, subject_attr).id == subject_id
    }
    assignments = list(held.values())
    summary = f"role {role!r} on {subject_kind} {subject_name!r}"
    creates: list[tuple[str, Step]] = []
    updates: list[tuple[str, Step]] = []
    for binding in bindings:
        resource_k = resource_key(binding)
        resource_id, inherit = _binding_resource_and_inherit(binding, resolved)
        # A resource still to be created holds nothing yet; it is not the tenant-wide scope.
        pending = resource_k is not None and resource_id is None
        existing = None if pending else held.pop(resource_id, None)
        where = f"on resource {resource_k!r}" if resource_k is not None else "tenant-wide"
        payload = {
            "role": role,
            "subject": subject_key,
            "resource": resource_k,
            "inherit": inherit,
        }
        if existing is None:
            step = Step(f"assign-role-to-{subject_kind}", subject_key, payload)
            creates.append((f"{summary} {where}", step))
        elif existing.inherit == inherit:
            push("no-change", target, subject_key, f"{summary} {where}", Step("noop", subject_key))
        else:
            payload |= {
                "subject_kind": subject_kind,
                "previous_resource_id": existing.resource_id,
                "previous_inherit": existing.inherit,
                "tenant_scope": existing.tenant_scope,
            }
            updates.append((f"{summary} {where}", Step("rebind-role", subject_key, payload)))

    carried = _common_tenant_scope(assignments, summary) if creates else None
    for text, step in creates:
        step.payload["tenant_scope"] = carried
        # A 409 on such a create is what a server older than AXIAM 1.8.0 answers.
        step.payload["holds_role"] = bool(assignments)
        note = "" if carried is None else f" (tenant_scope {', '.join(sorted(carried))})"
        push("create", target, subject_key, text + note, step)
    for text, step in updates:
        push("update", target, subject_key, text, step)
    for resource_id in sorted(held, key=lambda r: (r is not None, r or "")):
        where = _scope_name(resolved, resource_id)
        push(
            "remove",
            target,
            subject_key,
            f"{summary} {where}",
            Step(
                f"remove-role-from-{subject_kind}",
                subject_key,
                {
                    "role": role,
                    "subject": subject_key,
                    "resource_id": resource_id,
                    "where": where,
                },
            ),
        )


def _by_role(bindings: tuple[RoleBinding, ...]) -> dict[str, list[RoleBinding]]:
    """A subject's bindings grouped by role, in the manifest's order."""
    grouped: dict[str, list[RoleBinding]] = {}
    for binding in bindings:
        grouped.setdefault(role_key(binding), []).append(binding)
    return grouped


def _compute(
    manifest: ManagementManifest, snapshot: Snapshot, resolved: Resolved
) -> list[tuple[PlannedAction, Step]]:
    """The ordered steps that would reconcile ``manifest``, and what each would do.

    Pure: it reads ``snapshot``, fills ``resolved`` with the ids of things that
    already exist, and returns the work. Nothing here touches the network, which
    is what lets ``plan`` promise it writes nothing.

    Ordering (CONTRACT §27.6 rule 5, extended by §27.6.1 for contract 1.51):
    resources -> scopes -> permissions -> roles -> role/permission grants ->
    groups -> group/role bindings -> users -> user/role bindings ->
    service accounts -> service-account/role bindings -> (group members,
    this SDK's own extra step, last).
    """
    out: list[tuple[PlannedAction, Step]] = []

    def push(change: Change, target: Target, key: str, summary: str, step: Step) -> None:
        """Record one planned action and the step that would carry it out."""
        out.append((PlannedAction(change, target, key, summary), step))

    specs = {r.key: r for r in manifest.resources}
    for key in topological_order(manifest):
        spec: ResourceSpec = specs[key]
        parent_pending = spec.parent is not None and spec.parent not in resolved.resources
        parent_id = resolved.resources.get(spec.parent) if spec.parent else None
        # A child whose parent is itself pending cannot already exist, so matching
        # it against a root of the same name would be wrong.
        same_name = (
            []
            if parent_pending
            else [r for r in snapshot.resources if r.name == spec.name and r.parent_id == parent_id]
        )
        if len(same_name) > 1:
            # §27.6 rule 2: the identity is a name within a parent, and the server does
            # not enforce it. Picking one would reconcile an arbitrary resource.
            raise NetworkError(
                f"manifest is not reconcilable: resource {spec.key!r} names {spec.name!r}, "
                f"which matches {len(same_name)} existing resources under the same parent"
            )
        existing = same_name[0] if same_name else None
        summary = f"resource {spec.name!r} ({spec.resource_type})"
        if existing is not None:
            resolved.resources[key] = existing.id
            update_fields: dict[str, Any] = {}
            if existing.resource_type != spec.resource_type:
                update_fields["resource_type"] = spec.resource_type
            if _metadata_differs(existing.metadata, spec.metadata):
                update_fields["metadata"] = spec.metadata
            if update_fields:
                push(
                    "update",
                    "resource",
                    key,
                    summary,
                    Step("update-resource", key, update_fields),
                )
            else:
                push("no-change", "resource", key, summary, Step("noop", key))
        else:
            push(
                "create",
                "resource",
                key,
                summary,
                Step(
                    "create-resource",
                    key,
                    {
                        "name": spec.name,
                        "resource_type": spec.resource_type,
                        "parent": spec.parent,
                        "metadata": spec.metadata,
                    },
                ),
            )

    for spec in manifest.resources:
        resource_id = resolved.resources.get(spec.key)
        current = snapshot.scopes.get(resource_id, []) if resource_id else []
        for scope in spec.scopes:
            found = next((s for s in current if s.name == scope.name), None)
            summary = f"scope {scope.name!r} under resource {spec.name!r}"
            if found is not None:
                resolved.scopes[scope.key] = found.id
                push("no-change", "scope", scope.key, summary, Step("noop", scope.key))
            else:
                push(
                    "create",
                    "scope",
                    scope.key,
                    summary,
                    Step(
                        "create-scope",
                        scope.key,
                        {
                            "resource": spec.key,
                            "name": scope.name,
                            "description": scope.description,
                        },
                    ),
                )

    for permission in manifest.permissions:
        found_permission = next(
            (p for p in snapshot.permissions if p.action == permission.action), None
        )
        summary = f"permission {permission.action!r}"
        if found_permission is not None:
            resolved.permissions[permission.key] = found_permission.id
            if found_permission.description != permission.description:
                push(
                    "update",
                    "permission",
                    permission.key,
                    summary,
                    Step(
                        "update-permission", permission.key, {"description": permission.description}
                    ),
                )
            else:
                push(
                    "no-change", "permission", permission.key, summary, Step("noop", permission.key)
                )
        else:
            push(
                "create",
                "permission",
                permission.key,
                summary,
                Step(
                    "create-permission",
                    permission.key,
                    {"action": permission.action, "description": permission.description},
                ),
            )

    for role in manifest.roles:
        found_role = next((r for r in snapshot.roles if r.name == role.name), None)
        summary = f"role {role.name!r}"
        if found_role is not None:
            resolved.roles[role.key] = found_role.id
            if found_role.description != role.description or found_role.is_global != role.is_global:
                push(
                    "update",
                    "role",
                    role.key,
                    summary,
                    Step(
                        "update-role",
                        role.key,
                        {"description": role.description, "is_global": role.is_global},
                    ),
                )
            else:
                push("no-change", "role", role.key, summary, Step("noop", role.key))
        else:
            push(
                "create",
                "role",
                role.key,
                summary,
                Step(
                    "create-role",
                    role.key,
                    {
                        "name": role.name,
                        "description": role.description,
                        "is_global": role.is_global,
                    },
                ),
            )

    for role in manifest.roles:
        role_id = resolved.roles.get(role.key)
        granted = snapshot.role_grants.get(role_id, {}) if role_id else {}
        for grant in role.grants:
            permission_id = resolved.permissions.get(grant.permission)
            summary = f"grant {grant.permission!r} to role {role.name!r}"
            held = granted.get(permission_id) if permission_id is not None else None
            if held is not None:
                text, drift = _plan_grant(grant, held, resolved, summary)
                if drift is None:
                    push("no-change", "role-grant", role.key, text, Step("noop", role.key))
                else:
                    drift |= {"role": role.key, "permission": grant.permission}
                    step = Step("regrant-permission", role.key, drift)
                    push("update", "role-grant", role.key, text, step)
            else:
                push(
                    "create",
                    "role-grant",
                    role.key,
                    summary,
                    Step(
                        "grant-permission",
                        role.key,
                        {
                            "role": role.key,
                            "permission": grant.permission,
                            "effect": grant.effect,
                            "scopes": list(grant.scopes),
                        },
                    ),
                )

    for group in manifest.groups:
        found_group = next((g for g in snapshot.groups if g.name == group.name), None)
        summary = f"group {group.name!r}"
        if found_group is not None:
            resolved.groups[group.key] = found_group.id
            if found_group.description != group.description:
                push(
                    "update",
                    "group",
                    group.key,
                    summary,
                    Step("update-group", group.key, {"description": group.description}),
                )
            else:
                push("no-change", "group", group.key, summary, Step("noop", group.key))
        else:
            push(
                "create",
                "group",
                group.key,
                summary,
                Step(
                    "create-group",
                    group.key,
                    {"name": group.name, "description": group.description},
                ),
            )

    for group in manifest.groups:
        group_id = resolved.groups.get(group.key)
        for role_ref, bindings in _by_role(group.roles).items():
            role_id = resolved.roles.get(role_ref)
            group_bindings: list[Any] = (
                snapshot.role_group_bindings.get(role_id, []) if role_id else []
            )
            _plan_role_bindings(
                push,
                "group",
                group.key,
                group_id,
                group.name,
                role_ref,
                bindings,
                resolved,
                group_bindings,
                "group",
                "group-role",
            )

    for user in manifest.users:
        found_user = next((u for u in snapshot.users if u.username == user.username), None)
        summary = f"user {user.username!r}"
        if found_user is not None:
            resolved.users[user.key] = found_user.id
            if found_user.email != user.email:
                push(
                    "update",
                    "user",
                    user.key,
                    summary,
                    Step("update-user", user.key, {"email": user.email}),
                )
            else:
                push("no-change", "user", user.key, summary, Step("noop", user.key))
        else:
            push(
                "create",
                "user",
                user.key,
                summary,
                Step(
                    "create-user",
                    user.key,
                    {
                        "username": user.username,
                        "email": user.email,
                        "password": user.initial_password,
                    },
                ),
            )

    for user in manifest.users:
        user_id = resolved.users.get(user.key)
        for role_ref, bindings in _by_role(user.roles).items():
            role_id = resolved.roles.get(role_ref)
            user_bindings: list[Any] = (
                snapshot.role_user_bindings.get(role_id, []) if role_id else []
            )
            _plan_role_bindings(
                push,
                "user",
                user.key,
                user_id,
                user.username,
                role_ref,
                bindings,
                resolved,
                user_bindings,
                "user",
                "user-role",
            )

    for service_account in manifest.service_accounts:
        matches = [s for s in snapshot.service_accounts if s.name == service_account.name]
        summary = f"service account {service_account.name!r}"
        if len(matches) == 1:
            found_sa = matches[0]
            resolved.service_accounts[service_account.key] = found_sa.id
            if found_sa.description != service_account.description:
                push(
                    "update",
                    "service-account",
                    service_account.key,
                    summary,
                    Step(
                        "update-service-account",
                        service_account.key,
                        {"description": service_account.description},
                    ),
                )
            else:
                push(
                    "no-change",
                    "service-account",
                    service_account.key,
                    summary,
                    Step("noop", service_account.key),
                )
        elif len(matches) == 0:
            push(
                "create",
                "service-account",
                service_account.key,
                summary,
                Step(
                    "create-service-account",
                    service_account.key,
                    {"name": service_account.name, "description": service_account.description},
                ),
            )
        # len(matches) > 1 is an ambiguous name — _no_ambiguous_service_accounts
        # rejects the manifest before any step here runs, so this branch is
        # unreachable by the time steps are ever executed.

    for service_account in manifest.service_accounts:
        service_account_id = resolved.service_accounts.get(service_account.key)
        for role_ref, bindings in _by_role(service_account.roles).items():
            role_id = resolved.roles.get(role_ref)
            sa_bindings: list[Any] = (
                snapshot.role_service_account_bindings.get(role_id, []) if role_id else []
            )
            _plan_role_bindings(
                push,
                "service_account",
                service_account.key,
                service_account_id,
                service_account.name,
                role_ref,
                bindings,
                resolved,
                sa_bindings,
                "service_account",
                "service-account-role",
            )

    for user in manifest.users:
        for group_key in user.groups:
            group_id = resolved.groups.get(group_key)
            user_id = resolved.users.get(user.key)
            members = snapshot.group_members.get(group_id, []) if group_id else []
            summary = f"user {user.username!r} in group {group_key!r}"
            if user_id is not None and user_id in members:
                push("no-change", "group-member", user.key, summary, Step("noop", user.key))
            else:
                push(
                    "create",
                    "group-member",
                    user.key,
                    summary,
                    Step("add-group-member", user.key, {"group": group_key, "user": user.key}),
                )

    if manifest.network is not None:
        _plan_network(push, manifest.network, snapshot, resolved)

    return out


def _stated(value: Any) -> bool:
    """Whether a network spec member was stated at all (``None`` is a statement)."""
    return value is not UNSET


def _plan_network(
    push: Any,
    network: NetworkSpec,
    snapshot: Snapshot,
    resolved: Resolved,
) -> None:
    """The ``network`` section of :func:`_compute` (CONTRACT §27.6.2, contract 1.62).

    **Order**: the policy, then the segments, then the profiles -- a profile after its
    segment, and the profiles in the segments' order so that ``plan`` is stable (rule 8).

    **Judged on the read** (maintainer, 2026-10-16): every *stated* member is compared with
    the value as the read returns it -- for a profile, the *effective* (clamped) one -- and
    no hidden or stored value is. A stated ``session_timeout_secs`` above the tenant's cap
    therefore differs from the read and is an ``Update`` whose ``apply`` the server refuses
    with ``403``; ``filter_ids`` is compared as a **set**.

    **The body of an ``Update`` is built from the read**: what the manifest states replaces
    the read's, what it does not state is carried from the read, and a member stated as
    ``None`` is left out. The versions are the read's; a segment's is replaced at ``apply``
    time by the ``version`` of that write's response (:class:`Resolved`).
    """
    policy = network.policy
    if policy is not None:
        read_policy = snapshot.network_policy
        summary = f"network policy session_timeout_max_secs {policy.session_timeout_max_secs}"
        if read_policy is not None and (
            read_policy.session_timeout_max_secs == policy.session_timeout_max_secs
        ):
            push(
                "no-change",
                "network-policy",
                "network.policy",
                summary,
                Step("noop", "network.policy"),
            )
        else:
            push(
                "update",
                "network-policy",
                "network.policy",
                summary,
                Step(
                    "replace-network-policy",
                    "network.policy",
                    {
                        "session_timeout_max_secs": policy.session_timeout_max_secs,
                        # The first write of a tenant that has never written one is `0`.
                        "version": read_policy.version if read_policy is not None else 0,
                    },
                ),
            )

    specs: dict[str, NetworkSegmentSpec] = {s.key: s for s in network.segments}
    for segment in network.segments:
        existing = next(
            (
                s
                for s in snapshot.network_segments
                if (s.site_key, s.kind, s.name) == (segment.site, segment.kind, segment.name)
            ),
            None,
        )
        summary = f"network segment {segment.kind}/{segment.site}/{segment.name}"
        if existing is None:
            create: dict[str, Any] = {
                "kind": segment.kind,
                "site_key": segment.site,
                "name": segment.name,
                "vlan_id": segment.vlan_id,
            }
            if _stated(segment.rank) and segment.rank is not None:
                create["rank"] = segment.rank
            if _stated(segment.filter_ids):
                create["filter_ids"] = list(segment.filter_ids)  # type: ignore[arg-type]
            if _stated(segment.enabled):
                create["enabled"] = segment.enabled
            push(
                "create",
                "network-segment",
                segment.key,
                summary,
                Step("create-network-segment", segment.key, create),
            )
            continue

        resolved.network_segments[segment.key] = existing.id
        resolved.network_segment_versions[segment.key] = existing.version
        differs = (
            segment.vlan_id != existing.vlan_id
            or (_stated(segment.rank) and segment.rank != existing.rank)
            or (
                _stated(segment.filter_ids) and set(segment.filter_ids) != set(existing.filter_ids)  # type: ignore[arg-type]
            )
            or (_stated(segment.enabled) and segment.enabled != existing.enabled)
        )
        if not differs:
            push("no-change", "network-segment", segment.key, summary, Step("noop", segment.key))
            continue
        replace: dict[str, Any] = {
            "version": existing.version,
            "vlan_id": segment.vlan_id,
            # Stated: in the order the manifest states. Unstated: the read's own order.
            "filter_ids": (
                list(segment.filter_ids)  # type: ignore[arg-type]
                if _stated(segment.filter_ids)
                else list(existing.filter_ids)
            ),
            "enabled": segment.enabled if _stated(segment.enabled) else existing.enabled,
        }
        rank = segment.rank if _stated(segment.rank) else existing.rank
        if rank is not None:
            replace["rank"] = rank
        push(
            "update",
            "network-segment",
            segment.key,
            summary,
            Step("replace-network-segment", segment.key, replace),
        )

    order = {s.key: i for i, s in enumerate(network.segments)}
    for profile in sorted(network.profiles, key=lambda p: order[p.segment]):
        segment = specs[profile.segment]
        segment_id = resolved.network_segments.get(profile.segment)
        existing_profile = (
            next((p for p in snapshot.network_profiles if p.segment_id == segment_id), None)
            if segment_id is not None
            else None
        )
        summary = f"network profile of segment {segment.kind}/{segment.site}/{segment.name}"
        if existing_profile is None:
            push(
                "create",
                "network-profile",
                profile.segment,
                summary,
                Step(
                    "create-network-profile",
                    profile.segment,
                    {"profile": _profile_input(profile, None)},
                ),
            )
            continue
        differs = (
            profile.session_timeout_secs != existing_profile.session_timeout_secs
            or (
                _stated(profile.termination_action)
                and profile.termination_action != existing_profile.termination_action
            )
            or (
                _stated(profile.idle_timeout_secs)
                and profile.idle_timeout_secs != existing_profile.idle_timeout_secs
            )
            or (_stated(profile.filter_id) and profile.filter_id != existing_profile.filter_id)
            or (
                _stated(profile.service_type)
                and profile.service_type != existing_profile.service_type
            )
        )
        if not differs:
            push(
                "no-change",
                "network-profile",
                profile.segment,
                summary,
                Step("noop", profile.segment),
            )
            continue
        _refuse_unknown_carried(profile, existing_profile)
        push(
            "update",
            "network-profile",
            profile.segment,
            summary,
            Step(
                "replace-network-profile",
                profile.segment,
                {
                    "version": existing_profile.version,
                    "profile": _profile_input(profile, existing_profile),
                },
            ),
        )


def _refuse_unknown_carried(profile: NetworkProfileSpec, read: models.NetworkReplyProfile) -> None:
    """Refuse an ``Update`` that would carry an open-enum value this SDK does not know.

    CONTRACT §27.6.2 item 4 (maintainer, 2026-10-16): a profile read with an unknown
    ``termination_action`` or ``service_type`` in a member the manifest does not state is
    never re-sent, left out or defaulted, so ``plan`` raises the validation error naming
    the member and the value, before any write. A manifest that states the member resolves
    it. A ``Create`` carries nothing from a read and a ``NoChange`` writes nothing, so
    neither reaches here.

    Raises:
        ValidationError: naming the member and the unknown value.
    """
    for name, known in type(read)._OPEN_ENUM_FIELDS.items():
        value = getattr(read, name, None)
        if not _stated(getattr(profile, name)) and isinstance(value, str) and value not in known:
            raise local_refusal(
                "plan",
                name,
                f"network profile of segment {profile.segment!r} was read with the value "
                f"{value!r}, which this SDK does not know and never re-sends; state "
                f"{name} in the manifest to replace it (CONTRACT.md §27.6.2 item 4)",
            )


def _profile_input(
    profile: NetworkProfileSpec, read: models.NetworkReplyProfile | None
) -> dict[str, Any]:
    """The ``NetworkReplyProfileInput`` members of a profile write.

    A ``Create`` (``read is None``) sends the timeout and the optional members that were
    stated and are not ``None``. An ``Update`` is a full replacement built from the read
    (§27.6.2 item 4): the stated member replaces the read's, an unstated one is **carried**
    from the read -- the dictionary included, so a replacement never silently moves a
    profile to another dictionary version -- and a member stated ``None`` (never
    ``termination_action``, which ``plan`` refuses), or read as ``None``, is **left out**,
    which is how a replacement clears it. The carried ``session_timeout_secs`` is the
    read's *effective* value, but the timeout is always stated, so a clamped profile whose
    manifest states its timeout above the cap is sent as stated and refused by the server.
    """
    out: dict[str, Any] = {"session_timeout_secs": profile.session_timeout_secs}
    if read is not None:
        out["dictionary"] = read.dictionary
    for name in ("termination_action", "idle_timeout_secs", "filter_id", "service_type"):
        stated = getattr(profile, name)
        value = stated if _stated(stated) else (getattr(read, name) if read is not None else None)
        if value is not None:
            out[name] = value
    return out


def _needs_password(manifest: ManagementManifest, steps: list[tuple[PlannedAction, Step]]) -> None:
    """Refuse before any request when a user must be created with no password.

    §27.6 rule 1: discovering this halfway through an apply leaves the tenant
    part-reconciled, and the fix — supply the password — is one a caller could
    have been told about before anything was written.

    Raises:
        NetworkError: naming every user that would be created without one.
    """
    missing = [
        step.key
        for _, step in steps
        if step.kind == "create-user" and step.payload.get("password") is None
    ]
    if missing:
        joined = ", ".join(repr(k) for k in missing)
        raise NetworkError(
            f"manifest would create {len(missing)} user(s) with no initial_password: {joined}. "
            f"A user cannot be created without one, and this is refused before any request "
            f"rather than part-way through an apply (§27.6 rule 1)."
        )


def _no_ambiguous_service_accounts(manifest: ManagementManifest, snapshot: Snapshot) -> None:
    """Refuse before any request when a manifest's ``service_accounts[].name``
    matches more than one existing account (CONTRACT §27.6.1 addition 3,
    contract 1.51): the server enforces uniqueness only on ``client_id``, so
    picking one of several same-named accounts would reconcile an arbitrary
    one.

    Raises:
        NetworkError: naming every ambiguous ``service_accounts`` spec.
    """
    problems = []
    for spec in manifest.service_accounts:
        matches = [s for s in snapshot.service_accounts if s.name == spec.name]
        if len(matches) > 1:
            problems.append(
                f"service account {spec.key!r} names {spec.name!r}, which matches "
                f"{len(matches)} existing accounts — only client_id is unique, so plan "
                f"cannot pick one (CONTRACT §27.6.1 addition 3)"
            )
    if problems:
        raise NetworkError(
            f"manifest is not reconcilable ({len(problems)} problem(s)): " + "; ".join(problems)
        )


def _has_core_specs(manifest: ManagementManifest) -> bool:
    """Whether the manifest states anything but the ``network`` section.

    The tenant-shape reads (resources, permissions, roles, groups, users, service
    accounts) are made for any manifest that states a spec of those kinds, exactly as
    before contract 1.62. A manifest that states **only** ``network`` reads only the
    network (§27.6.2 item 3: ``get_policy``, ``list_segments``, ``list_profiles``) --
    six irrelevant listings would be six requests the plan does not use.
    """
    return bool(
        manifest.resources
        or manifest.permissions
        or manifest.roles
        or manifest.groups
        or manifest.users
        or manifest.service_accounts
    )


def _wanted_scope_resources(manifest: ManagementManifest, snapshot: Snapshot) -> list[str]:
    """Resource ids worth a scope read: only the ones the manifest could match.

    A tenant with a thousand resources should not cost a thousand scope reads to
    plan five.
    """
    names = {r.name for r in manifest.resources}
    return [r.id for r in snapshot.resources if r.name in names]


def _wanted_role_ids(manifest: ManagementManifest, snapshot: Snapshot) -> list[str]:
    """Role ids the manifest names, so binding reads stay proportional to it."""
    names = {r.name for r in manifest.roles}
    return [r.id for r in snapshot.roles if r.name in names]


def _wanted_group_ids(manifest: ManagementManifest, snapshot: Snapshot) -> list[str]:
    """Group ids the manifest names, so membership reads stay proportional to it."""
    names = {g.name for g in manifest.groups}
    return [g.id for g in snapshot.groups if g.name in names]


def _status_of(step: Step) -> str:
    """``created``/``updated``/``removed``, from the step's own kind."""
    if step.kind.startswith(("update", "replace")) or step.kind in (
        "rebind-role",
        "regrant-permission",
    ):
        return "updated"
    if step.kind.startswith("remove-role"):
        return "removed"
    return "created"


def _resource_step_id(resolved: Resolved, key: str | None) -> str | None:
    """A resource id resolved from a step payload's manifest key, or
    ``None`` for the plain (no-resource) binding shape."""
    return resolved.resources[key] if key else None


def _assign_kwargs(
    id_field: str,
    subject_id: str,
    resource_id: str | None,
    inherit_wire: bool | None,
    tenant_scope: list[str] | None,
) -> dict[str, Any]:
    """The kwargs for an ``AssignRoleTo*Request``, omitting ``resource_id``/
    ``inherit``/``tenant_scope`` entirely when they are ``None`` rather than
    passing them explicitly.

    Pydantic's ``model_fields_set`` (what ``to_wire()``'s ``exclude_unset``
    reads) marks a field "set" the moment the constructor receives it as a
    kwarg — even as ``None`` — so passing ``resource_id=None`` here would
    still serialize ``"resource_id": null`` on the wire. A plain (no-
    resource) binding's assign request must stay byte-for-byte what it was
    before contract 1.51 (§27.6.1 addition 2 rule 1), which means these
    three keys must be ABSENT from the kwargs entirely, not merely ``None``
    valued.
    """
    kwargs: dict[str, Any] = {id_field: subject_id}
    if resource_id is not None:
        kwargs["resource_id"] = resource_id
    if inherit_wire is not None:
        kwargs["inherit"] = inherit_wire
    if tenant_scope is not None:
        kwargs["tenant_scope"] = tenant_scope
    return kwargs


def _create_resource_request(p: dict[str, Any], parent: str | None) -> models.CreateResourceRequest:
    """Build a ``CreateResourceRequest`` that OMITS ``metadata`` when the
    spec never stated one, rather than sending it explicitly as ``null``
    (CONTRACT §27.6.1 addition 1: "omitted means silent, as for any other
    field" — ``to_wire()``'s ``exclude_unset`` only omits a field the
    constructor was never given, so a bare ``metadata=None`` kwarg would
    still serialize as ``"metadata": null``)."""
    kwargs: dict[str, Any] = {
        "name": p["name"],
        "resource_type": p["resource_type"],
        "parent_id": parent,
    }
    if p["metadata"] is not None:
        kwargs["metadata"] = p["metadata"]
    return models.CreateResourceRequest(**kwargs)


def _turn(session: _Session) -> RunGate:
    """The gate to wait at. The operation is bound to the session it was called under before
    the wait, so a sign-in meanwhile refuses it (§9 rule 10)."""
    operation_epoch(session, session.credential_epoch)
    return session.run_gate


class ManifestApi:
    """The declarative-management handle, reached as ``client.manifest``."""

    def __init__(self, client: AxiamClient) -> None:
        """Bind the handle to ``client``."""
        self._client = client

    def plan(self, manifest: ManagementManifest) -> ManagementPlan:
        """What reconciling ``manifest`` would do. **Issues no writes**: only reads.

        A ``network`` section (§27.6.2) reads ``get_policy``, ``list_segments`` and
        ``list_profiles``, each walked to exhaustion, and compares every stated member
        with the value as the read returns it (a profile's *effective*, clamped one).
        """
        with one_session():
            gate = _turn(self._client._session)
            with gate.thread():
                validate(manifest)
                snapshot = self._read(manifest)
                _no_ambiguous_service_accounts(manifest, snapshot)
                steps = _compute(manifest, snapshot, Resolved())
                _needs_password(manifest, steps)
                return ManagementPlan(tuple(action for action, _ in steps))

    def apply(self, manifest: ManagementManifest) -> ApplyReport:
        """Reconcile ``manifest``, stopping at the first failure.

        Re-running after fixing the cause is the recovery path, and is safe:
        applying twice converges (§27.6 rule 6).
        """
        with one_session():
            gate = _turn(self._client._session)
            with gate.thread():
                validate(manifest)
                snapshot = self._read(manifest)
                _no_ambiguous_service_accounts(manifest, snapshot)
                resolved = Resolved()
                steps = _compute(manifest, snapshot, resolved)
                _needs_password(manifest, steps)
                return self._execute(steps, resolved)

    def _read(self, manifest: ManagementManifest) -> Snapshot:
        """Read the tenant state a plan is computed against."""
        c = self._client
        snapshot = Snapshot()
        if _has_core_specs(manifest):
            snapshot = Snapshot(
                resources=c.resources.list_all(PLAN_PAGE),
                permissions=c.permissions.list_all(PLAN_PAGE),
                roles=c.roles.list_all(PLAN_PAGE),
                groups=c.groups.list_all(PLAN_PAGE),
                users=c.users.list_all(PLAN_PAGE),
                service_accounts=c.service_accounts.list_all(PLAN_PAGE),
            )
        for resource_id in _wanted_scope_resources(manifest, snapshot):
            snapshot.scopes[resource_id] = c.scopes.list(resource_id)
        for role_id in _wanted_role_ids(manifest, snapshot):
            snapshot.role_grants[role_id] = _held_grants(c.roles.list_permissions(role_id))
            snapshot.role_user_bindings[role_id] = c.roles.list_users(role_id)
            snapshot.role_group_bindings[role_id] = c.roles.list_groups(role_id)
            snapshot.role_service_account_bindings[role_id] = c.roles.list_service_accounts(role_id)
        for group_id in _wanted_group_ids(manifest, snapshot):
            snapshot.group_members[group_id] = [
                u.id for u in c.groups.list_members_all(group_id, PLAN_PAGE)
            ]
        network = manifest.network
        if network is not None:
            # §27.6.2 item 3: GETs only, each list walked to exhaustion; nothing is read
            # for a part of the section the manifest does not state.
            if network.policy is not None:
                snapshot.network_policy = c.network.get_policy()
            if network.segments:
                snapshot.network_segments = c.network.list_segments_all(None, PLAN_PAGE)
            if network.profiles:
                snapshot.network_profiles = c.network.list_profiles_all(PLAN_PAGE)
        return snapshot

    def _execute(self, steps: list[tuple[PlannedAction, Step]], resolved: Resolved) -> ApplyReport:
        """Run every step in order, stopping at the first failure (§27.6 rule 7)."""
        applied: list[AppliedStep] = []
        stopped = False
        for action, step in steps:
            if stopped:
                applied.append(AppliedStep(action, StepOutcome("not-attempted")))
                continue
            if step.kind == "noop":
                applied.append(AppliedStep(action, StepOutcome("unchanged")))
                continue
            try:
                secret = self._run(step, resolved)
            except Exception as err:  # noqa: BLE001 — reported, not swallowed.
                applied.append(AppliedStep(action, _failed_outcome(err, step)))
                stopped = True
                continue
            applied.append(
                AppliedStep(action, StepOutcome(_status_of(step), client_secret=secret))  # type: ignore[arg-type]
            )
        return ApplyReport(tuple(applied))

    def _run(self, step: Step, r: Resolved) -> SecretStr | None:
        """Carry out one step, recording any id it mints. Returns the
        one-time ``client_secret`` for a ``create-service-account`` step,
        ``None`` for every other kind (§27.5 rule 5)."""
        c = self._client
        p = step.payload
        if step.kind == "create-resource":
            parent = r.resources.get(p["parent"]) if p["parent"] else None
            created = c.resources.create(_create_resource_request(p, parent))
            r.resources[step.key] = created.id
        elif step.kind == "update-resource":
            c.resources.update(r.resources[step.key], models.UpdateResourceRequest(**p))
        elif step.kind == "create-scope":
            created_scope = c.scopes.create(
                r.resources[p["resource"]],
                models.CreateScopeRequest(name=p["name"], description=p["description"]),
            )
            r.scopes[step.key] = created_scope.id
        elif step.kind == "create-permission":
            created_permission = c.permissions.create(
                models.CreatePermissionRequest(action=p["action"], description=p["description"])
            )
            r.permissions[step.key] = created_permission.id
        elif step.kind == "update-permission":
            c.permissions.update(
                r.permissions[step.key],
                models.UpdatePermissionRequest(description=p["description"]),
            )
        elif step.kind == "create-role":
            created_role = c.roles.create(
                models.CreateRoleRequest(
                    name=p["name"], description=p["description"], is_global=p["is_global"]
                )
            )
            r.roles[step.key] = created_role.id
        elif step.kind == "update-role":
            c.roles.update(
                r.roles[step.key],
                models.UpdateRole(description=p["description"], is_global=p["is_global"]),
            )
        elif step.kind == "grant-permission":
            c.roles.grant_permission(r.roles[p["role"]], _grant_request(p, r))
        elif step.kind == "regrant-permission":
            self._regrant(p, r)
        elif step.kind == "create-group":
            created_group = c.groups.create(
                models.CreateGroupRequest(name=p["name"], description=p["description"])
            )
            r.groups[step.key] = created_group.id
        elif step.kind == "update-group":
            c.groups.update(r.groups[step.key], models.UpdateGroup(description=p["description"]))
        elif step.kind == "create-user":
            created_user = c.users.create(
                models.CreateUserRequest(
                    username=p["username"], email=p["email"], password=p["password"]
                )
            )
            r.users[step.key] = created_user.id
        elif step.kind == "update-user":
            c.users.update(r.users[step.key], models.UpdateUserRequest(email=p["email"]))
        elif step.kind == "create-service-account":
            created_sa = c.service_accounts.create(
                models.CreateServiceAccountRequest(name=p["name"], description=p["description"])
            )
            r.service_accounts[step.key] = created_sa.id
            return created_sa.client_secret
        elif step.kind == "update-service-account":
            c.service_accounts.update(
                r.service_accounts[step.key],
                models.UpdateServiceAccount(description=p["description"]),
            )
        elif step.kind == "remove-role-from-group":
            _unassigned(
                c.roles.unassign_from_group,
                r.roles[p["role"]],
                r.groups[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "remove-role-from-user":
            _unassigned(
                c.roles.unassign_from_user,
                r.roles[p["role"]],
                r.users[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "remove-role-from-service_account":
            _unassigned(
                c.roles.unassign_from_service_account,
                r.roles[p["role"]],
                r.service_accounts[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "assign-role-to-group":
            c.roles.assign_to_group(
                r.roles[p["role"]],
                models.AssignRoleToGroupRequest(
                    **_assign_kwargs(
                        "group_id",
                        r.groups[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "assign-role-to-user":
            c.roles.assign_to_user(
                r.roles[p["role"]],
                models.AssignRoleToUserRequest(
                    **_assign_kwargs(
                        "user_id",
                        r.users[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "assign-role-to-service_account":
            c.roles.assign_to_service_account(
                r.roles[p["role"]],
                models.AssignRoleToServiceAccountRequest(
                    **_assign_kwargs(
                        "service_account_id",
                        r.service_accounts[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "rebind-role":
            self._rebind_role(p, r)
        elif step.kind == "add-group-member":
            c.groups.add_member(
                r.groups[p["group"]], models.AddMemberRequest(user_id=r.users[p["user"]])
            )
        elif step.kind == "replace-network-policy":
            c.network.replace_policy(
                models.ReplaceNetworkPolicyRequest(
                    session_timeout_max_secs=p["session_timeout_max_secs"], version=p["version"]
                )
            )
        elif step.kind == "create-network-segment":
            segment = c.network.create_segment(models.CreateNetworkSegmentRequest(**p))
            r.network_segments[step.key] = segment.id
            r.network_segment_versions[step.key] = segment.version
        elif step.kind == "replace-network-segment":
            replaced = c.network.replace_segment(
                r.network_segments[step.key], models.ReplaceNetworkSegmentRequest(**p)
            )
            r.network_segment_versions[step.key] = replaced.version
        elif step.kind == "create-network-profile":
            c.network.create_profile(
                models.CreateNetworkReplyProfileRequest(
                    profile=models.NetworkReplyProfileInput(**p["profile"]),
                    segment_id=r.network_segments[step.key],
                    segment_version=r.network_segment_versions[step.key],
                )
            )
        elif step.kind == "replace-network-profile":
            c.network.replace_profile(
                r.network_segments[step.key],
                models.ReplaceNetworkReplyProfileRequest(
                    profile=models.NetworkReplyProfileInput(**p["profile"]),
                    segment_version=r.network_segment_versions[step.key],
                    version=p["version"],
                ),
            )
        else:  # pragma: no cover - every kind _compute emits is handled above.
            raise AssertionError(f"unknown manifest step {step.kind!r}")
        return None

    def _regrant(self, p: dict[str, Any], r: Resolved) -> None:
        """``regrant-permission`` (§27.6.1 item 5): revoke, then grant. A refused revoke
        raises with the old grant in place; AXIAM's ``404`` counts as done."""
        c = self._client
        role_id, permission_id = r.roles[p["role"]], r.permissions[p["permission"]]
        _unassigned(c.roles.revoke_permission, role_id, permission_id)
        try:
            c.roles.grant_permission(role_id, _grant_request(p, r))
        except Exception as err:  # noqa: BLE001 — reported, not swallowed.
            raise _GrantLost(err) from err

    def _rebind_role(self, p: dict[str, Any], r: Resolved) -> None:
        """``rebind-role``: one scope's ``inherit`` changes, so unassign, then assign —
        CONTRACT §27.6.1, "there is no update endpoint". If the assign fails,
        re-assign the previous binding (same resource, same ``inherit``) and
        report both outcomes; ``tenant_scope`` is carried across unchanged
        either way, so a re-assignment never silently widens an
        organization-level account's reach (§5.2.3)."""
        c = self._client
        subject_kind = p["subject_kind"]
        role_id = r.roles[p["role"]]
        new_resource_id = _resource_step_id(r, p["resource"])
        new_inherit_wire = _inherit_wire(p["inherit"])
        previous_resource_id = p["previous_resource_id"]
        previous_inherit_wire = _inherit_wire(p["previous_inherit"])
        tenant_scope = p["tenant_scope"]

        # Three explicit branches rather than a dispatch table: each subject
        # kind's assign request is a genuinely different type
        # (AssignRoleToGroupRequest / ...ToUserRequest /
        # ...ToServiceAccountRequest), so there is no single callable shape
        # to look up generically without losing static typing.
        assign_err: Exception | None = None
        restore_err: Exception | None = None
        restored = False
        if subject_kind == "group":
            group_id = r.groups[p["subject"]]
            held = _unassigned(c.roles.unassign_from_group, role_id, group_id, previous_resource_id)
            try:
                c.roles.assign_to_group(
                    role_id,
                    models.AssignRoleToGroupRequest(
                        **_assign_kwargs(
                            "group_id", group_id, new_resource_id, new_inherit_wire, tenant_scope
                        )
                    ),
                )
            except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                if not held:  # this run removed nothing: nothing to restore
                    _note_nothing_held(err)
                    raise
                assign_err = err
                try:
                    c.roles.assign_to_group(
                        role_id,
                        models.AssignRoleToGroupRequest(
                            **_assign_kwargs(
                                "group_id",
                                group_id,
                                previous_resource_id,
                                previous_inherit_wire,
                                tenant_scope,
                            )
                        ),
                    )
                    restored = True
                except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                    restored = False
                    restore_err = err
        elif subject_kind == "user":
            user_id = r.users[p["subject"]]
            held = _unassigned(c.roles.unassign_from_user, role_id, user_id, previous_resource_id)
            try:
                c.roles.assign_to_user(
                    role_id,
                    models.AssignRoleToUserRequest(
                        **_assign_kwargs(
                            "user_id", user_id, new_resource_id, new_inherit_wire, tenant_scope
                        )
                    ),
                )
            except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                if not held:  # this run removed nothing: nothing to restore
                    _note_nothing_held(err)
                    raise
                assign_err = err
                try:
                    c.roles.assign_to_user(
                        role_id,
                        models.AssignRoleToUserRequest(
                            **_assign_kwargs(
                                "user_id",
                                user_id,
                                previous_resource_id,
                                previous_inherit_wire,
                                tenant_scope,
                            )
                        ),
                    )
                    restored = True
                except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                    restored = False
                    restore_err = err
        else:
            service_account_id = r.service_accounts[p["subject"]]
            held = _unassigned(
                c.roles.unassign_from_service_account,
                role_id,
                service_account_id,
                previous_resource_id,
            )
            try:
                c.roles.assign_to_service_account(
                    role_id,
                    models.AssignRoleToServiceAccountRequest(
                        **_assign_kwargs(
                            "service_account_id",
                            service_account_id,
                            new_resource_id,
                            new_inherit_wire,
                            tenant_scope,
                        )
                    ),
                )
            except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                if not held:  # this run removed nothing: nothing to restore
                    _note_nothing_held(err)
                    raise
                assign_err = err
                try:
                    c.roles.assign_to_service_account(
                        role_id,
                        models.AssignRoleToServiceAccountRequest(
                            **_assign_kwargs(
                                "service_account_id",
                                service_account_id,
                                previous_resource_id,
                                previous_inherit_wire,
                                tenant_scope,
                            )
                        ),
                    )
                    restored = True
                except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
                    restored = False
                    restore_err = err

        if assign_err is not None:
            restored_word = (
                "restored" if restored else "NOT restored — the subject now holds no such role"
            )
            raise _RebindFailed(
                f"rebinding role failed: {assign_err}; the previous binding was {restored_word}",
                restore_succeeded=restored,
                restore_error=None if restored else str(restore_err),
            ) from assign_err


class AsyncManifestApi:
    """The declarative-management handle for the async client.

    A separate class rather than a shared one with two runners, exactly as
    :class:`~axiam_sdk.AsyncAxiamClient` is separate from
    :class:`~axiam_sdk.AxiamClient`: the deciding half — :func:`_compute`,
    :func:`validate`, the ordering — is shared, and only the I/O is written
    twice.
    """

    def __init__(self, client: AsyncAxiamClient) -> None:
        """Bind the handle to ``client``."""
        self._client = client

    async def plan(self, manifest: ManagementManifest) -> ManagementPlan:
        """What reconciling ``manifest`` would do. **Issues no writes.**"""
        with one_session():
            gate = _turn(self._client._session)
            async with gate.task():
                validate(manifest)
                snapshot = await self._read(manifest)
                _no_ambiguous_service_accounts(manifest, snapshot)
                steps = _compute(manifest, snapshot, Resolved())
                _needs_password(manifest, steps)
                return ManagementPlan(tuple(action for action, _ in steps))

    async def apply(self, manifest: ManagementManifest) -> ApplyReport:
        """Reconcile ``manifest``, stopping at the first failure."""
        with one_session():
            gate = _turn(self._client._session)
            async with gate.task():
                validate(manifest)
                snapshot = await self._read(manifest)
                _no_ambiguous_service_accounts(manifest, snapshot)
                resolved = Resolved()
                steps = _compute(manifest, snapshot, resolved)
                _needs_password(manifest, steps)
                return await self._execute(steps, resolved)

    async def _read(self, manifest: ManagementManifest) -> Snapshot:
        """Read the tenant state a plan is computed against."""
        c = self._client
        snapshot = Snapshot()
        if _has_core_specs(manifest):
            snapshot = Snapshot(
                resources=await c.resources.list_all(PLAN_PAGE),
                permissions=await c.permissions.list_all(PLAN_PAGE),
                roles=await c.roles.list_all(PLAN_PAGE),
                groups=await c.groups.list_all(PLAN_PAGE),
                users=await c.users.list_all(PLAN_PAGE),
                service_accounts=await c.service_accounts.list_all(PLAN_PAGE),
            )
        for resource_id in _wanted_scope_resources(manifest, snapshot):
            snapshot.scopes[resource_id] = await c.scopes.list(resource_id)
        for role_id in _wanted_role_ids(manifest, snapshot):
            snapshot.role_grants[role_id] = _held_grants(await c.roles.list_permissions(role_id))
            snapshot.role_user_bindings[role_id] = await c.roles.list_users(role_id)
            snapshot.role_group_bindings[role_id] = await c.roles.list_groups(role_id)
            snapshot.role_service_account_bindings[role_id] = await c.roles.list_service_accounts(
                role_id
            )
        for group_id in _wanted_group_ids(manifest, snapshot):
            snapshot.group_members[group_id] = [
                u.id for u in await c.groups.list_members_all(group_id, PLAN_PAGE)
            ]
        network = manifest.network
        if network is not None:
            if network.policy is not None:
                snapshot.network_policy = await c.network.get_policy()
            if network.segments:
                snapshot.network_segments = await c.network.list_segments_all(None, PLAN_PAGE)
            if network.profiles:
                snapshot.network_profiles = await c.network.list_profiles_all(PLAN_PAGE)
        return snapshot

    async def _execute(
        self, steps: list[tuple[PlannedAction, Step]], resolved: Resolved
    ) -> ApplyReport:
        """Run every step in order, stopping at the first failure (§27.6 rule 7)."""
        applied: list[AppliedStep] = []
        stopped = False
        for action, step in steps:
            if stopped:
                applied.append(AppliedStep(action, StepOutcome("not-attempted")))
                continue
            if step.kind == "noop":
                applied.append(AppliedStep(action, StepOutcome("unchanged")))
                continue
            try:
                secret = await self._run(step, resolved)
            except Exception as err:  # noqa: BLE001 — reported, not swallowed.
                applied.append(AppliedStep(action, _failed_outcome(err, step)))
                stopped = True
                continue
            applied.append(
                AppliedStep(action, StepOutcome(_status_of(step), client_secret=secret))  # type: ignore[arg-type]
            )
        return ApplyReport(tuple(applied))

    async def _run(self, step: Step, r: Resolved) -> SecretStr | None:
        """Carry out one step, recording any id it mints. Returns the
        one-time ``client_secret`` for a ``create-service-account`` step,
        ``None`` for every other kind (§27.5 rule 5)."""
        c = self._client
        p = step.payload
        if step.kind == "create-resource":
            parent = r.resources.get(p["parent"]) if p["parent"] else None
            created = await c.resources.create(_create_resource_request(p, parent))
            r.resources[step.key] = created.id
        elif step.kind == "update-resource":
            await c.resources.update(r.resources[step.key], models.UpdateResourceRequest(**p))
        elif step.kind == "create-scope":
            created_scope = await c.scopes.create(
                r.resources[p["resource"]],
                models.CreateScopeRequest(name=p["name"], description=p["description"]),
            )
            r.scopes[step.key] = created_scope.id
        elif step.kind == "create-permission":
            created_permission = await c.permissions.create(
                models.CreatePermissionRequest(action=p["action"], description=p["description"])
            )
            r.permissions[step.key] = created_permission.id
        elif step.kind == "update-permission":
            await c.permissions.update(
                r.permissions[step.key],
                models.UpdatePermissionRequest(description=p["description"]),
            )
        elif step.kind == "create-role":
            created_role = await c.roles.create(
                models.CreateRoleRequest(
                    name=p["name"], description=p["description"], is_global=p["is_global"]
                )
            )
            r.roles[step.key] = created_role.id
        elif step.kind == "update-role":
            await c.roles.update(
                r.roles[step.key],
                models.UpdateRole(description=p["description"], is_global=p["is_global"]),
            )
        elif step.kind == "grant-permission":
            await c.roles.grant_permission(r.roles[p["role"]], _grant_request(p, r))
        elif step.kind == "regrant-permission":
            await self._regrant(p, r)
        elif step.kind == "create-group":
            created_group = await c.groups.create(
                models.CreateGroupRequest(name=p["name"], description=p["description"])
            )
            r.groups[step.key] = created_group.id
        elif step.kind == "update-group":
            await c.groups.update(
                r.groups[step.key], models.UpdateGroup(description=p["description"])
            )
        elif step.kind == "create-user":
            created_user = await c.users.create(
                models.CreateUserRequest(
                    username=p["username"], email=p["email"], password=p["password"]
                )
            )
            r.users[step.key] = created_user.id
        elif step.kind == "update-user":
            await c.users.update(r.users[step.key], models.UpdateUserRequest(email=p["email"]))
        elif step.kind == "create-service-account":
            created_sa = await c.service_accounts.create(
                models.CreateServiceAccountRequest(name=p["name"], description=p["description"])
            )
            r.service_accounts[step.key] = created_sa.id
            return created_sa.client_secret
        elif step.kind == "update-service-account":
            await c.service_accounts.update(
                r.service_accounts[step.key],
                models.UpdateServiceAccount(description=p["description"]),
            )
        elif step.kind == "remove-role-from-group":
            await _unassigned_async(
                c.roles.unassign_from_group,
                r.roles[p["role"]],
                r.groups[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "remove-role-from-user":
            await _unassigned_async(
                c.roles.unassign_from_user,
                r.roles[p["role"]],
                r.users[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "remove-role-from-service_account":
            await _unassigned_async(
                c.roles.unassign_from_service_account,
                r.roles[p["role"]],
                r.service_accounts[p["subject"]],
                p["resource_id"],
            )
        elif step.kind == "assign-role-to-group":
            await c.roles.assign_to_group(
                r.roles[p["role"]],
                models.AssignRoleToGroupRequest(
                    **_assign_kwargs(
                        "group_id",
                        r.groups[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "assign-role-to-user":
            await c.roles.assign_to_user(
                r.roles[p["role"]],
                models.AssignRoleToUserRequest(
                    **_assign_kwargs(
                        "user_id",
                        r.users[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "assign-role-to-service_account":
            await c.roles.assign_to_service_account(
                r.roles[p["role"]],
                models.AssignRoleToServiceAccountRequest(
                    **_assign_kwargs(
                        "service_account_id",
                        r.service_accounts[p["subject"]],
                        _resource_step_id(r, p["resource"]),
                        _inherit_wire(p["inherit"]),
                        p["tenant_scope"],
                    )
                ),
            )
        elif step.kind == "rebind-role":
            await self._rebind_role(p, r)
        elif step.kind == "add-group-member":
            await c.groups.add_member(
                r.groups[p["group"]], models.AddMemberRequest(user_id=r.users[p["user"]])
            )
        elif step.kind == "replace-network-policy":
            await c.network.replace_policy(
                models.ReplaceNetworkPolicyRequest(
                    session_timeout_max_secs=p["session_timeout_max_secs"], version=p["version"]
                )
            )
        elif step.kind == "create-network-segment":
            segment = await c.network.create_segment(models.CreateNetworkSegmentRequest(**p))
            r.network_segments[step.key] = segment.id
            r.network_segment_versions[step.key] = segment.version
        elif step.kind == "replace-network-segment":
            replaced = await c.network.replace_segment(
                r.network_segments[step.key], models.ReplaceNetworkSegmentRequest(**p)
            )
            r.network_segment_versions[step.key] = replaced.version
        elif step.kind == "create-network-profile":
            await c.network.create_profile(
                models.CreateNetworkReplyProfileRequest(
                    profile=models.NetworkReplyProfileInput(**p["profile"]),
                    segment_id=r.network_segments[step.key],
                    segment_version=r.network_segment_versions[step.key],
                )
            )
        elif step.kind == "replace-network-profile":
            await c.network.replace_profile(
                r.network_segments[step.key],
                models.ReplaceNetworkReplyProfileRequest(
                    profile=models.NetworkReplyProfileInput(**p["profile"]),
                    segment_version=r.network_segment_versions[step.key],
                    version=p["version"],
                ),
            )
        else:  # pragma: no cover - every kind _compute emits is handled above.
            raise AssertionError(f"unknown manifest step {step.kind!r}")
        return None

    async def _regrant(self, p: dict[str, Any], r: Resolved) -> None:
        """Async twin of :meth:`ManifestApi._regrant`. Once the revoke has been sent, the
        grant is attempted where cancelling the caller does not reach (§27.6.1 item 5)."""
        c = self._client
        role_id, permission_id = r.roles[p["role"]], r.permissions[p["permission"]]
        request = _grant_request(p, r)
        limit = c._session.deadline
        revoke, cancelled = await _uncancelled(
            lambda: _unassigned_async(c.roles.revoke_permission, role_id, permission_id), limit
        )
        if cancelled is None:
            revoke.result()  # a refused revoke ends the step with the old grant in place
        elif _refused(_failure(revoke)):
            raise cancelled

        async def grant() -> None:
            """Grant the new shape."""
            await c.roles.grant_permission(role_id, request)

        if cancelled is None:
            try:
                await grant()
            except asyncio.CancelledError as err:
                granted, _ = await _restore_uncancelled(grant, limit)
                if granted is not None and not isinstance(granted, ConflictError):
                    _log_grant_lost(c, role_id, permission_id)
                raise err
            except Exception as err:  # noqa: BLE001 — reported, not swallowed.
                raise _GrantLost(err) from err
        else:
            granted, _ = await _restore_uncancelled(grant, limit)
            if granted is not None and not isinstance(granted, ConflictError):
                _log_grant_lost(c, role_id, permission_id)
            raise cancelled

    async def _rebind_role(self, p: dict[str, Any], r: Resolved) -> None:
        """Async twin of :meth:`ManifestApi._rebind_role`.

        Cancelling the caller does not leave the subject without the role (CONTRACT
        §27.6.1, contract 1.76). The unassign is waited for, and the previous binding is
        restored unless the answer says that nothing was removed; a cancelled assign is
        followed by the restore. ``CancelledError`` is raised afterwards. Such a caller
        gets no report, so a pair that ends without the binding is logged.

        Closing the client, signing out or signing in as somebody else ends the pair: what
        is left of it is refused locally. Await ``apply`` before doing one of these."""
        c = self._client
        role_id = r.roles[p["role"]]
        new_resource_id = _resource_step_id(r, p["resource"])
        previous_resource_id = p["previous_resource_id"]
        tenant_scope = p["tenant_scope"]

        # One shape for the three subject kinds; each request type matches its own call.
        unassign: Any
        assign_call: Any
        request: Any
        if p["subject_kind"] == "group":
            subject_id, id_field = r.groups[p["subject"]], "group_id"
            unassign, assign_call = c.roles.unassign_from_group, c.roles.assign_to_group
            request = models.AssignRoleToGroupRequest
        elif p["subject_kind"] == "user":
            subject_id, id_field = r.users[p["subject"]], "user_id"
            unassign, assign_call = c.roles.unassign_from_user, c.roles.assign_to_user
            request = models.AssignRoleToUserRequest
        else:
            subject_id, id_field = r.service_accounts[p["subject"]], "service_account_id"
            unassign = c.roles.unassign_from_service_account
            assign_call = c.roles.assign_to_service_account
            request = models.AssignRoleToServiceAccountRequest

        async def assign(resource_id: str | None, inherit: bool) -> None:
            """Assign the role on one scope, with the carried ``tenant_scope``."""
            kwargs = _assign_kwargs(
                id_field, subject_id, resource_id, _inherit_wire(inherit), tenant_scope
            )
            await assign_call(role_id, request(**kwargs))

        async def restore() -> None:
            """Assign the previous binding again."""
            await assign(previous_resource_id, p["previous_inherit"])

        limit = c._session.deadline

        def lost() -> None:
            """Log a pair that ended without the binding; ids only."""
            c._logger.error(
                "axiam_sdk: apply was cancelled and a role rebind ended without the binding, "
                "or not knowing: role=%s %s=%s resource=%s",
                role_id,
                id_field,
                subject_id,
                previous_resource_id,
            )

        async def put_back(removed: bool) -> None:
            """Restore for a cancelled caller. After a known removal a ``409`` says the binding
            is there. With the unassign's outcome unknown it says only that it was there at
            that moment: the removal may still follow."""
            err, _ = await _restore_uncancelled(restore, limit)
            if err is not None and not (removed and isinstance(err, ConflictError)):
                lost()

        removal, cancelled = await _uncancelled(
            lambda: _unassigned_async(unassign, role_id, subject_id, previous_resource_id), limit
        )
        if cancelled is not None:
            err = _failure(removal)
            if err is None and not removal.result():
                lost()  # AXIAM's 404: it was gone already, and nothing is restored
            elif not _refused(err):
                await put_back(removed=err is None)
            raise cancelled
        held = removal.result()
        try:
            await assign(new_resource_id, p["inherit"])
        except asyncio.CancelledError:
            if held:
                await put_back(removed=True)
            else:
                lost()
            raise
        except Exception as err:  # noqa: BLE001 — reported below, not swallowed.
            if not held:  # this run removed nothing: nothing to restore
                _note_nothing_held(err)
                raise
            restore_err, cancelled = await _restore_uncancelled(restore, limit)
            if cancelled is not None:
                if restore_err is not None and not isinstance(restore_err, ConflictError):
                    lost()
                raise cancelled from err
            restored = restore_err is None
            restored_word = (
                "restored" if restored else "NOT restored — the subject now holds no such role"
            )
            raise _RebindFailed(
                f"rebinding role failed: {err}; the previous binding was {restored_word}",
                restore_succeeded=restored,
                restore_error=None if restored else str(restore_err),
            ) from err
