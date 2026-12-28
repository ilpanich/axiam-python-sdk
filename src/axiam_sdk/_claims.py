"""Identity members read from verified access-token claims (CONTRACT.md §10, §11.2).

Shared by the FastAPI dependency and the Django middleware, which stay mutually independent
optional extras and so import this neutral module rather than each other.

Contract 1.68 (N15, D-1): the identity's ``roles`` are the token's ``roles`` claim and nothing
else. The ``scope`` claim names what the *client* asked for, not what the user holds, so it is
never mapped onto roles; the granted scopes are a separate member (``scopes``) that
``require_scope`` checks.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Mapping
from typing import Any

from axiam_sdk._models import RptPermission
from axiam_sdk._time_claims import is_numeric_date

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def roles_from_claims(claims: Mapping[str, Any]) -> list[str] | None:
    """The ``roles`` claim as a list of role names, or ``None`` when the claim is absent, ``null``
    or is not a JSON array of strings (§11.2 rule 11 (b)): every ``require_role`` then fails
    closed. An empty array ``[]`` is returned as ``[]`` — "the scope was granted and the user
    holds no role" — and callers keep it distinguishable from ``None`` (``roles_claim_present``)."""
    value = claims.get("roles")
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def scopes_from_claims(claims: Mapping[str, Any]) -> list[str]:
    """The ``scope`` claim split on single spaces (RFC 6749 §3.3); empty when it is absent,
    ``null`` or not a string (§11.2 rule 11 (d))."""
    value = claims.get("scope")
    if isinstance(value, str):
        return [scope for scope in value.split(" ") if scope]
    return []


def parse_rpt_permissions(value: object) -> tuple[RptPermission, ...] | None:
    """A ``permissions`` claim as RPT entries, or ``None`` when it is not well-formed (§10.1 rule
    14 item 3): an array of objects with a UUID string ``resource_id``, an array of strings
    ``resource_scopes`` and a numeric ``exp``
    (``5.0``, ``1e10`` and fractions included; whole seconds are rounded down). ``[]`` is
    well-formed and grants nothing."""
    if not isinstance(value, list):
        return None
    entries: list[RptPermission] = []
    for item in value:
        if not isinstance(item, dict):
            return None
        resource_id = item.get("resource_id")
        scopes = item.get("resource_scopes")
        exp = item.get("exp")
        if not (
            isinstance(resource_id, str)
            and _UUID_RE.fullmatch(resource_id)
            and isinstance(scopes, list)
            and all(isinstance(scope, str) for scope in scopes)
            and is_numeric_date(exp)
        ):
            return None
        entries.append(
            RptPermission(resource_id=resource_id, resource_scopes=scopes, exp=math.floor(exp))
        )
    return tuple(entries)


def rpt_permissions_from_claims(
    claims: Mapping[str, Any], *, now: float, leeway: float
) -> tuple[RptPermission, ...] | None:
    """The identity's permission list for verified ``claims``: ``None`` for an ordinary token,
    and for an RPT its entries that have not expired (§10.1 rule 14 item 4), possibly none."""
    if "permissions" not in claims:
        return None
    entries = parse_rpt_permissions(claims["permissions"]) or ()
    return tuple(entry for entry in entries if entry.exp + leeway > now)


def rpt_covers(permissions: tuple[RptPermission, ...], action: str, resource_id: str) -> bool:
    """Whether an RPT's entries name ``action`` on ``resource_id`` (§11.2 rule 12), the resource
    compared as a UUID value rather than as text."""
    wanted = uuid.UUID(resource_id)
    return any(
        action in entry.resource_scopes and uuid.UUID(entry.resource_id) == wanted
        for entry in permissions
    )
