"""The one request path every §27 management operation goes through.

§27.8 is explicit that the generated layer MUST sit on the SDK's existing
request path and MUST NOT build its own. That is what this module is: 206
generated operations all funnel into :func:`send_management` (or its async
twin), so they inherit §3 (CSRF), §4 (the cookie jar), §5 (``X-Tenant-ID``),
§6 (TLS), §9 (the single-flight refresh guard), §16 (retry) and §19 (telemetry)
by construction rather than by 202 opportunities to forget one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

import httpx
from pydantic import SecretStr

from axiam_sdk import _send_mark
from axiam_sdk._decode import decode
from axiam_sdk._errors import AuthError, NetworkError, error_from_http_status
from axiam_sdk._retry import retry_async, retry_sync
from axiam_sdk._second_factor import SecondFactorProof, proof_members
from axiam_sdk.management._errors import (
    ConflictError,
    NotFoundError,
    ValidationError,
    parse_field_errors,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from axiam_sdk._async_client import AsyncAxiamClient
    from axiam_sdk._client import AxiamClient

ManagementMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
"""The HTTP verbs this surface uses.

``PATCH`` arrived with ``directory.update`` (contract 1.54), the registry's first
sparse update issued as a ``PATCH`` rather than a ``PUT``. Like every other
write it is never retried (§27.4 rule 8).
"""

__all__ = ["ManagementCall"]


@dataclass(frozen=True)
class ManagementCall:
    """One management call, fully resolved."""

    operation: str
    """``"users.create"`` — the registry's namespace-qualified operation name."""

    method: ManagementMethod
    """The HTTP verb. Only ``GET`` is retry-eligible (§27.4 rule 8)."""

    path_template: str
    """``"/api/v1/users/{user_id}"``, ids **not** substituted — the §19.1 label."""

    path: str
    """The same path with ids substituted, ready to send."""

    query: dict[str, str | None] = field(default_factory=dict)
    """Query parameters; ``None`` values are dropped rather than sent empty."""

    body: Any = None
    """The request body, already converted to its wire shape."""

    raw: bool = False
    """The answer is data for the caller (§27.8 "Raw bodies"): returned as the bytes
    received, unparsed. Such a call is sent once, never retried by §16."""

    secret_url: bool = False
    """The URL holds a single-use token: sent once, and no error keeps the request."""

    session_epoch: int | None = None
    """The credential epoch of the session an id in :attr:`path` was taken from, ``None`` when
    none was (§27.4 rule 3). The request is sent only under that session."""

    anonymous: bool = False
    """Needs no session (§27.4 rule 1; the registry's ``authenticated: false``)."""

    def params(self) -> dict[str, str]:
        """The query parameters actually sent, with the unset ones dropped."""
        return {k: v for k, v in self.query.items() if v is not None}


#: The body members that make a request one that is never sent twice.
_PROOF_MEMBERS = frozenset({"current_password", "step_up_token", "factor_proof"})


def step_up_body(
    current_password: SecretStr | str | None,
    step_up_token: SecretStr | str | None = None,
    factor_proof: SecondFactorProof | None = None,
) -> dict[str, Any] | None:
    """The nullable ``StepUpRequest`` body of §5.2 rule 4 / §27.16 (d).

    ``None`` -- no body at all, so no ``Content-Type`` either -- when no proof
    is given: the server then applies its own rule for the caller. Secrets are
    unwrapped here, at the point they are handed to the transport.
    """
    return proof_members(current_password, step_up_token, factor_proof) or None


def _carries_proof(call: ManagementCall) -> bool:
    """Whether the call's body carries a password or single-use proof (§5.2 rule 4).

    Such a request is not re-sent by the §9 guard after a ``401``: the ``401``
    may be the server refusing the password, which counts toward the account's
    lockout, and sending it a second time would double that count.
    """
    return isinstance(call.body, dict) and not _PROOF_MEMBERS.isdisjoint(call.body)


def _require_session(client: Any, call: ManagementCall) -> bool:
    """Refuse a management call with no session (§27.4 rule 1), unless it needs none.

    Letting the request go out trades a clear local error for a 401 that then
    enters the §9 refresh guard and fails there, two indirections from the
    actual mistake.

    A held device credential satisfies this precondition too (CONTRACT.md
    §27.4 rule 1 / §6.1 rule 6, CONTRACT 1.52 N4.7): §27.4 rule 1's session
    check accepts a bearer credential, so a client that called
    ``authenticate_device()`` and never held a cookie session at all must
    not be refused client-side for lacking one.

    Returns:
        Whether to send the request without any session credential.

    Raises:
        AuthError: when neither an ``axiam_access`` cookie nor an adopted
            device credential is present.
    """
    from axiam_sdk._client import ACCESS_COOKIE

    if client._session.cookie_value(ACCESS_COOKIE):
        return False
    if client._session.bearer_token is not None:
        return False
    if call.anonymous:
        return True
    raise AuthError(
        f"{call.operation}: no active session — call login() before using the management API"
    )


def _operation_epoch(client: Any, call: ManagementCall) -> int:
    """The session this request belongs to. An operation of several requests stops here, before
    the next one, once the session has changed (§9 rule 10)."""
    session = client._session
    if call.session_epoch is not None:
        session.require_current(call.session_epoch)
    epoch = _send_mark.operation_epoch(session, session.credential_epoch)
    session.require_current(epoch)
    return epoch if call.session_epoch is None else call.session_epoch


def send_management(client: AxiamClient, call: ManagementCall) -> Any:
    """Issue a management request synchronously and return its parsed body.

    Only ``GET`` is routed through the §16 retry runner (§27.4 rule 8). No write
    here is retriable, not even the ones that look idempotent — generating a
    certificate twice mints two, and rotating a secret twice invalidates the one
    the caller already stored.
    """
    # §18.1 rule 4: use-after-close is an error, never a silent reconnect.
    client._ensure_open()
    anonymous = _require_session(client, call)

    epoch = _operation_epoch(client, call)

    def attempt(n: int) -> Any:
        """One §16 attempt, with its §19 request pair."""
        client._session.require_same_session(epoch, n)
        request = client._session.sync_client.build_request(
            call.method, call.path, params=call.params(), json=call.body
        )
        request.extensions[_send_mark.EPOCH_EXTENSION] = epoch
        if call.session_epoch is not None:
            request.extensions.update(_send_mark.pinned_to(call.session_epoch))
        if anonymous:
            request.headers["Cookie"] = ""  # withholds the cookies, and CSRF with them
            request.extensions[_send_mark.DETACHED_EXTENSION] = True
        with client._telemetry.request(call.operation, call.method, call.path_template, n) as span:
            response = client._rest_send_sync(request)
            # CONTRACT.md §6.1 rule 5 / CONTRACT 1.52 N4.5: a device
            # credential is never refreshed. Leaving `response` as the
            # server's own 401 when one is held means `_raise_for_status`
            # below raises with the SERVER's message, never the refresh
            # guard's "no access token to refresh".
            if (
                response.status_code == httpx.codes.UNAUTHORIZED
                and client._session.bearer_token is None
                and not anonymous
                and not _carries_proof(call)
            ):
                response = client._retry_after_refresh_sync(request)
            span.status = response.status_code
            _raise_for_status(call, response)
            _drop_ended_token(client, call)
            span.outcome = "success"
            return response.content if call.raw else _parsed(call.operation, response)

    if call.raw or call.secret_url:
        try:
            return attempt(1)
        except httpx.HTTPError:
            pass
        raise _broken(call)
    if call.method != "GET":
        return attempt(1)
    return retry_sync(
        attempt,
        operation=call.operation,
        enabled=client._retry_enabled,
        telemetry=client._telemetry,
    )


async def send_management_async(client: AsyncAxiamClient, call: ManagementCall) -> Any:
    """Async twin of :func:`send_management`, with identical semantics."""
    client._ensure_open()
    anonymous = _require_session(client, call)

    epoch = _operation_epoch(client, call)

    async def attempt(n: int) -> Any:
        """One §16 attempt, with its §19 request pair."""
        client._session.require_same_session(epoch, n)
        request = client._session.async_client.build_request(
            call.method, call.path, params=call.params(), json=call.body
        )
        request.extensions[_send_mark.EPOCH_EXTENSION] = epoch
        if call.session_epoch is not None:
            request.extensions.update(_send_mark.pinned_to(call.session_epoch))
        if anonymous:
            request.headers["Cookie"] = ""  # withholds the cookies, and CSRF with them
            request.extensions[_send_mark.DETACHED_EXTENSION] = True
        with client._telemetry.request(call.operation, call.method, call.path_template, n) as span:
            response = await client._rest_send_async(request)
            # CONTRACT.md §6.1 rule 5 / CONTRACT 1.52 N4.5: a device
            # credential is never refreshed. Leaving `response` as the
            # server's own 401 when one is held means `_raise_for_status`
            # below raises with the SERVER's message, never the refresh
            # guard's "no access token to refresh".
            if (
                response.status_code == httpx.codes.UNAUTHORIZED
                and client._session.bearer_token is None
                and not anonymous
                and not _carries_proof(call)
            ):
                response = await client._retry_after_refresh_async(request)
            span.status = response.status_code
            _raise_for_status(call, response)
            _drop_ended_token(client, call)
            span.outcome = "success"
            return response.content if call.raw else _parsed(call.operation, response)

    if call.raw or call.secret_url:
        try:
            return await attempt(1)
        except httpx.HTTPError:
            pass
        raise _broken(call)
    if call.method != "GET":
        return await attempt(1)
    return await retry_async(
        attempt,
        operation=call.operation,
        enabled=client._retry_enabled,
        telemetry=client._telemetry,
    )


def _drop_ended_token(client: AxiamClient | AsyncAxiamClient, call: ManagementCall) -> None:
    """CONTRACT.md §12.1 (contract 1.76): a rotation of a service account's secret ends every
    access token of the account, so the one this client holds for it is dropped."""
    if call.operation == "service_accounts.rotate_secret":
        client._drop_token_of(call.path.split("/")[-2])


def _broken(call: ManagementCall) -> NetworkError:
    """The error of a raw-body call whose transfer failed (§27.8): no cause, which would
    hold the request, and nothing of what arrived."""
    return NetworkError(f"{call.operation}: the request or the transfer of the answer failed")


def _parsed(operation: str, response: httpx.Response) -> Any:
    """The response body, or ``None`` for the 204s this surface returns."""
    if response.status_code == httpx.codes.NO_CONTENT or not response.content:
        return None
    return decode(operation, httpx.Response.json, response)


def _raise_for_status(call: ManagementCall, response: httpx.Response) -> None:
    """Map a failed management response onto the §2 taxonomy.

    Delegates to the shared :func:`~axiam_sdk._errors.error_from_http_status`
    for everything §27 does not classify, so the two mappers cannot drift: this
    function's whole job is the three statuses §27.4 rule 7 names, and 404 is
    the one §2 genuinely lacks.

    Raises:
        NotFoundError: on 404.
        ConflictError: on 409.
        ValidationError: on 400 or 422.
        Exception: whatever the §2 mapper returns for every other failure.
    """
    status = response.status_code
    if 200 <= status < 300:
        return

    detail = _describe(response)
    if status == httpx.codes.NOT_FOUND:
        raise NotFoundError(
            call.operation,
            f"{call.operation}: not found (or not visible to this tenant){detail}",
            _error_code(_body(response)),
        )
    if status == httpx.codes.CONFLICT:
        raise ConflictError(
            call.operation,
            f"{call.operation}: conflict{detail}",
            _reason_code(_body(response)),
        )
    if status in (httpx.codes.BAD_REQUEST, httpx.codes.UNPROCESSABLE_ENTITY):
        raise ValidationError(
            call.operation,
            status,
            f"{call.operation}: request rejected{detail}",
            parse_field_errors(_body(response)),
        )
    raise error_from_http_status(status, f"{call.operation}{detail}", response=response)


def _error_code(body: Any) -> str | None:
    """The ``error`` member of an error body, or ``None``."""
    if isinstance(body, dict):
        code = body.get("error")
        if isinstance(code, str) and code:
            return code
    return None


def _reason_code(body: Any) -> str | None:
    """The ``reason_code`` of a ``409`` body (§36.4), verbatim, or ``None`` when
    the body has none or it is not a string. Never derived from ``message``."""
    if isinstance(body, dict):
        code = body.get("reason_code")
        if isinstance(code, str) and code:
            return code
    return None


def _body(response: httpx.Response) -> Any:
    """The parsed error body, or ``None`` when it is absent or not JSON."""
    try:
        return response.json()
    except ValueError:
        return None


def _describe(response: httpx.Response) -> str:
    """A short suffix naming the server's complaint, where it made one."""
    body = _body(response)
    if isinstance(body, dict):
        message = body.get("message") or body.get("error")
        if isinstance(message, str) and message:
            return f": {message}"
    text = response.text
    if body is None and text:
        return f": {text[:200]}"
    return ""
