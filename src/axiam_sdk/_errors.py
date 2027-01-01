"""Exception taxonomy + redact-before-wrap error mapping (D-08, CR-04 carry-forward).

Central status -> error mapper (CONTRACT.md §2). This is the single source of
truth for both the REST and gRPC transports so the two cannot drift on the
error taxonomy — mirrors ``the Go SDK's errors.go`` and
``the TypeScript SDK's src/core/errorMapper.ts``.

CRITICAL invariant (CR-04 carry-forward): ``NetworkError`` MUST redact
``Set-Cookie``/``Authorization``/``Cookie`` from any wrapped ``httpx``
request/response BEFORE it is ever stored as a cause. ``error_from_http_status``
is the SOLE constructor path that accepts an ``httpx.Response`` — it always
derives the wrapped cause from a sanitized copy of the response via
``_sanitize_response``, never from the raw response. Any caller-supplied
cause is ignored whenever a response is present, so a caller cannot smuggle
raw response data into the exception chain by pre-building a cause from an
unredacted response before calling this constructor. Never construct
``NetworkError`` directly from ``response.headers`` anywhere else.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, TypeVar

from pydantic import SecretStr

if TYPE_CHECKING:
    import httpx


_Refusal = TypeVar("_Refusal", "AuthError", "AuthzError")


class AuthError(Exception):
    """Authentication failure: wrong credentials, expired session, MFA
    failure, or a 401 on refresh (CONTRACT.md §2)."""

    def __init__(self, message: str, reason: str | None = None) -> None:
        """Build the exception with ``message`` describing the failure
        (CONTRACT.md §2 construction rule); the exception's own ``str()``
        prefixes it with ``"authentication failed: "``.

        ``reason`` is an optional stable, machine-readable code (CONTRACT.md
        §12.3 rule 3 / §12.4) — populated by the OIDC ID-token validation
        checklist with one of the contract-fixed reason codes
        (``invalid_alg``, ``unknown_kid``, ``invalid_signature``,
        ``invalid_issuer``, ``invalid_audience``, ``token_expired``,
        ``nonce_mismatch``, ``id_token_missing``); ``None`` for every other ``AuthError``. It is a
        code, never free text, so callers can branch on it without parsing
        ``message``.
        """
        super().__init__(f"authentication failed: {message}")
        self.message = message
        self.reason = reason
        #: The body's ``error``, ``reason_code`` and ``message`` members of a
        #: refused REST call, when it carried them (contract 1.75). Branch on
        #: ``reason_code``; ``server_message`` is for a person.
        self.error: str | None = None
        self.reason_code: str | None = None
        self.server_message: str | None = None


class OAuthProtocolError(AuthError):
    """An RFC 6749 protocol error returned by an ``/oauth2/*`` endpoint as an
    ``OAuth2ErrorResponse`` body (CONTRACT.md §2 sub-type table, §12.3 rule 3,
    port-brief-addendum item 17).

    A **sub-type of** :class:`AuthError`, not a fourth peer error type:
    existing ``except AuthError:`` blocks keep matching it unchanged — that
    backward compatibility is precisely what makes contract 1.4 "non-breaking,
    additive". Raised for a ``400`` from ``POST /oauth2/token`` (e.g.
    ``invalid_grant``) and for a ``401`` from ``POST /oauth2/introspect`` /
    ``POST /oauth2/revoke`` (client authentication failed) — neither of which
    may collapse into the generic §2 ``400 -> NetworkError`` / ``401 ->
    AuthError`` rows.

    ``str(exc)`` is always exactly ``"<error>: <error_description>"``, built
    from the two ``OAuth2ErrorResponse`` wire fields, which are also exposed
    individually as :attr:`error`/:attr:`error_description`. This
    deliberately bypasses :class:`AuthError`'s own ``"authentication failed:
    "`` message-prefixing convention: §12.3 rule 3 fixes this class's message
    to exactly ``"<error>: <error_description>"``, so ``Exception.__init__``
    is called directly rather than via ``AuthError.__init__``.
    """

    def __init__(self, error: str, error_description: str) -> None:
        """Build the exception from the two ``OAuth2ErrorResponse`` wire
        fields (CONTRACT.md §12.3 rule 3); ``error``/``error_description``
        are exposed as public attributes, and ``str(self)`` is exactly
        ``"<error>: <error_description>"``."""
        message = f"{error}: {error_description}"
        Exception.__init__(self, message)
        self.message = message
        self.reason = None
        self.error = error
        self.error_description = error_description
        #: The members every :class:`AuthError` has; an OAuth 2.0 error body
        #: carries neither, so both are ``None``.
        self.reason_code: str | None = None
        self.server_message: str | None = None
        #: The ``Retry-After`` of a ``429`` answer in milliseconds, when it
        #: carried one (set by :func:`error_from_oauth2_response`); ``None``
        #: otherwise. The device polling loop waits it out (§14.2 rule 9).
        self.retry_after_ms: float | None = None


class AuthzError(Exception):
    """Authorization failure: the caller is authenticated but lacks
    permission for the requested operation (CONTRACT.md §2). ``action``/
    ``resource_id`` are optional and populated when known from the response
    body."""

    def __init__(
        self,
        message: str,
        action: str | None = None,
        resource_id: str | None = None,
    ) -> None:
        """Build the exception with ``message`` plus the optional denied
        ``action``/``resource_id`` known from the response body
        (CONTRACT.md §2 construction rule); the exception's own ``str()``
        prefixes ``message`` with ``"authorization denied: "``."""
        super().__init__(f"authorization denied: {message}")
        self.message = message
        self.action = action
        self.resource_id = resource_id
        #: The body's ``error``, ``reason_code`` and ``message`` members of a
        #: refused REST call, when it carried them (contract 1.75). Branch on
        #: ``reason_code``; ``server_message`` is for a person.
        self.error: str | None = None
        self.reason_code: str | None = None
        self.server_message: str | None = None
        #: The link offer of a ``409`` from a sign-in through a provider
        #: (CONTRACT.md §38.3), for ``get_provider_link_offer``. ``None``
        #: everywhere else.
        self.link_offer: SecretStr | None = None


class SecondFactorRequired(AuthzError):
    """A change on the caller's own account needs a proof of a second factor (contract 1.77):
    ``403`` with ``error`` ``step_up_required`` and ``reason_code`` ``second_factor``.

    The client stays signed in and nothing was spent: ask the person and repeat the operation
    with ``factor_proof`` and the first proof (password or ``step_up_token``).
    """


class NetworkError(Exception):
    """Transport-level failure: connection refused, timeout, TLS error, DNS
    failure, or a server-side 5xx (CONTRACT.md §2).

    ``cause`` is set as ``__cause__`` for standard Python exception chaining
    (``raise ... from cause`` semantics). It MUST only ever be populated via
    ``error_from_http_status``/``error_from_grpc_status``, which redact
    sensitive headers from any wrapped ``httpx.Response`` BEFORE constructing
    this error (D-08, CR-04 carry-forward) — never construct this class
    directly from an unredacted response.
    """

    def __init__(self, message: str, cause: BaseException | None = None) -> None:
        """Build the exception with ``message`` and an optional already-
        redacted ``cause`` (CONTRACT.md §2 construction rule); the
        exception's own ``str()`` prefixes ``message`` with ``"network
        error: "``. See the class docstring for the redact-before-wrap
        invariant governing ``cause``."""
        super().__init__(f"network error: {message}")
        self.message = message
        self.__cause__ = cause
        #: The ``Retry-After`` of a ``408``/``429``/``5xx`` answer in milliseconds,
        #: when it carried one (set by :func:`error_from_http_status`); the §16
        #: runner honours it as a floor (§16.1). ``None`` otherwise.
        self.retry_after_ms: float | None = None
        #: The HTTP status of the answer; ``0`` when there was none.
        self._status = 0


# X-3: response headers use an ALLOWLIST, not a denylist. Only these known-safe,
# non-secret headers may survive into a NetworkError's wrapped cause (D-08, CR-04
# carry-forward); everything else is redacted. A denylist of known-sensitive
# names (set-cookie/authorization/cookie) let a custom sensitive header such as
# ``X-Auth-Token`` slip through simply because it was not on the list. Keep this
# allowlist small and limited to diagnostic, non-credential headers:
#   - content-type / content-length: response shape, no secrets
#   - date / server: standard non-secret transport metadata
#   - x-request-id: trace correlation id (non-secret), aids debugging
_SAFE_RESPONSE_HEADERS = {
    "content-type",
    "content-length",
    "date",
    "server",
    "x-request-id",
}


def _sanitize_response(response: httpx.Response) -> str:
    """Redact all non-allowlisted headers BEFORE building any string
    representation that could end up in a NetworkError's cause (D-08, CR-04
    carry-forward, X-3).

    Never pass the raw ``httpx.Response`` (or its unredacted headers) into an
    exception. Only headers on :data:`_SAFE_RESPONSE_HEADERS` are kept — a
    non-sensitive header (e.g. ``x-request-id``) is preserved so the redaction
    can be proven selective, not blanket, in tests, while any header not on the
    allowlist (including custom credential headers like ``X-Auth-Token``) is
    dropped.
    """
    safe_headers = {
        k: v for k, v in response.headers.items() if k.lower() in _SAFE_RESPONSE_HEADERS
    }
    return f"http status {response.status_code}, headers: {safe_headers}"


_REDACTED = "[REDACTED]"

# Token/cookie-shaped substrings that must never survive into a gRPC-derived
# exception message (WR-01). The gRPC path has no structured headers to strip
# like the REST path's Set-Cookie/Authorization; ``status.details`` is a
# server-controlled free-text string, so we redact by pattern instead. These
# are hardcoded (non-dynamic) patterns — ReDoS-safe, no catastrophic
# backtracking — mirroring the REST path's redact-before-wrap guarantee so
# both transports uphold the same invariant from one source of truth.
_GRPC_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    # `Bearer <token>` (Authorization-style), case-insensitive scheme.
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
    # `axiam_access=...` / `axiam_refresh=...` cookie material up to a
    # delimiter (whitespace, ';', or ',').
    re.compile(r"(?i)\baxiam_(?:access|refresh)=[^\s;,]+"),
    # Generic `Authorization: ...` / `Set-Cookie: ...` / `Cookie: ...`
    # header-shaped substrings, redacting the value after the colon.
    re.compile(r"(?i)\b(?:Authorization|Set-Cookie|Cookie)\s*:\s*[^\s;,]+"),
)


def _sanitize_grpc_message(message: str) -> str:
    """Redact token/cookie-shaped material from a gRPC status-details string
    BEFORE it is wrapped into an AxiamError (WR-01).

    ``error_from_grpc_status`` takes a caller-supplied ``message`` (both gRPC
    client call sites pass ``call.details()``, a server-controlled free-text
    string). Unlike the REST path — where ``_sanitize_response`` structurally
    strips sensitive headers — gRPC details have no structure, so a misbehaving
    or compromised backend that reflects a token into ``status.details`` would
    otherwise leak it into the exception's ``str()``/``repr()`` and any logs.
    This applies the same redact-before-wrap guarantee via pattern matching so
    both transports cannot drift on the redaction invariant.
    """
    redacted = message
    for pattern in _GRPC_REDACTION_PATTERNS:
        redacted = pattern.sub(_REDACTED, redacted)
    return redacted


def _with_error_body(error: _Refusal, response: httpx.Response | None) -> _Refusal:
    """Copy the body's ``error``, ``reason_code`` and ``message`` onto ``error``. None of
    them goes into ``str()`` or ``repr()``, and no other member is read."""
    if response is not None:
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            code, reason, said = (body.get(k) for k in ("error", "reason_code", "message"))
            error.error = code if isinstance(code, str) else None
            error.reason_code = reason if isinstance(reason, str) else None
            error.server_message = said if isinstance(said, str) else None
    return error


def error_from_http_status(
    status: int,
    message: str,
    response: httpx.Response | None = None,
) -> Exception:
    """Map an HTTP status code to an AxiamError-family exception per
    CONTRACT.md §2's HTTP status table.

    | Status    | Type         |
    |-----------|--------------|
    | 400       | NetworkError |
    | 401       | AuthError    |
    | 403, 409  | AuthzError   |
    | 408, 429  | NetworkError |
    | 5xx       | NetworkError |
    | other     | NetworkError |

    ``message`` is caller-controlled and MUST NOT contain a raw token value.
    When ``response`` is provided, it is the SOLE source of the wrapped
    cause — any caller-supplied cause is intentionally not accepted by this
    signature, closing the redact-before-wrap bypass this taxonomy exists to
    prevent (mirrors ``the Go SDK's errors.go::newNetworkError``'s documented
    invariant).

    On a 403, the server's authorization-denied body
    (``{"error": "authorization_denied", "message": ..., "action": ...,
    "resource_id": ...}``) is parsed from ``response`` to populate the
    returned :class:`AuthzError`'s ``action``/``resource_id`` fields.
    ``action`` is present when the denied action is known; ``resource_id``
    is present only for a resource-scoped denial. Both are ``None`` when
    absent from the body, when ``response`` is not provided, or when the
    body is missing/not JSON/not an object.
    """
    if status == 401:
        return _with_error_body(AuthError(message), response)
    if status in (403, 409):
        action: str | None = None
        resource_id: str | None = None
        # Structured authorization-denied fields
        # (``{"error": "authorization_denied", "action": ..., "resource_id": ...}``)
        # are only emitted by the server on a 403; a 409 (conflict) body has
        # no such shape, so only attempt to parse the body on 403. The body
        # may be absent/non-JSON/non-dict for other 403 causes — fields stay
        # ``None`` in that case rather than raising.
        if status == 403 and response is not None:
            try:
                body = response.json()
            except ValueError:
                body = None
            if isinstance(body, dict):
                action = body.get("action")
                resource_id = body.get("resource_id")
        error = _with_error_body(
            AuthzError(message, action=action, resource_id=resource_id), response
        )
        if (status, error.error, error.reason_code) == (403, "step_up_required", "second_factor"):
            error.__class__ = SecondFactorRequired
        return error

    cause: BaseException | None = None
    if response is not None:
        cause = RuntimeError(_sanitize_response(response))
    network_error = NetworkError(message, cause=cause)
    network_error._status = status
    network_error._status = status
    if response is not None and (status in (408, 429) or status >= 500):
        # §16.1: ``Retry-After`` is honoured as a floor by every §16 retry (C164-37).
        network_error.retry_after_ms = retry_after_ms_of(response)
    return network_error


def _oauth2_error_body(
    response: httpx.Response, *, description_optional: bool = False
) -> dict[str, str] | None:
    """Narrow ``response``'s parsed JSON body to an ``OAuth2ErrorResponse``
    shape (``{"error": str, "error_description": str}``, CONTRACT.md §12.1).

    By default both fields must be present and string-typed — a body carrying
    only one of them is NOT an ``OAuth2ErrorResponse`` and the caller falls
    back to the generic §2 mapping (a generic error beats a fabricated
    ``error_description``), mirroring ``the TypeScript SDK's
    core/errorMapper.ts``'s ``isOAuth2ErrorBody``.

    ``description_optional=True`` is the reading §28.12.3 and §33.4 prescribe
    for the operations they add: "any response whose body is an error object
    with a **non-empty** ``error`` member", at any status — RFC 6749 §5.2 and
    RFC 7591 §3.2.2 make ``error_description`` optional, so an absent one is read
    as ``""``. It is opt-in per call site rather than global so the existing §12
    operations keep the mapping their tests pin (a ``5xx`` whose body carries
    only ``error`` stays a ``NetworkError`` there).
    """
    try:
        body = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    error = body.get("error")
    description = body.get("error_description")
    if isinstance(error, str) and isinstance(description, str):
        return {"error": error, "description": description}
    if description_optional and isinstance(error, str) and error:
        return {"error": error, "description": description if isinstance(description, str) else ""}
    return None


def retry_after_ms_of(response: httpx.Response) -> float | None:
    """The response's ``Retry-After`` in milliseconds (RFC 9110 §10.2.3), or
    ``None`` when absent or unparsable. Both spellings are read: delta-seconds
    and an HTTP-date (relative to now, never negative)."""
    raw = response.headers.get("retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    try:
        seconds = float(raw)
    except ValueError:
        try:
            when = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if seconds != seconds or seconds in (float("inf"), float("-inf")):
        return None
    return max(seconds, 0.0) * 1000.0


def error_from_oauth2_response(
    status: int,
    response: httpx.Response,
    fallback_message: str,
    *,
    description_optional: bool = False,
) -> Exception:
    """Map a ``/oauth2/token``, ``/oauth2/introspect``, or ``/oauth2/revoke``
    response's failure onto the §12.3 rule 3 taxonomy: a ``400``/``401``
    carrying an ``OAuth2ErrorResponse`` body is :class:`OAuthProtocolError`,
    which MUST NOT collapse into the generic §2 ``400 -> NetworkError`` /
    ``401 -> AuthError`` rows (CONTRACT.md §12.1 note 4,
    port-brief-addendum item 4).

    This is a **dedicated** entry point for the three ``/oauth2/*``
    endpoints §12 adds — it does not alter :func:`error_from_http_status`'s
    behavior for any other call site, so the existing §2 mapping used by
    ``login``/``refresh``/``check_access`` etc. is untouched.

    Falls back to :func:`error_from_http_status` (generic §2 mapping) when
    the body is not ``OAuth2ErrorResponse``-shaped, so an unexpected error
    body still produces a sensible ``AuthError``/``NetworkError`` rather than
    a fabricated protocol error. ``description_optional`` is the §28.12.3 /
    §33.4 reading — see :func:`_oauth2_error_body`.
    """
    if 300 <= status <= 399:
        # §12.1 rule 3: no redirect is followed and a 3xx is a NetworkError, whatever
        # its body says (C165-25) -- status first, then body. The generic mapping
        # wraps a sanitised cause; the body is never read.
        return error_from_http_status(status, fallback_message, response=response)
    oauth2_body = _oauth2_error_body(response, description_optional=description_optional)
    if oauth2_body is not None:
        error = OAuthProtocolError(oauth2_body["error"], oauth2_body["description"])
        if status == 429:
            error.retry_after_ms = retry_after_ms_of(response)
        return error
    return error_from_http_status(status, fallback_message, response=response)


def network_error_from_transport(operation: str, exc: BaseException) -> NetworkError:
    """A ``NetworkError`` for a transport failure raised by ``httpx`` (§2:
    "Connection error / DNS / TLS -> NetworkError").

    The ``httpx`` exception is deliberately **not** chained as the cause: it
    holds the request it failed to send, headers included, and a request this
    SDK sends may carry ``Authorization`` (a registration access token, an SSF
    poll bearer) or a client secret in its form. The redact-before-wrap rule
    above forbids storing such an object. The message names the operation and
    the failure's class and text, which carry no header or body.
    """
    return NetworkError(f"{operation} request failed: {type(exc).__name__}: {exc}")


def error_from_grpc_status(code: object, message: str) -> Exception:
    """Map a gRPC status code to an AxiamError-family exception per
    CONTRACT.md §2's gRPC status table.

    | Code                   | Type         |
    |------------------------|--------------|
    | UNAUTHENTICATED (16)   | AuthError    |
    | PERMISSION_DENIED (7)  | AuthzError   |
    | UNAVAILABLE (14)       | NetworkError |
    | DEADLINE_EXCEEDED (4)  | NetworkError |
    | INTERNAL (13)          | NetworkError |
    | RESOURCE_EXHAUSTED (8) | NetworkError |
    | other                  | NetworkError |

    ``message`` is caller-supplied (both gRPC call sites pass
    ``call.details()``, a server-controlled free-text string) — it is
    redacted here via :func:`_sanitize_grpc_message` BEFORE constructing any
    exception, mirroring the REST path's ``_sanitize_response`` redact-before-
    wrap guarantee (WR-01) so a token reflected into ``status.details`` cannot
    leak through an exception's ``str()``/``repr()`` or logs.
    ``code`` accepts either a ``grpc.StatusCode`` member or its bare name/int
    value so callers do not need to import ``grpc`` merely to classify an
    error (keeping this module import-cheap for REST-only consumers).
    """
    import grpc

    safe_message = _sanitize_grpc_message(message)

    normalized = code
    if not isinstance(code, grpc.StatusCode):
        for member in grpc.StatusCode:
            if member.value[0] == code or member.name == str(code):
                normalized = member
                break

    if normalized == grpc.StatusCode.UNAUTHENTICATED:
        return AuthError(safe_message)
    if normalized == grpc.StatusCode.PERMISSION_DENIED:
        # gRPC has no structured response body to parse (unlike the HTTP
        # 403 path) — ``action``/``resource_id`` stay at their AuthzError
        # defaults of None.
        return AuthzError(safe_message)
    return NetworkError(safe_message)
