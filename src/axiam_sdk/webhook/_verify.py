"""Webhook signature verification implementation (CONTRACT.md §13, T-145;
``v2`` since contract 1.75).

The server sends ``X-Axiam-Signature: t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]``:

- ``v1 = HMAC-SHA256(secret, "<t>.<raw_body>")``
- ``v2 = HMAC-SHA-512(secret, message)``, where ``message`` is ``"axiam-webhook-v2"``, ``t``,
  ``X-Axiam-Delivery`` and ``X-Axiam-Event``, each followed by one line feed, then the raw body

``v2`` covers the delivery id and the event type; ``v1`` covers neither. A
version occurs twice while a rotated secret is in its grace window. The SDK
cannot import the server crate, so the algorithm is reimplemented here and
pinned against the shared vectors in ``tests/fixtures``.

**Raw body only.** ``body`` MUST be the exact, untouched bytes received off
the wire — never a re-serialized/re-encoded copy of a parsed JSON payload,
since key order and whitespace changes break the MAC. In Flask, pass
``request.get_data()`` (NOT ``request.get_json()`` re-dumped); in FastAPI,
pass ``await request.body()`` (NOT a re-serialized Pydantic model). See the
README for a full receiver example.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, SecretStr

#: Default freshness window, in seconds, enforced by :func:`verify_webhook`
#: (CONTRACT.md §13.2). Two-sided: a timestamp more than this many seconds
#: in the past OR the future is rejected.
DEFAULT_TOLERANCE_SECONDS: float = 300.0

_DIGITS = re.compile(r"[0-9]+")
_HEX = re.compile(r"[0-9a-fA-F]+")
#: Visible ASCII, the only characters a signed delivery id or event type may hold.
_VISIBLE_ASCII = re.compile(r"[\x21-\x7e]+")
_MAX_DELIVERY_ID = 128
_MAX_EVENT_TYPE = 255
#: 9999-12-31T23:59:59Z; a larger ``t`` is not a time.
_MAX_TIMESTAMP = 253402300799


class WebhookVerifyError(Exception):
    """Raised by :func:`verify_webhook` on any verification failure
    (CONTRACT.md §13.3 rule 6 — fail closed and quiet).

    ``str(exc)`` is a short, non-sensitive, stable reason string. It
    NEVER contains the expected/computed signature, the secret, or any
    other value that could help an attacker forge a valid header — only a
    fixed, greppable category of what went wrong (e.g. ``"signature
    mismatch"``, ``"malformed signature header"``, ``"timestamp outside
    tolerance"``). Callers MUST NOT be tempted to log ``str(exc)`` believing
    it is safe to skip further redaction of anything ELSE they attach to the
    same log line (the secret and computed MAC must never be logged by
    caller code either, per CONTRACT.md §13.3 rule 6).
    """

    def __init__(self, reason: str) -> None:
        """Build the exception from a short, non-sensitive ``reason``
        (see the class docstring); ``str(self)`` is exactly
        ``"webhook signature verification failed: <reason>"``."""
        super().__init__(f"webhook signature verification failed: {reason}")
        self.reason = reason


class WebhookEvent(BaseModel):
    """A webhook delivery whose signature has already been verified by
    :func:`verify_webhook` (CONTRACT.md §13.2 rule 6).

    Only signed data is carried. With ``signature_version == "v2"``,
    ``event_type`` and ``delivery_id`` are the signed ``X-Axiam-Event`` and
    ``X-Axiam-Delivery`` values. With ``"v1"``, ``delivery_id`` is ``None`` and
    ``event_type`` is the string member ``event`` of the (signed) JSON body, or
    ``None``.

    Deduplication is the receiver's job: the key is the webhook plus
    ``delivery_id``, from a ``v2`` result only; keep it at least as long as the
    webhook retries and never under 24 hours, and mark it done after the work
    succeeded. Answer a done key with ``2xx`` and one still in progress with
    ``503``. Never key on the signature, ``t`` or the body.
    """

    event_type: str | None
    delivery_id: str | None
    body: bytes
    timestamp: int
    signature_version: Literal["v1", "v2"] = "v1"

    model_config = {"frozen": True}


def _secret_bytes(secret: SecretStr | str) -> bytes:
    """Extract the raw UTF-8 HMAC key bytes from ``secret`` (CONTRACT.md §7
    — accepted either as this SDK's ``Sensitive<T>`` equivalent,
    ``pydantic.SecretStr``, or a plain ``str`` for callers that have not
    wrapped it). Never logged; the returned bytes live only as long as this
    call's HMAC computation."""
    if isinstance(secret, SecretStr):
        return secret.get_secret_value().encode("utf-8")
    return secret.encode("utf-8")


def _parse_signature_header(header: str) -> tuple[str, int, list[str], list[str]]:
    """Parse the signature header into ``(t as sent, timestamp, [v1_hex, ...], [v2_hex, ...])``
    (CONTRACT.md §13.3 rule 3).

    Splits at each comma, and each element at its first ``=``; spaces and tabs
    around an element, a key and a value are removed. An element without ``=``
    is a key with an empty value. Unknown keys, the empty one included, are
    ignored.

    Raises:
        WebhookVerifyError: unless there is exactly one ``t``, of digits only
            and not beyond year 9999, and at least one ``v1`` or ``v2``.
    """
    timestamp_raw: str | None = None
    v1_values: list[str] = []
    v2_values: list[str] = []
    for part in header.split(","):
        key, _, value = part.partition("=")
        key = key.strip(" \t")
        value = value.strip(" \t")
        if key == "t":
            if timestamp_raw is not None:
                raise WebhookVerifyError("malformed signature header (duplicate t)")
            timestamp_raw = value
        elif key == "v1":
            v1_values.append(value)
        elif key == "v2":
            v2_values.append(value)
        # Unknown keys/schemes are ignored (forward compat, rule 3).

    if timestamp_raw is None:
        raise WebhookVerifyError("malformed signature header (missing t)")
    if not v1_values and not v2_values:
        raise WebhookVerifyError("malformed signature header (missing v1 and v2)")
    if not _DIGITS.fullmatch(timestamp_raw) or len(timestamp_raw) > 20:
        raise WebhookVerifyError("malformed signature header (non-numeric t)")
    timestamp = int(timestamp_raw)
    if timestamp > _MAX_TIMESTAMP:
        raise WebhookVerifyError("timestamp outside tolerance")
    return timestamp_raw, timestamp, v1_values, v2_values


def _matches_any(candidates: list[str], expected: bytes) -> bool:
    """Compare every candidate with ``expected`` in constant time, on decoded
    bytes. A candidate that does not decode to the right length does not match
    and does not stop the others."""
    matched = False
    for candidate in candidates:
        if len(candidate) != 2 * len(expected) or not _HEX.fullmatch(candidate):
            continue
        if hmac.compare_digest(expected, bytes.fromhex(candidate)):
            matched = True
    return matched


def _body_event(body: bytes) -> str | None:
    """The string member ``event`` of a JSON object body, else ``None``."""
    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError):
        return None
    event = parsed.get("event") if isinstance(parsed, dict) else None
    return event if isinstance(event, str) else None


def _reference_epoch(now: datetime | None) -> float:
    """Resolve the freshness reference time to a Unix-epoch float.

    Uses ``now`` (the test-injection seam, CONTRACT.md §13.2) when given —
    a naive ``datetime`` is treated as UTC rather than local time, since a
    silent local-time interpretation would corrupt the freshness check on
    any host not running in UTC. Defaults to the real wall-clock time in UTC
    when ``now`` is ``None``.
    """
    if now is None:
        return datetime.now(UTC).timestamp()
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    return now.timestamp()


def verify_webhook(
    secret: SecretStr | str,
    signature_header: str,
    body: bytes,
    *,
    tolerance: float = DEFAULT_TOLERANCE_SECONDS,
    now: datetime | None = None,
    timestamp_header: str | None = None,
    event_type: str | None = None,
    delivery_id: str | None = None,
    require_v2: bool = False,
) -> WebhookEvent:
    """Verify an AXIAM webhook delivery's ``X-Axiam-Signature`` header
    (CONTRACT.md §13).

    In order: parse the header; check the two-sided freshness window
    ``abs(now - t) <= tolerance``; if the header has a ``v2`` and both
    ``delivery_id`` and ``event_type`` were given, check ``v2`` only (a
    mismatch is final, whatever ``v1`` says); otherwise check ``v1``, unless
    ``require_v2`` is set. Comparisons are constant-time.

    Pass the ``X-Axiam-Delivery`` and ``X-Axiam-Event`` headers. When your server is AXIAM
    1.8.0 or later, switch on ``require_v2``: without it, somebody who
    captured a delivery can strip the new signature and replay the body for up
    to five minutes under another delivery id.

    Args:
        secret: The webhook's plaintext secret, as this SDK's §7
            ``Sensitive<T>`` equivalent (``pydantic.SecretStr``) or a plain
            ``str``. Its raw UTF-8 bytes are the HMAC key.
        signature_header: The raw ``X-Axiam-Signature`` header value, e.g.
            ``"t=1785700000,v1=<hex>"``.
        body: The **exact raw bytes** received off the wire — never a
            re-serialized copy of parsed JSON (see the module docstring).
        tolerance: The freshness window in seconds, applied both to the
            past and the future. Defaults to :data:`DEFAULT_TOLERANCE_SECONDS`
            (300s).
        now: Test-injection seam for the freshness reference time. Defaults
            to the real wall-clock time (UTC) when omitted. A naive
            ``datetime`` is treated as UTC.
        timestamp_header: The raw ``X-Axiam-Timestamp`` header value, if the
            caller also wants it checked. ``X-Axiam-Timestamp`` is redundant
            with (and NOT covered by the MAC the way) the signature header's
            ``t=`` field is — when supplied, it MUST equal the parsed ``t``
            or verification fails (CONTRACT.md §13.3 rule 2).
        event_type: The ``X-Axiam-Event`` header exactly as received. Signed
            by ``v2``.
        delivery_id: The ``X-Axiam-Delivery`` header exactly as received.
            Signed by ``v2``.
        require_v2: Refuse a delivery that cannot be checked with ``v2``.

    Returns:
        The verified :class:`WebhookEvent`.

    Raises:
        WebhookVerifyError: on any parse failure, signature mismatch, or
            staleness — the message never includes the expected/computed
            signature or the secret (§13.3 rule 6).
    """
    if not isinstance(body, bytes):
        raise WebhookVerifyError("body must be raw bytes")
    if not secret:  # anyone can compute a MAC under an empty secret (§13.3 rule 8)
        raise WebhookVerifyError("secret must not be empty")

    t_raw, timestamp, v1_values, v2_values = _parse_signature_header(signature_header)

    if timestamp_header is not None:
        # ASCII digits only, as for t=: int() alone also takes "+5", "1_7" and other scripts.
        separate = timestamp_header.strip(" \t")
        if not _DIGITS.fullmatch(separate) or len(separate) > 20:
            raise WebhookVerifyError("malformed X-Axiam-Timestamp header")
        if int(separate) != timestamp:
            raise WebhookVerifyError("X-Axiam-Timestamp does not match signature header's t=")

    # A tolerance that is not finite would accept a delivery of any age.
    if not (math.isfinite(tolerance) and abs(_reference_epoch(now) - timestamp) <= tolerance):
        raise WebhookVerifyError("timestamp outside tolerance")

    key_bytes = _secret_bytes(secret)
    signed: tuple[str, str] | None = None
    if v2_values and delivery_id is not None and event_type is not None:
        if not (
            len(delivery_id) <= _MAX_DELIVERY_ID
            and _VISIBLE_ASCII.fullmatch(delivery_id)
            and len(event_type) <= _MAX_EVENT_TYPE
            and _VISIBLE_ASCII.fullmatch(event_type)
        ):
            raise WebhookVerifyError("delivery id or event type is not visible ASCII in range")
        message = f"axiam-webhook-v2\n{t_raw}\n{delivery_id}\n{event_type}\n".encode("ascii")
        expected = hmac.new(key_bytes, message + body, hashlib.sha512).digest()
        # A wrong v2 is final: falling back to v1 would let a good old v1 carry
        # a changed delivery id or event type.
        if not _matches_any(v2_values, expected):
            raise WebhookVerifyError("signature mismatch")
        signed = (delivery_id, event_type)
    else:
        if require_v2:
            raise WebhookVerifyError("a v2 signature is required and could not be checked")
        message = f"{t_raw}.".encode("ascii") + body
        expected = hmac.new(key_bytes, message, hashlib.sha256).digest()
        if not _matches_any(v1_values, expected):
            raise WebhookVerifyError("signature mismatch")

    return WebhookEvent(
        event_type=signed[1] if signed else _body_event(body),
        delivery_id=signed[0] if signed else None,
        body=body,
        timestamp=timestamp,
        signature_version="v2" if signed else "v1",
    )
