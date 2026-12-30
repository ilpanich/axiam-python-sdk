"""CONTRACT.md §8, "The body names the consumer's tenant" (contract 1.76): every holder of a
tenant's subkey can sign, so a correctly signed body naming another tenant is refused as
``malformed``, before its nonce is recorded."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from axiam_sdk.amqp._consumer import _on_message, consume
from axiam_sdk.amqp._replay import NonceStore

KEY = secrets.token_bytes(32)
# Hex letters, so that upper and lower case differ.
TENANT = "abcdefab-cdef-4bcd-afab-cdefabcdefab"


def _body(tenant: str, nonce: str) -> bytes:
    canonical = json.dumps(
        {
            "correlation_id": str(uuid.uuid4()),
            "tenant_id": tenant,
            "subject_id": str(uuid.uuid4()),
            "action": "documents:read",
            "resource_id": str(uuid.uuid4()),
            "key_version": 2,
            "nonce": nonce,
            "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        separators=(",", ":"),
    )
    mac = hmac.new(KEY, canonical.encode(), hashlib.sha256).hexdigest()
    return (canonical[:-1] + ',"hmac_signature":"' + mac + '"}').encode()


async def _deliver(
    body: bytes, configured: str, store: NonceStore
) -> tuple[MagicMock, AsyncMock, MagicMock]:
    message = MagicMock()
    message.body = body
    message.ack = AsyncMock()
    message.nack = AsyncMock()
    message.process.return_value.__aenter__ = AsyncMock()
    message.process.return_value.__aexit__ = AsyncMock(return_value=False)
    handler = AsyncMock()
    logger = MagicMock(spec=logging.Logger)
    await _on_message(
        message,
        KEY,
        handler,
        logger,
        tenant_id=configured,
        message_type="authz_request",
        nonce_store=store,
    )
    return message, handler, logger


@pytest.mark.parametrize("other", [str(uuid.uuid4()), "not-a-uuid"])
async def test_a_body_of_another_tenant_is_malformed_and_spends_no_nonce(other: str) -> None:
    store = NonceStore(ttl_seconds=600)
    nonce = str(uuid.uuid4())

    message, handler, logger = await _deliver(_body(other, nonce), TENANT, store)

    handler.assert_not_awaited()
    message.ack.assert_not_awaited()
    message.nack.assert_awaited_once_with(requeue=False)
    logger.warning.assert_called_once()
    event: dict[str, Any] = logger.warning.call_args.kwargs["extra"]
    assert (event["reason"], event["tenant_id"]) == ("malformed", TENANT)

    message, handler, _ = await _deliver(_body(TENANT, nonce), TENANT, store)
    handler.assert_awaited_once()
    message.ack.assert_awaited_once()


async def test_the_tenant_is_compared_as_a_uuid() -> None:
    store = NonceStore(ttl_seconds=600)
    message, handler, _ = await _deliver(_body(TENANT, str(uuid.uuid4())), TENANT.upper(), store)
    handler.assert_awaited_once()
    message.ack.assert_awaited_once()


async def test_consume_refuses_a_tenant_that_is_not_a_uuid_before_it_reads() -> None:
    channel = MagicMock()
    channel.set_qos = AsyncMock()
    channel.declare_queue = AsyncMock()
    with pytest.raises(ValueError, match="not a UUID"):
        await consume(channel, "q", KEY, AsyncMock(), tenant_id="t-1", message_type="authz_request")
    channel.set_qos.assert_not_awaited()
    channel.declare_queue.assert_not_awaited()
