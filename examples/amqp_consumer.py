"""amqp_consumer.py demonstrates axiam_sdk.amqp.consume with a handler that
shows the full ack/nack matrix (CONTRACT.md §8, D-02).

The SDK verifies each delivery's HMAC-SHA256 signature BEFORE the handler
ever sees the message body, and nacks-without-requeue on any verification
failure. The handler here decides ack (return None), a transient
requeue-eligible failure (raise a plain exception), or a poison message that
must never be requeued (raise axiam_sdk.amqp.ErrDrop) — it never touches
ack/nack directly; that is owned entirely by the SDK.

This example is illustrative/compilable — it reads connection details from
environment variables and does not require a live AMQP broker to
byte-compile. Running it end-to-end requires a reachable RabbitMQ broker at
AMQP_URL.

Run: python examples/amqp_consumer.py
"""

from __future__ import annotations

import asyncio
import binascii
import os
import signal
from typing import Any

import aio_pika

from axiam_sdk.amqp import ErrDrop, consume


def getenv(key: str, fallback: str) -> str:
    return os.environ.get(key, fallback)


async def handler(event: dict[str, Any]) -> None:
    """The SDK owns the full ack/nack loop (D-02): this handler is invoked
    only after a delivery's HMAC signature has been verified. A plain exception requeues the
    delivery: the SDK releases its nonce first (NonceStore.forget), so the redelivery reaches
    this handler again."""
    action = event.get("action")
    if action is None:
        # Not the message shape this handler expects — treat as a poison
        # message rather than requeuing it forever.
        raise ErrDrop("event missing required 'action' field")
    print(f"Verified AMQP event: action={action}")


async def main() -> None:
    # §8b: amqps:// only. The AXIAM server is TLS-only and has no plaintext
    # listener — HMAC proves who wrote a message, it does not keep the
    # subject, resource and action off the wire in cleartext.
    amqp_url = getenv("AMQP_URL", "amqps://guest:guest@localhost:5671")
    queue_name = getenv("AXIAM_AMQP_QUEUE", "axiam.authz.request")

    # §8.1: the per-tenant AMQP signing secret MUST be obtained from the
    # AXIAM management API — never hardcoded. This example reads it from an
    # environment variable as a stand-in for that management-API fetch. An empty key is refused
    # by consume().
    signing_key_hex = getenv("AXIAM_AMQP_SIGNING_KEY_HEX", "00112233445566778899aabbccddeeff")
    try:
        signing_key = bytes.fromhex(signing_key_hex)
    except (ValueError, binascii.Error) as exc:
        raise SystemExit(f"invalid AXIAM_AMQP_SIGNING_KEY_HEX: {exc}") from exc

    failed = None
    try:
        connection = await aio_pika.connect_robust(amqp_url)
    except Exception as exc:  # noqa: BLE001 - reported by type only
        # Never the error's text: it can quote the URL, which holds the broker password.
        failed = type(exc).__name__
    if failed is not None:
        raise SystemExit(f"could not connect to the broker ({failed})")
    async with connection:
        channel = await connection.channel()

        print(f"Consuming from {queue_name!r} — HMAC verification runs before every handler call.")

        # The SDK owns the full ack/nack loop; handler is invoked only after
        # a delivery's HMAC signature has been verified.
        await consume(
            channel,
            queue_name,
            signing_key,
            handler,
            tenant_id=getenv("AXIAM_TENANT_ID", "00000000-0000-0000-0000-000000000000"),
            message_type="authz_request",  # the ONE signed type this consumer accepts
            prefetch=10,
        )

        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop_event.set)
        await stop_event.wait()


if __name__ == "__main__":
    asyncio.run(main())
