"""A replay entry outlives the last instant its message would still be accepted."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from axiam_sdk._dpop import access_token_hash, verify_dpop_proof
from axiam_sdk.amqp import _consumer
from axiam_sdk.amqp._replay import NonceStore


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_a_dpop_jti_is_kept_past_the_last_accepted_instant() -> None:
    key = Ed25519PrivateKey.generate()
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64u(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
    }
    iat = int(time.time())
    claims = {
        "htm": "POST",
        "htu": "https://rs.example.com/x",
        "iat": iat,
        "jti": "j-1",
        "ath": access_token_hash("a.b.c"),
    }
    proof = jwt.encode(claims, key, algorithm="EdDSA", headers={"typ": "dpop+jwt", "jwk": jwk})
    until: list[float] = []

    class Store:
        def claim(self, jti: str, expires_at: float) -> bool:
            until.append(expires_at)
            return True

    verify_dpop_proof(
        proof,
        http_method="POST",
        http_uri="https://rs.example.com/x",
        access_token="a.b.c",
        jti_store=Store(),
        leeway_seconds=60,
    )

    assert until[0] > iat + 60


class _Stop(Exception):
    pass


class _Channel:
    async def set_qos(self, **kwargs: Any) -> None:
        raise _Stop


def test_the_consumer_keeps_a_nonce_longer_than_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    ttls: list[float] = []

    class Recording(NonceStore):
        def __init__(self, ttl_seconds: float) -> None:
            ttls.append(ttl_seconds)
            super().__init__(ttl_seconds)

    monkeypatch.setattr(_consumer, "NonceStore", Recording)

    async def run() -> None:
        with pytest.raises(_Stop):
            await _consumer.consume(
                _Channel(),  # type: ignore[arg-type]
                "q",
                b"k" * 32,
                lambda event: None,  # type: ignore[arg-type,return-value]
                message_type="audit_event",
                tenant_id="11111111-1111-4111-8111-111111111111",
                skew_seconds=300,
            )

    asyncio.run(run())
    assert ttls == [601]
