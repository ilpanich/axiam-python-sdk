"""CONTRACT.md contract 1.75 draft, group D: empty keys, the requeue release, NaN skews.

A NaN tolerance makes every ``x > tolerance`` comparison false, so a stale input would pass.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import pytest

from axiam_sdk import AxiamClient
from axiam_sdk._dpop import InMemoryJtiStore, verify_dpop_proof
from axiam_sdk._errors import AuthError
from axiam_sdk._oidc_idtoken import resolve_clock_skew_sec
from axiam_sdk.amqp import (
    NonceStore,
    consume,
    reactor_reply_signature_valid,
    sign_reactor_reply,
    verify_event,
    verify_hmac,
)
from axiam_sdk.amqp._consumer import _on_message
from axiam_sdk.amqp._hmac import verify_and_decode
from axiam_sdk.amqp._reactor_protocol import is_fresh
from axiam_sdk.amqp._replay import validate_freshness
from axiam_sdk.webhook import WebhookVerifyError, verify_webhook
from tests.test_amqp_consumer import (
    VALID_BODY,
    VALID_MESSAGE,
    VALID_SIGNING_KEY,
    RecordingMessage,
)
from tests.test_dpop_proof import _METHOD, _TOKEN, _URI, _ed25519_jwk, _make_proof
from tests.test_webhook_verify import _header

NAN = float("nan")
AT = datetime.fromtimestamp(1_000, UTC)
LATER = datetime.fromtimestamp(10_000_000, UTC)


async def _handler(event: dict[str, Any]) -> None:
    raise RuntimeError("try again")


class NoChannel:
    """A channel that must never be touched."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"the consumer reached the broker: {name}")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "options", [{"signing_key": b""}, {"skew_seconds": NAN}], ids=["empty-key", "nan-skew"]
)
async def test_consume_refuses_to_start(options) -> None:
    arguments: dict[str, Any] = {"signing_key": VALID_SIGNING_KEY, **options}
    key = arguments.pop("signing_key")
    with pytest.raises(ValueError):
        await consume(
            NoChannel(),
            "q",
            key,
            _handler,
            tenant_id=VALID_MESSAGE["tenant_id"],
            message_type="authz_request",
            **arguments,
        )


@pytest.mark.parametrize(
    "call",
    [
        lambda: verify_hmac(b"", VALID_BODY),
        lambda: verify_and_decode(b"", VALID_BODY),
        lambda: verify_event({"key_version": 2}, b""),
        lambda: sign_reactor_reply({}, b""),
        lambda: reactor_reply_signature_valid({"hmac_signature": "00"}, b""),
    ],
    ids=["verify_hmac", "verify_and_decode", "verify_event", "sign_reply", "reply_valid"],
)
def test_the_public_primitives_refuse_an_empty_key(call) -> None:
    with pytest.raises(ValueError, match="signing key"):
        call()


@pytest.mark.parametrize("secret", ["", None], ids=repr)
def test_an_empty_webhook_secret_is_refused(secret) -> None:
    body = b"{}"
    with pytest.raises(WebhookVerifyError, match="secret"):
        verify_webhook(secret, _header("", 1_000, body), body, now=AT)


def test_a_nan_webhook_tolerance_is_refused() -> None:
    body = b"{}"
    with pytest.raises(WebhookVerifyError):
        verify_webhook("s", _header("s", 1_000, body), body, tolerance=NAN, now=LATER)


def test_a_nan_oidc_clock_skew_is_refused() -> None:
    with pytest.raises(ValueError):
        resolve_clock_skew_sec(NAN)
    with pytest.raises(ValueError):
        AxiamClient(base_url="https://a.example", tenant_slug="t", oidc_clock_skew_sec=NAN)


@pytest.mark.parametrize("iat, leeway", [(1, NAN), (NAN, 60)], ids=["nan-leeway", "nan-iat"])
def test_a_dpop_proof_is_not_fresh_by_nan(iat, leeway) -> None:
    key, jwk = _ed25519_jwk()
    with pytest.raises(AuthError, match="iat"):
        verify_dpop_proof(
            _make_proof(key, jwk, claims={"iat": iat}),
            http_method=_METHOD,
            http_uri=_URI,
            access_token=_TOKEN,
            jti_store=InMemoryJtiStore(),
            leeway_seconds=leeway,
        )


class ElsewhereStore(NonceStore):
    """A store that keeps its nonces somewhere of its own."""

    def __init__(self) -> None:
        super().__init__(ttl_seconds=600)
        self.held: set[str] = set()

    def check_and_record(self, nonce: str, *, now: float | None = None) -> bool:
        fresh = nonce not in self.held
        self.held.add(nonce)
        return fresh

    def forget(self, nonce: str) -> None:
        self.held.discard(nonce)


class NoReleaseStore:
    """A store written before the hook existed."""

    def check_and_record(self, nonce: str) -> bool:
        return True


class BrokenReleaseStore(ElsewhereStore):
    def forget(self, nonce: str) -> None:
        raise ConnectionError("store down")


async def _deliver(store: Any) -> RecordingMessage:
    message = RecordingMessage(VALID_BODY)
    await _on_message(
        message,
        VALID_SIGNING_KEY,
        _handler,
        logging.getLogger("test"),
        tenant_id=VALID_MESSAGE["tenant_id"],
        message_type="authz_request",
        nonce_store=store,
    )
    return message


@pytest.mark.asyncio
async def test_a_store_that_keeps_nonces_elsewhere_releases_them_on_requeue() -> None:
    store = ElsewhereStore()
    assert (await _deliver(store)).nacked is True
    assert store.held == set()


@pytest.mark.asyncio
@pytest.mark.parametrize("store", [NoReleaseStore(), BrokenReleaseStore()], ids=["none", "raises"])
async def test_a_missing_or_failing_release_still_requeues(store) -> None:
    assert (await _deliver(store)).nacked is True


# -- infinite tolerances are refused like NaN (review of the 1.75 work) -----------------

INF = float("inf")


@pytest.mark.asyncio
async def test_consume_refuses_an_infinite_skew() -> None:
    with pytest.raises(ValueError):
        await consume(
            NoChannel(),
            "q",
            VALID_SIGNING_KEY,
            _handler,
            tenant_id=VALID_MESSAGE["tenant_id"],
            message_type="authz_request",
            skew_seconds=INF,
        )


def test_a_webhook_tolerance_of_infinity_is_refused() -> None:
    body = b"{}"
    with pytest.raises(WebhookVerifyError):
        verify_webhook("s", _header("s", 1_000, body), body, tolerance=INF, now=LATER)


def test_a_dpop_leeway_of_infinity_is_refused() -> None:
    private_key, jwk = _ed25519_jwk()
    with pytest.raises(AuthError):
        verify_dpop_proof(
            _make_proof(private_key, jwk, claims={"iat": 1}),
            http_method=_METHOD,
            http_uri=_URI,
            access_token=_TOKEN,
            jti_store=InMemoryJtiStore(),
            leeway_seconds=INF,  # type: ignore[arg-type]
        )


def test_an_infinite_replay_skew_is_stale() -> None:
    event = {"key_version": 2, "issued_at": "1970-01-01T00:00:01Z", "nonce": "n"}
    assert validate_freshness(event, NonceStore(ttl_seconds=60), skew_seconds=INF, now=LATER)


def test_an_infinite_reactor_skew_is_stale() -> None:
    assert not is_fresh(AT, LATER, INF)
    assert not is_fresh(AT, AT, INF)


@pytest.mark.asyncio
async def test_a_failed_ack_keeps_the_nonce() -> None:
    """Only the consumer's own requeue releases a nonce: the handler ran, so it must not again."""

    class AckFails(RecordingMessage):
        async def ack(self, multiple: bool = False) -> None:
            raise ConnectionError("channel closed")

    handled: list[dict[str, Any]] = []

    async def handler(event: dict[str, Any]) -> None:
        handled.append(event)

    store = NonceStore(ttl_seconds=600)
    for message in (AckFails(VALID_BODY), RecordingMessage(VALID_BODY)):
        try:
            await _on_message(
                message,
                VALID_SIGNING_KEY,
                handler,
                logging.getLogger("t"),
                tenant_id=VALID_MESSAGE["tenant_id"],
                message_type="authz_request",
                nonce_store=store,
                now=datetime.fromisoformat(VALID_MESSAGE["issued_at"].replace("Z", "+00:00")),
            )
        except ConnectionError:
            pass
    assert len(handled) == 1
