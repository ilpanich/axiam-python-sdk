"""CONTRACT.md §32.7 steps 8 and 9 (contract 1.75 draft): a captured SET cannot be replayed."""

from __future__ import annotations

from typing import Any

import pytest
import respx

from axiam_sdk.management._errors import ValidationError
from axiam_sdk.ssf import MemoryReplayStore, SetFailureReason, SetVerificationError
from tests.test_ssf_receiver import Key, claims, reason, receiver, serve_jwks

WEEK = 7 * 24 * 60 * 60
NOW = 1_800_000_000


class Clock:
    def __init__(self) -> None:
        self.now = float(NOW)

    def __call__(self) -> float:
        return self.now


class Recording(MemoryReplayStore):
    def __init__(self, clock: Clock) -> None:
        super().__init__(clock=clock)
        self.asked: list[tuple[str, float]] = []

    def check_and_record(self, jti: str, window_seconds: float) -> bool:
        self.asked.append((jti, window_seconds))
        return super().check_and_record(jti, window_seconds)


def make(router: respx.MockRouter) -> tuple[Any, Key, Clock, Recording]:
    key, clock = Key(), Clock()
    serve_jwks(router, key)
    store = Recording(clock)
    return receiver(wall_clock=clock, replay_store=store), key, clock, store


@pytest.mark.parametrize("iat", [NOW - WEEK - 1, NOW + 301, float("nan"), float("inf"), 10**400])
def test_a_set_outside_the_age_bound_is_invalid_request_and_not_recorded(
    respx_mock: respx.MockRouter, iat: float
) -> None:
    r, key, _, store = make(respx_mock)
    assert reason(r, key.sign_set(claims(iat=iat))) is SetFailureReason.INVALID_REQUEST
    assert store.asked == []


@pytest.mark.parametrize("iat", [NOW - WEEK, NOW + 300])
def test_the_bounds_themselves_verify(respx_mock: respx.MockRouter, iat: int) -> None:
    r, key, _, store = make(respx_mock)
    assert r.verify_set(key.sign_set(claims(iat=iat))).iat == iat
    assert [window for _, window in store.asked] == [WEEK + 600]


def test_a_captured_set_is_never_accepted_again(respx_mock: respx.MockRouter) -> None:
    r, key, clock, _ = make(respx_mock)
    captured = key.sign_set(claims(iat=NOW + 300))
    r.verify_set(captured)
    for later in (1, WEEK, WEEK + 300):
        clock.now = NOW + later
        assert reason(r, captured) is SetFailureReason.REPLAYED
    clock.now = NOW + WEEK + 301
    assert reason(r, captured) is SetFailureReason.INVALID_REQUEST


@pytest.mark.parametrize("window", [float("nan"), float("inf")], ids=repr)
def test_a_replay_window_that_is_not_finite_is_refused_at_configuration(window: float) -> None:
    with pytest.raises(ValidationError):
        receiver(replay_window_seconds=window)


@pytest.mark.asyncio
async def test_the_async_receiver_bounds_the_age_and_keeps_the_jti_longer(
    respx_mock: respx.MockRouter,
) -> None:
    from axiam_sdk import AsyncAxiamClient
    from axiam_sdk.ssf import AsyncSsfReceiver
    from tests.test_ssf_receiver import AUDIENCE, BASE, ISSUER, JWKS

    key, clock = Key(), Clock()
    serve_jwks(respx_mock, key)
    store = Recording(clock)
    async with AsyncAxiamClient(base_url=BASE, tenant_slug="acme") as client:
        r = AsyncSsfReceiver(
            client,
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_uri=JWKS,
            wall_clock=clock,
            replay_store=store,
        )
        await r.verify_set(key.sign_set(claims(iat=NOW)))
        with pytest.raises(SetVerificationError):
            await r.verify_set(key.sign_set(claims(iat=NOW - WEEK - 1)))
    assert [window for _, window in store.asked] == [WEEK + 600]
