"""CONTRACT.md §12.7.3 rule 6 and §32.7: an `nbf` in the future beyond the tolerance is refused."""

from __future__ import annotations

import time

import pytest
import respx

from axiam_sdk import AuthError
from axiam_sdk.ssf import SetFailureReason
from tests._oidc_testkit import make_logout_token_claims, sign_id_token
from tests.test_logout import _fixture as logout_fixture
from tests.test_ssf_receiver import IAT, Key, claims, reason, receiver, serve_jwks


def test_a_logout_token_from_the_future_is_refused(respx_mock: respx.MockRouter) -> None:
    client, key, kid = logout_fixture(respx_mock)
    token = sign_id_token(key, kid, make_logout_token_claims(nbf=int(time.time()) + 3600))
    with pytest.raises(AuthError):
        client.verify_logout_token(token)


@pytest.mark.parametrize(("ahead", "accepted"), [(3600, False), (301, False), (300, True)])
def test_a_set_with_a_future_nbf_is_refused_beyond_the_tolerance(
    respx_mock: respx.MockRouter, ahead: int, accepted: bool
) -> None:
    key = Key()
    serve_jwks(respx_mock, key)
    r = receiver(wall_clock=lambda: float(IAT))
    token = key.sign(
        {"typ": "secevent+jwt", "alg": "EdDSA", "kid": key.kid}, claims(nbf=IAT + ahead)
    )
    if accepted:
        r.verify_set(token)
    else:
        assert reason(r, token) is SetFailureReason.INVALID_REQUEST
