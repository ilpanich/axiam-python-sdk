"""One range check for signed time claims (contract 1.75 draft, finding of the SDK review).

``exp``, ``nbf`` and ``iat`` are finite JSON numbers in 0..253402300799 (year 9999) on the access,
ID, logout, SET and DPoP paths, refused with the path's own failure type before any other time
check. A fraction is accepted (RFC 7519); where whole seconds are needed ``exp`` rounds down and
``nbf``/``iat`` up. The same holds for the ``exp`` of a UMA permission entry.
"""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest
import respx

from axiam_sdk._claims import parse_rpt_permissions
from axiam_sdk._dpop import InMemoryJtiStore, verify_dpop_proof
from axiam_sdk._errors import AuthError
from axiam_sdk._oidc_idtoken import check_id_token_claims
from axiam_sdk.ssf import SetFailureReason
from tests._oidc_testkit import make_logout_token_claims
from tests.test_dpop_proof import _METHOD, _TOKEN, _URI, _ed25519_jwk, _make_proof
from tests.test_jwks import _make_ed25519_keypair_and_jwk, _make_verifier
from tests.test_logout_token_kid import _client, _mint
from tests.test_oidc_idtoken import _base_claims
from tests.test_ssf_set_age import claims as set_claims
from tests.test_ssf_set_age import make, reason

BAD = [
    10**400,
    2**63 - 1,
    2**53,
    1e300,
    float("inf"),
    float("-inf"),
    float("nan"),
    253_402_300_800,
    -1,
    True,
    "1800000000",
    None,
]


#: The same without ``null``, for the fixtures that drop a claim set to ``None``.
PRESENT = [v for v in BAD if v is not None]


def _access(key: Any, claims: dict[str, Any]) -> str:
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"kid": "k", "typ": "at+jwt"})


def _name(value: object) -> str:
    return "huge" if isinstance(value, int) and value > 2**100 else repr(value)


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", BAD, ids=_name)
def test_an_access_token_with_a_bad_time_claim_is_an_auth_error(claim: str, value: Any) -> None:
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    verifier, _ = _make_verifier([jwk])
    claims = {"sub": "u", "tenant_id": "t", "exp": int(time.time()) + 60, claim: value}
    with pytest.raises(AuthError):
        verifier.verify_access_token(_access(key, claims), expected_tenant_id="t")


def test_an_integral_float_and_the_last_second_of_9999_are_accepted() -> None:
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    verifier, _ = _make_verifier([jwk])
    claims = {"sub": "u", "tenant_id": "t", "exp": 253_402_300_799, "nbf": 0.0, "iat": 5.0}
    verified = verifier.verify_access_token(_access(key, claims), expected_tenant_id="t")
    assert verified["exp"] == 253_402_300_799


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", BAD, ids=_name)
def test_an_id_token_with_a_bad_time_claim_is_refused(claim: str, value: Any) -> None:
    claims = _base_claims(**{claim: value})
    with pytest.raises(AuthError) as caught:
        check_id_token_claims(claims, issuer=claims["iss"], client_id=claims["aud"], nonce=None)
    assert caught.value.reason == "token_expired"


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", PRESENT, ids=_name)
def test_a_logout_token_with_a_bad_time_claim_is_an_auth_error(
    respx_mock: respx.MockRouter, claim: str, value: Any
) -> None:
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    client, _ = _client([jwk], respx_mock)
    token = _mint(key, make_logout_token_claims(**{claim: value}), {"kid": "k"})
    with pytest.raises(AuthError):
        client.verify_logout_token(token)


@pytest.mark.parametrize("claim", ["nbf", "iat"])
@pytest.mark.parametrize("value", PRESENT, ids=_name)
def test_a_set_with_a_bad_time_claim_is_invalid_request(
    respx_mock: respx.MockRouter, claim: str, value: Any
) -> None:
    r, key, _, store = make(respx_mock)
    token = key.sign_set(set_claims(**{claim: value}))
    assert reason(r, token) is SetFailureReason.INVALID_REQUEST
    assert store.asked == []


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", PRESENT, ids=_name)
def test_a_dpop_proof_with_a_bad_time_claim_is_an_auth_error(claim: str, value: Any) -> None:
    private_key, jwk = _ed25519_jwk()
    proof = _make_proof(private_key, jwk, claims={claim: value})
    with pytest.raises(AuthError):
        verify_dpop_proof(
            proof,
            http_method=_METHOD,
            http_uri=_URI,
            access_token=_TOKEN,
            jti_store=InMemoryJtiStore(),
        )


@pytest.mark.parametrize("value", [5.0, 1e10, 7, 7.9], ids=repr)
def test_an_integral_permission_exp_is_an_integer(value: float) -> None:
    entry = {
        "resource_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "resource_scopes": ["read"],
        "exp": value,
    }
    entries = parse_rpt_permissions([entry])
    assert entries is not None
    assert entries[0].exp == int(value)


@pytest.mark.parametrize("value", BAD, ids=_name)
def test_a_bad_permission_exp_is_unreadable(value: Any) -> None:
    entry = {
        "resource_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "resource_scopes": ["read"],
        "exp": value,
    }
    assert parse_rpt_permissions([entry]) is None


def test_a_fractional_time_claim_is_accepted_on_every_path(respx_mock: respx.MockRouter) -> None:
    now = int(time.time())
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    verifier, _ = _make_verifier([jwk])
    claims = {"sub": "u", "tenant_id": "t", "exp": now + 60.5, "nbf": now - 1.5, "iat": now - 1.5}
    assert verifier.verify_access_token(_access(key, claims), expected_tenant_id="t")

    id_claims = _base_claims(exp=now + 60.5, iat=now - 1.5, nbf=now - 1.5)
    verified = check_id_token_claims(
        id_claims, issuer=id_claims["iss"], client_id=id_claims["aud"], nonce=None
    )
    assert (verified.exp, verified.iat, verified.nbf) == (now + 60, now - 1, now - 1)

    client, _ = _client([jwk], respx_mock)
    logout = make_logout_token_claims(exp=now + 120.5, iat=now - 1.5)
    assert client.verify_logout_token(_mint(key, logout, {"kid": "k"}))


def test_a_fractional_dpop_iat_is_accepted() -> None:
    private_key, jwk = _ed25519_jwk()
    proof = _make_proof(private_key, jwk, claims={"iat": time.time()})
    verify_dpop_proof(
        proof,
        http_method=_METHOD,
        http_uri=_URI,
        access_token=_TOKEN,
        jti_store=InMemoryJtiStore(),
    )


@pytest.mark.parametrize("claim", ["nbf", "iat"])
def test_a_fraction_past_the_leeway_is_rounded_up_and_refused(
    monkeypatch: pytest.MonkeyPatch, claim: str
) -> None:
    """The library truncates; this SDK's clock is pinned in the past so only rounding refuses."""
    pinned = int(time.time()) - 100
    monkeypatch.setattr("axiam_sdk._time_claims.time.time", lambda: float(pinned))
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    verifier, _ = _make_verifier([jwk])
    verifier._clock_skew_seconds = 0
    claims = {"sub": "u", "tenant_id": "t", "exp": pinned + 1000, claim: pinned + 0.5}
    with pytest.raises(AuthError, match="in the future"):
        verifier.verify_access_token(_access(key, claims), expected_tenant_id="t")


def test_a_set_with_a_fractional_iat_verifies(respx_mock: respx.MockRouter) -> None:
    r, key, clock, _ = make(respx_mock)
    assert r.verify_set(key.sign_set(set_claims(iat=clock.now - 1.5))).iat == clock.now - 1.5


# -- subject of an ID token and of a logout token -----------------------------------------


@pytest.mark.parametrize("sub", [None, "", 7], ids=repr)
def test_an_id_token_without_a_non_empty_string_sub_is_refused(sub: Any) -> None:
    claims = _base_claims(sub=sub)
    if sub is None:
        del claims["sub"]
    with pytest.raises(AuthError) as caught:
        check_id_token_claims(claims, issuer=claims["iss"], client_id=claims["aud"], nonce=None)
    assert caught.value.reason == "invalid_signature"


@pytest.mark.parametrize("overrides", [{"sub": ""}, {"sub": 7}, {"sid": ""}, {"sid": 7}], ids=repr)
def test_a_logout_token_with_an_unusable_sub_or_sid_is_refused(
    respx_mock: respx.MockRouter, overrides: dict[str, Any]
) -> None:
    key, jwk = _make_ed25519_keypair_and_jwk("k")
    client, _ = _client([jwk], respx_mock)
    token = _mint(key, make_logout_token_claims(**overrides), {"kid": "k"})
    with pytest.raises(AuthError):
        client.verify_logout_token(token)
