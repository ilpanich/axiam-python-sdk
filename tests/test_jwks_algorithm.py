"""CONTRACT.md §12.4 rule 1 (a) to (e) (contract 1.75 draft): the JWK decides the algorithm.

Every path that verifies an AXIAM signature (access token, ID token, logout token, SET) accepts
``EdDSA`` over an Ed25519 key and nothing else, whatever the key set also publishes.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey

from axiam_sdk._errors import AuthError
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._oidc_idtoken import verify_id_token_signature
from axiam_sdk.ssf import SetFailureReason, SetVerificationError
from tests.test_fastapi_dependency import _FakeJwksEndpoint, _make_ed25519_keypair_and_jwk
from tests.test_ssf_receiver import JWKS as SSF_JWKS
from tests.test_ssf_receiver import Key, b64, claims, receiver

KID = "alg-kid"
KEY, JWK = _make_ed25519_keypair_and_jwk(KID)
AKP = {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "use": "sig", "pub": "AAAA"}
UNDECLARED = object()


def ed448_pair() -> tuple[Ed448PrivateKey, dict[str, Any]]:
    key = Ed448PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, {"kty": "OKP", "crv": "Ed448", "x": b64(raw), "kid": KID, "use": "sig"}


def sign(key: Any, **header: Any) -> str:
    body = {"sub": "u", "tenant_id": "acme", "exp": time.time() + 60, "iat": time.time()}
    headers = {"kid": KID, "typ": "at+jwt", **header}
    return jwt.encode(body, key, algorithm="EdDSA", headers=headers)


def verifier(*keys: dict[str, Any]) -> tuple[JwksVerifier, _FakeJwksEndpoint]:
    built = JwksVerifier("https://axiam.example.test", accept_any_tenant_audience=True)
    endpoint = _FakeJwksEndpoint(list(keys))
    endpoint.bind(built)
    return built, endpoint


PATHS = {
    "access": lambda v, t: v.verify_access_token(t, expected_tenant_id="acme"),
    "id": verify_id_token_signature,
    "logout": JwksVerifier.verify_logout_token_signature,
}


def declaring(alg: object) -> dict[str, Any]:
    entry = {k: v for k, v in JWK.items() if k != "alg"}
    return entry if alg is UNDECLARED else {**entry, "alg": alg}


@pytest.mark.parametrize("verify", PATHS.values(), ids=PATHS.keys())
@pytest.mark.parametrize("alg", ["ES256", "ML-DSA-65", "", None, "eddsa", 7], ids=repr)
def test_a_key_declaring_another_algorithm_verifies_nothing(verify, alg) -> None:
    built, _ = verifier(declaring(alg))
    with pytest.raises((AuthError, jwt.PyJWTError)):
        verify(built, sign(KEY))


@pytest.mark.parametrize("verify", PATHS.values(), ids=PATHS.keys())
def test_an_ed448_key_verifies_nothing(verify) -> None:
    key, entry = ed448_pair()
    built, _ = verifier(entry)
    with pytest.raises((AuthError, jwt.PyJWTError)):
        verify(built, sign(key))


@pytest.mark.parametrize("verify", PATHS.values(), ids=PATHS.keys())
def test_no_alg_verifies_and_a_post_quantum_entry_changes_nothing(verify) -> None:
    built, endpoint = verifier(AKP, declaring(UNDECLARED))
    assert verify(built, sign(KEY))["sub"] == "u"
    fetches = endpoint.call_count
    # A header naming the other algorithm is refused before any key work.
    token = sign(KEY, kid="pq").split(".")
    forged = ".".join([b64(b'{"alg":"ML-DSA-65","kid":"pq"}'), token[1], token[2]])
    with pytest.raises((AuthError, ValueError)):
        verify(built, forged)
    assert endpoint.call_count == fetches


@pytest.mark.parametrize("alg", ["ES256", "", None, "eddsa"], ids=repr)
def test_a_set_key_declaring_another_algorithm_verifies_nothing(
    respx_mock: respx.MockRouter, alg
) -> None:
    key = Key("set-kid")
    respx_mock.get(SSF_JWKS).mock(
        return_value=httpx.Response(200, json={"keys": [{**key.jwk(), "alg": alg}]})
    )
    with pytest.raises(SetVerificationError) as refused:
        receiver().verify_set(key.sign_set(claims()))
    assert refused.value.set_failure_reason is SetFailureReason.INVALID_KEY
