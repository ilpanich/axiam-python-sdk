"""A guard that refuses a token, or cannot fetch the keys, leaves a trace for the operator that
names no token (contract 1.76)."""

from __future__ import annotations

import logging

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from axiam_sdk._jwks import JwksVerifier
from axiam_sdk.django.middleware import AxiamAuthMiddleware
from axiam_sdk.fastapi import require_authenticated_user
from tests.test_local_verification_set import (  # also configures Django
    _make_ed25519_keypair_and_jwk,
    _sign,
    _verifier,
)


def _expired() -> tuple[JwksVerifier, str]:
    key, jwk = _make_ed25519_keypair_and_jwk("test-kid-1")
    verifier, _ = _verifier(jwk)
    return verifier, _sign(key, {"sub": "user-1", "tenant_id": "acme", "exp": 1})


def test_the_fastapi_guard_logs_a_refusal_without_the_token(
    caplog: pytest.LogCaptureFixture,
) -> None:
    verifier, token = _expired()
    app = FastAPI()
    guard = require_authenticated_user(verifier, "acme")

    @app.get("/")
    def root(user: object = Depends(guard)) -> None: ...

    with caplog.at_level(logging.INFO, logger="axiam_sdk"):
        response = TestClient(app).get("/", headers={"Authorization": f"Bearer {token}"})
    assert response.json() == {"detail": "invalid or expired token"}
    assert "a token was refused" in caplog.text
    assert token.split(".")[2] not in caplog.text


def test_the_django_guard_logs_a_refusal_without_the_token(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from django.test import RequestFactory

    verifier, token = _expired()
    middleware = AxiamAuthMiddleware(lambda request: None)  # type: ignore[arg-type,return-value]
    middleware._verifier = verifier
    request = RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {token}")
    with caplog.at_level(logging.INFO, logger="axiam_sdk"):
        response = middleware(request)
    assert response.status_code == 401
    assert "a token was refused" in caplog.text
    assert token.split(".")[2] not in caplog.text


def test_a_failed_key_fetch_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    key, _ = _make_ed25519_keypair_and_jwk("test-kid-1")
    verifier = JwksVerifier("https://axiam.example.test", accept_any_tenant_audience=True)

    def down() -> dict[str, object]:
        raise jwt.PyJWKClientConnectionError("transport detail: connection refused")

    verifier._client.fetch_data = down  # type: ignore[method-assign]
    token = _sign(key, {"sub": "user-1", "tenant_id": "acme", "exp": 9999999999})
    with caplog.at_level(logging.INFO), pytest.raises(Exception):  # noqa: B017
        verifier.verify_access_token(token, expected_tenant_id="acme")
    assert "the JWKS fetch failed (PyJWKClientConnectionError)" in caplog.text
    assert "connection refused" not in caplog.text
