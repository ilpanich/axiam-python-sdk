"""Send one hostile value through the FastAPI and Django guards (§11.2 rule 16)."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from typing import Any

from django.test import RequestFactory
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._models import AccessResult
from axiam_sdk.django.decorators import require_access as django_require_access
from axiam_sdk.django.middleware import AxiamAuthMiddleware
from axiam_sdk.fastapi import require_access

# Importing it configures Django's settings.
from tests.test_django_middleware import _make_ed25519_keypair_and_jwk, _sign_eddsa_token

_ISSUER = "https://axiam.example.test"


class _Allow:
    """An authorization client that allows whatever reaches it."""

    def check_access(self, *_args: Any, **_kwargs: Any) -> AccessResult:
        return AccessResult(allowed=True)


class _AsyncAllow:
    async def check_access(self, *_args: Any, **_kwargs: Any) -> AccessResult:
        return AccessResult(allowed=True)


def _guarded(where: str, value: bytes) -> Iterator[tuple[int, Any]]:
    """The status and body each guard answers for ``value`` placed at ``where``."""
    private, jwk = _make_ed25519_keypair_and_jwk("guard-kid")
    now = int(time.time())
    valid = _sign_eddsa_token(
        private,
        "guard-kid",
        {"sub": "u", "tenant_id": "acme", "iat": now, "exp": now + 300, "iss": _ISSUER},
    ).encode()
    token = value if where != "resource_id" else valid
    if where == "session_cookie":
        headers = [(b"cookie", b"axiam_access=" + token)]
    else:
        headers = [(b"authorization", b"Bearer " + token)]
    resource = value.decode("utf-8", "surrogateescape")

    verifier = JwksVerifier(_ISSUER, accept_any_tenant_audience=True)
    verifier._client.fetch_data = lambda: {"keys": [jwk]}  # type: ignore[method-assign]

    app = FastAPI()
    guard = require_access(
        verifier,
        "acme",
        _AsyncAllow(),  # type: ignore[arg-type]
        "read",
        resolver=lambda _request: resource,
    )

    @app.get("/r", dependencies=[Depends(guard)])
    async def read() -> None:
        """Only reached when admitted."""

    answer = TestClient(app).get("/r", headers=headers)
    yield answer.status_code, answer.json()

    middleware = AxiamAuthMiddleware(lambda _request: None)
    middleware._verifier = verifier
    middleware._configured_tenant = "acme"
    request = RequestFactory().get("/r")
    if where == "session_cookie":
        request.COOKIES["axiam_access"] = token.decode("latin-1")
    else:
        request.META["HTTP_AUTHORIZATION"] = "Bearer " + token.decode("latin-1")
    refused = middleware(request)
    if refused is None:
        view = django_require_access(_Allow(), "read")(lambda _request, **_kw: None)  # type: ignore[arg-type]
        refused = view(request, pk=resource)
    yield refused.status_code, json.loads(refused.content)
