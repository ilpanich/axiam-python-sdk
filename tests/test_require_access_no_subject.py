"""CONTRACT.md §11.2 rule 13: with no user id, `require_access` refuses without a call."""

from __future__ import annotations

from typing import Any

import pytest
from django.http import HttpRequest, JsonResponse
from django.test import RequestFactory
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from axiam_sdk._jwks import JwksVerifier
from axiam_sdk.fastapi import require_access
from tests.test_fastapi_require_access import RESOURCE_ID


class Authz:
    def __init__(self) -> None:
        self.calls = 0

    async def check_access(self, *_: Any, **__: Any) -> Any:
        self.calls += 1
        raise AssertionError("must not be asked")


def test_fastapi_require_access_refuses_an_empty_subject_without_a_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import axiam_sdk.fastapi as module

    async def nobody(*_: Any, **__: Any) -> Any:
        return module.AxiamUser(user_id="", tenant_id="acme", roles=[])

    monkeypatch.setattr(module, "_authenticate", nobody)
    authz = Authz()
    verifier = JwksVerifier("https://iam.example.test", expected_audience="axiam:user")
    api = FastAPI()
    guard = require_access(verifier, "acme", authz, "read", resource_id=RESOURCE_ID)

    @api.get("/doc")
    async def doc(user: Any = Depends(guard)) -> dict[str, str]:  # noqa: B008
        return {}

    assert TestClient(api).get("/doc").status_code == 403
    assert authz.calls == 0


def test_django_require_access_refuses_an_empty_subject_without_a_call() -> None:
    from axiam_sdk.django.middleware import AxiamUser
    from tests.test_django_decorators import require_access as django_require_access

    authz = Authz()

    def view(request: HttpRequest, **kwargs: Any) -> JsonResponse:
        return JsonResponse({})

    guarded = django_require_access(authz, "read", resource_param="doc_id")(view)
    request = RequestFactory().get("/")
    request.axiam_user = AxiamUser(user_id="", tenant_id="acme", roles=[])  # type: ignore[attr-defined]

    assert guarded(request, doc_id=RESOURCE_ID).status_code == 403
    assert authz.calls == 0
