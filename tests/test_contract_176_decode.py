"""Contract 1.76: an answer that cannot be decoded raises ``NetworkError`` and repeats nothing of
it, and no line the SDK logs carries a control character from outside."""

from __future__ import annotations

import asyncio
import secrets
import traceback
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from axiam_sdk import NetworkError
from axiam_sdk.management import models
from tests.management_support import (
    BASE_URL,
    EXAMPLE_ID,
    mount_json,
    with_async_client,
    with_client,
)


def _marker() -> str:
    return "zq" + secrets.token_hex(12)


def _assert_holds_nothing(error: BaseException, marker: str) -> None:
    assert isinstance(error, NetworkError), type(error).__name__
    text = "".join(traceback.format_exception(error)) + repr(error)
    assert marker[:6] not in text
    assert error.__cause__ is None
    assert error.__context__ is None


_ANSWERS = [
    ("get_string", "GET", f"/api/v1/oauth2-clients/{EXAMPLE_ID}", lambda m: m),
    ("get_object", "GET", f"/api/v1/oauth2-clients/{EXAMPLE_ID}", lambda m: {"client_id": [m]}),
]


def _calls(client: Any) -> dict[str, Any]:
    return {
        "get_string": lambda: client.oauth2_clients.get(EXAMPLE_ID),
        "get_object": lambda: client.oauth2_clients.get(EXAMPLE_ID),
    }


@pytest.mark.parametrize(("name", "method", "path", "answer"), _ANSWERS)
def test_an_undecodable_management_answer_is_not_repeated(
    name: str, method: str, path: str, answer: Any
) -> None:
    marker = _marker()
    with with_client() as (router, client):
        mount_json(router, method, path, 200, answer(marker))
        with pytest.raises(NetworkError) as caught:
            _calls(client)[name]()
    _assert_holds_nothing(caught.value, marker)
    assert "oauth2_clients.get" in str(caught.value)


def test_the_async_client_repeats_nothing_either() -> None:
    marker = _marker()

    async def run() -> BaseException:
        async with with_async_client() as (router, client):
            mount_json(
                router,
                "GET",
                f"/api/v1/oauth2-clients/{EXAMPLE_ID}",
                200,
                {"client_id": [marker]},
            )
            try:
                await client.oauth2_clients.get(EXAMPLE_ID)
            except Exception as error:  # noqa: BLE001
                return error
        raise AssertionError("the call returned")

    _assert_holds_nothing(asyncio.run(run()), marker)


@pytest.mark.parametrize(
    "envelope",
    [
        lambda m: {"items": [m], "total": 1, "offset": 0, "limit": 1},
        lambda m: {"items": [], "total": m, "offset": 0, "limit": 1},
    ],
)
def test_an_undecodable_page_is_not_repeated(envelope: Any) -> None:
    marker = _marker()
    with with_client() as (router, client):
        mount_json(router, "GET", "/api/v1/oauth2-clients", 200, envelope(marker))
        with pytest.raises(NetworkError) as caught:
            client.oauth2_clients.list()
    _assert_holds_nothing(caught.value, marker)


def test_a_body_that_is_not_json_is_not_kept() -> None:
    marker = _marker()
    with with_client() as (router, client):
        router.get(f"{BASE_URL}/api/v1/oauth2-clients/{EXAMPLE_ID}").mock(
            return_value=httpx.Response(200, content=f'{{"client_secret":"{marker}'.encode())
        )
        with pytest.raises(NetworkError) as caught:
            client.oauth2_clients.get(EXAMPLE_ID)
    _assert_holds_nothing(caught.value, marker)


def test_an_undecodable_check_access_answer_is_not_repeated() -> None:
    marker = _marker()
    with with_client() as (router, client):
        mount_json(router, "POST", "/api/v1/authz/check", 200, {"allowed": marker})
        with pytest.raises(NetworkError) as caught:
            client.check_access("read", EXAMPLE_ID)
    _assert_holds_nothing(caught.value, marker)


@pytest.mark.parametrize(
    ("path", "call"),
    [
        ("/api/v1/auth/federation/providers", lambda c: c.sso_providers()),
        ("/.well-known/openid-configuration", lambda c: c.oidc_discover()),
    ],
)
def test_an_undecodable_protocol_answer_is_not_repeated(path: str, call: Any) -> None:
    marker = _marker()
    with with_client() as (router, client):
        router.get(url__startswith=f"{BASE_URL}{path}").mock(
            return_value=httpx.Response(200, json=marker)
        )
        with pytest.raises(NetworkError) as caught:
            call(client)
    _assert_holds_nothing(caught.value, marker)


def test_a_callers_own_invalid_model_does_not_quote_what_was_passed() -> None:
    marker = _marker()
    with pytest.raises(ValidationError) as caught:
        models.CreateOAuth2ClientRequest.model_validate({"name": [marker]})
    assert marker[:6] not in str(caught.value)
