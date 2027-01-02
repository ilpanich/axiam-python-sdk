"""CONTRACT.md §18.1 rule 4: a call on a closed client is the SDK's own error, never a reopening."""

from __future__ import annotations

import inspect
from typing import Any

import httpx
import pytest
import respx

from axiam_sdk import AsyncAxiamClient, AxiamClient, NetworkError

BASE_URL = "https://axiam.example"
ID = "00000000-0000-4000-8000-000000000001"

CALLS: dict[str, dict[str, Any]] = {
    "device_authorize": {},
    "introspect": {"token": "t"},
    "login_client_credentials": {},
    "logout_url": {"id_token": "t"},
    "oidc_discover": {},
    "oidc_exchange": {"code": "c", "code_verifier": "v", "redirect_uri": "r", "nonce": "n"},
    "revoke": {"token": "t"},
    "sso_providers": {},
    "sso_start": {"federation_config_id": ID, "redirect_uri": "r"},
    "sso_start_oauth2": {"federation_config_id": ID, "redirect_uri": "r"},
    "uma_delete_resource": {"pat": "p", "resource_id": ID},
    "uma_list_resources": {"pat": "p"},
    "verify_logout_token": {"token": "t"},
}


def _options() -> dict[str, Any]:
    return {
        "base_url": BASE_URL,
        "org_id": ID,
        "tenant_slug": ID,
        "client_id": "c",
        "client_secret": "s",
    }


def _arguments(method: Any, given: dict[str, Any]) -> dict[str, Any]:
    """Only what the signature knows, so that a renamed parameter fails as a missing one."""
    return {
        name: value for name, value in given.items() if name in inspect.signature(method).parameters
    }


@pytest.mark.parametrize("used_before", [False, True])
@pytest.mark.parametrize("name", CALLS)
def test_a_closed_client_sends_nothing(name: str, used_before: bool) -> None:
    client = AxiamClient(**_options())
    if used_before:
        _ = client._session.sync_client
    client.close()
    method = getattr(client, name)
    with respx.mock(assert_all_called=False) as router:
        router.route().mock(return_value=httpx.Response(200, json={}))
        with pytest.raises(NetworkError, match="client is closed"):
            method(**_arguments(method, CALLS[name]))
        assert not router.calls


@pytest.mark.parametrize("used_before", [False, True])
@pytest.mark.parametrize("name", CALLS)
async def test_a_closed_async_client_sends_nothing(name: str, used_before: bool) -> None:
    client = AsyncAxiamClient(**_options())
    if used_before:
        _ = client._session.async_client
    await client.aclose()
    method = getattr(client, name)
    with respx.mock(assert_all_called=False) as router:
        router.route().mock(return_value=httpx.Response(200, json={}))
        with pytest.raises(NetworkError, match="client is closed"):
            await method(**_arguments(method, CALLS[name]))
        assert not router.calls
