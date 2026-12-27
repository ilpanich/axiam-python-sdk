"""Contract 1.75, final spec: revoking a registration token (H-063), the
backend's statement of the end user's address on a token exchange (§15.2 rule
11), the status an account had before a lock report, and the decoding of a body
from a server up to 1.7.1."""

from __future__ import annotations

from typing import Any

import pytest
import respx

from axiam_sdk import ACCESS_TOKEN_TYPE
from axiam_sdk.management import ConflictError, models
from tests._oidc_testkit import BASE_URL
from tests.management.test_model_notes import CONFIGS, config_body
from tests.management_support import EXAMPLE_ID, mount_json, with_client
from tests.test_token_exchange import (
    SUBJECT_TOKEN,
    TENANT_ID,
    _client,
    _exchange_response,
    _form_body,
    _mock_discovery,
)

TOKENS = "/api/v1/oauth2-clients/registration-tokens"


def test_a_registration_token_is_revoked() -> None:
    with with_client() as (router, client):
        route = mount_json(router, "DELETE", f"{TOKENS}/{EXAMPLE_ID}", 204, None)
        client.oauth2_clients.revoke_registration_token(EXAMPLE_ID)
        assert route.call_count == 1


def test_a_used_registration_token_is_a_conflict_sent_once() -> None:
    body = {"error": "conflict", "message": "The token has already been used"}
    with with_client() as (router, client):
        route = mount_json(router, "DELETE", f"{TOKENS}/{EXAMPLE_ID}", 409, body)
        with pytest.raises(ConflictError):
            client.oauth2_clients.revoke_registration_token(EXAMPLE_ID)
        assert route.call_count == 1


def test_a_revoked_token_lists_when_it_was_revoked() -> None:
    item: dict[str, Any] = {
        "id": EXAMPLE_ID,
        "tenant_id": EXAMPLE_ID,
        "name": "ci",
        "created_by": EXAMPLE_ID,
        "expires_at": "2026-12-28T00:00:00Z",
        "created_at": "2026-12-27T00:00:00Z",
        "revoked_at": "2026-12-27T01:00:00Z",
    }
    with with_client() as (router, client):
        mount_json(router, "GET", TOKENS, 200, [item])
        tokens = client.oauth2_clients.list_registration_tokens()
    assert tokens[0].revoked_at == "2026-12-27T01:00:00Z"


@pytest.mark.parametrize("client_ip", [None, "2001:db8::1"])
def test_client_ip_is_sent_once_and_only_when_given(
    client_ip: str | None, respx_mock: respx.MockRouter
) -> None:
    _mock_discovery(respx_mock)
    route = respx_mock.post(f"{BASE_URL}/oauth2/token").mock(return_value=_exchange_response())
    _client().token_exchange(
        subject_token=SUBJECT_TOKEN,
        subject_token_type=ACCESS_TOKEN_TYPE,
        tenant_id=TENANT_ID,
        client_ip=client_ip,
    )
    form = _form_body(route.calls[0].request)
    assert form.get("axiam_client_ip") == client_ip
    assert route.calls[0].request.content.count(b"axiam_client_ip") == (client_ip is not None)


async def test_client_ip_is_sent_by_the_async_client_too() -> None:
    with respx.mock as router:
        _mock_discovery(router)
        route = router.post(f"{BASE_URL}/oauth2/token").mock(return_value=_exchange_response())
        from axiam_sdk import AsyncAxiamClient
        from tests._oidc_testkit import CLIENT_ID, CLIENT_SECRET

        async with AsyncAxiamClient(
            base_url=BASE_URL, tenant_slug="acme", client_id=CLIENT_ID, client_secret=CLIENT_SECRET
        ) as client:
            await client.token_exchange(
                subject_token=SUBJECT_TOKEN,
                subject_token_type=ACCESS_TOKEN_TYPE,
                tenant_id=TENANT_ID,
                client_ip="192.0.2.7",
            )
        assert _form_body(route.calls[0].request)["axiam_client_ip"] == "192.0.2.7"


def test_a_lock_report_says_the_status_the_account_had() -> None:
    report = {
        "id": EXAMPLE_ID,
        "tenant_id": EXAMPLE_ID,
        "user_id": EXAMPLE_ID,
        "status": "open",
        "previous_address_restored": True,
        "change_id": EXAMPLE_ID,
        "changed_at": "2026-12-27T00:00:00Z",
        "reported_at": "2026-12-27T00:00:00Z",
        "old_email": "a@example.test",
        "new_email": "b@example.test",
        "email_restored": True,
        "lock_incomplete": False,
    }
    older = models.AccountLockReport.model_validate(report)
    assert older.previous_status is None
    report["previous_status"] = "PendingVerification"
    newer = models.AccountLockReport.model_validate(report)
    assert newer.previous_status == "PendingVerification"


def test_a_federation_listing_from_a_server_up_to_1_7_1_decodes() -> None:
    older = config_body()
    older.pop("manages_accounts", None)
    older["token_exchange"] = {
        k: v
        for k, v in older["token_exchange"].items()
        if k not in ("allowed_client_ids", "single_use")
    }
    with with_client() as (router, client):
        mount_json(
            router, "GET", CONFIGS, 200, {"items": [older], "total": 1, "offset": 0, "limit": 50}
        )
        page = client.federation.list_configs()
    got = page.items[0]
    assert got.manages_accounts is False
    assert got.token_exchange.allowed_client_ids == []
    assert got.token_exchange.single_use is False
