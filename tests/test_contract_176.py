"""Contract 1.76 (AXIAM 1.9.0): a JWKS with two keys, discovery without the signing-algorithm
members, the new optional members, personal data in debug output, and path parameters."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import grpc
import httpx
import pytest
import respx

from axiam_sdk import NetworkError
from axiam_sdk._jwks import JwksVerifier
from axiam_sdk._models import OidcConfiguration
from axiam_sdk.grpc._tls import build_channel_credentials
from axiam_sdk.management import models, set_directory_config
from tests._oidc_testkit import (
    BASE_URL,
    FakeJwksEndpoint,
    discovery_document,
    make_ed25519_keypair_and_jwk,
    make_logout_token_claims,
)
from tests.management_support import EXAMPLE_ID, mount_json, with_async_client, with_client
from tests.test_local_verification_set import _make_ed25519_keypair_and_jwk

TENANT = "acme"


def _signed(private_key: Any, kid: str, claims: dict[str, Any], typ: str = "at+jwt") -> str:
    import jwt
    from cryptography.hazmat.primitives import serialization

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return jwt.encode(claims, pem, algorithm="EdDSA", headers={"kid": kid, "typ": typ})


def test_a_jwks_with_two_keys_accepts_both_and_refuses_an_unlisted_one() -> None:
    """§12.4 rule 2: selection is by ``kid``, never by position."""
    first, first_jwk = make_ed25519_keypair_and_jwk("first")
    second, second_jwk = make_ed25519_keypair_and_jwk("second")
    unlisted, _ = _make_ed25519_keypair_and_jwk("unlisted")
    verifier = JwksVerifier(BASE_URL, accept_any_tenant_audience=True)
    endpoint = FakeJwksEndpoint([first_jwk, second_jwk])
    verifier._client.fetch_data = endpoint._fetch_data  # type: ignore[method-assign]
    claims = {"sub": "user-1", "tenant_id": TENANT, "exp": int(time.time()) + 600}

    for key, kid in ((second, "second"), (first, "first")):
        got = verifier.verify_access_token(_signed(key, kid, claims), expected_tenant_id=TENANT)
        assert got["sub"] == "user-1"
    assert endpoint.call_count == 1
    with pytest.raises(Exception, match="(?i)kid|key"):
        verifier.verify_access_token(
            _signed(unlisted, "unlisted", claims), expected_tenant_id=TENANT
        )
    assert endpoint.call_count <= 2, "at most one re-fetch for an unknown kid"
    logout = _signed(second, "second", make_logout_token_claims(), typ="logout+jwt")
    assert verifier.verify_logout_token_signature(logout)["sid"]


_SIGNING_ALG_MEMBERS = (
    "token_endpoint_auth_signing_alg_values_supported",
    "revocation_endpoint_auth_signing_alg_values_supported",
    "introspection_endpoint_auth_signing_alg_values_supported",
    "backchannel_authentication_request_signing_alg_values_supported",
)


def test_discovery_without_the_four_signing_alg_members_decodes() -> None:
    doc = discovery_document()
    for member in _SIGNING_ALG_MEMBERS:
        doc.pop(member, None)
    config = OidcConfiguration.model_validate(doc)
    assert all(getattr(config, member) is None for member in _SIGNING_ALG_MEMBERS)


_REPORT = {
    "id": EXAMPLE_ID,
    "tenant_id": EXAMPLE_ID,
    "user_id": EXAMPLE_ID,
    "status": "open",
    "previous_address_restored": True,
    "change_id": EXAMPLE_ID,
    "changed_at": "2026-12-27T00:00:00Z",
    "reported_at": "2026-12-27T00:00:00Z",
    "old_email": "old-person@example.test",
    "new_email": "new-person@example.test",
    "current_email": "current-person@example.test",
    "lock_incomplete": False,
}


def test_an_absent_address_history_reads_as_empty() -> None:
    assert models.AccountLockReport.model_validate(_REPORT).address_history == []


def test_no_address_of_a_lock_report_is_in_debug_output() -> None:
    history = [
        {
            "changed_at": "2026-12-20T00:00:00Z",
            "old_email": "first-person@example.test",
            "new_email": "old-person@example.test",
        }
    ]
    report = models.AccountLockReport.model_validate({**_REPORT, "address_history": history})
    assert report.address_history[0].old_email == "first-person@example.test"
    for rendered in (repr(report), str(report), repr(report.address_history)):
        assert "person@" not in rendered
    assert "old-person@example.test" in report.model_dump_json(), "the data itself is kept"


_DIRECTORY = {
    "id": EXAMPLE_ID,
    "tenant_id": EXAMPLE_ID,
    "enabled": True,
    "kind": "active_directory",
    "url": "ldaps://ad.example.test",
    "start_tls": False,
    "bind_dn": "cn=svc",
    "base_dn": "dc=example,dc=test",
    "user_filter": "(sAMAccountName={username})",
    "user_attribute_map": {
        "username": "sAMAccountName",
        "email": "mail",
        "display_name": "displayName",
        "external_id": "objectGUID",
    },
    "group_member_attribute": "memberOf",
    "group_nesting_depth": 2,
    "group_mappings": [],
    "jit_provisioning": False,
    "sync_interval_secs": 3600,
    "trust_anchors_pem": [],
    "bind_secret_set": True,
    "created_at": "2026-12-27T00:00:00Z",
    "updated_at": "2026-12-27T00:00:00Z",
}


def _directory(**more: Any) -> models.DirectoryConfig:
    return models.DirectoryConfig.model_validate({**_DIRECTORY, **more})


def test_a_read_modify_write_keeps_the_link_deletion_grace() -> None:
    body = set_directory_config(_directory(link_deletion_grace_days=0)).to_wire()
    assert body["link_deletion_grace_days"] == 0


def test_a_directory_without_the_grace_decodes_and_sends_no_key() -> None:
    older = _directory()
    assert older.link_deletion_grace_days is None
    assert "link_deletion_grace_days" not in set_directory_config(older).to_wire()


def test_an_update_with_zero_grace_sends_exactly_it() -> None:
    body = models.UpdateDirectoryConfig(link_deletion_grace_days=0).to_wire()
    assert body == {"link_deletion_grace_days": 0}


@pytest.mark.parametrize("kind", ["", ".", ".."])
def test_a_path_parameter_that_would_change_the_route_is_refused(kind: str) -> None:
    with with_client() as (router, client):
        before = len(router.calls)
        with pytest.raises(NetworkError):
            client.email_templates.get_org(kind)
        with pytest.raises(NetworkError):
            client.email_templates.delete_org(kind)
        assert len(router.calls) == before


def test_a_path_parameter_is_one_segment() -> None:
    with with_client() as (router, client):
        route = router.get(url__regex=r".*/email-templates/.*").mock(
            return_value=httpx.Response(404, json={"error": "not_found"})
        )
        with pytest.raises(Exception, match="not found"):
            client.email_templates.get_org("a/../b?c#d")
        assert route.calls[0].request.url.raw_path.endswith(b"/email-templates/a%2F..%2Fb%3Fc%23d")


@pytest.mark.parametrize("resource_id", ["..", "."])
def test_a_resource_set_id_cannot_leave_its_route(resource_id: str) -> None:
    from axiam_sdk import AxiamClient

    with respx.mock(assert_all_called=False) as router:
        client = AxiamClient(base_url=BASE_URL, tenant_slug=TENANT)
        with pytest.raises(NetworkError):
            client.uma_read_resource("x" * 8, resource_id=resource_id)
        assert not router.calls


# --- §12.1 / §27.18 (b): a rotation ends the account's token --------------------------------

ACCOUNT = "44444444-4444-4444-8444-444444444444"
OTHER_ACCOUNT = "55555555-5555-4555-8555-555555555555"
ROTATED = {"client_id": "sa_x", "client_secret": "rotated", "id": ACCOUNT}


def _token_for(subject: str) -> str:
    claims = {"sub": subject, "exp": 9999999999}
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"e30.{payload}.sig"


def _hold(client: Any, subject: str) -> str:
    from pydantic import SecretStr

    token = _token_for(subject)
    client._session.adopt_bearer_credential(SecretStr(token))
    return token


@pytest.mark.parametrize(("rotated", "kept"), [(ACCOUNT, False), (OTHER_ACCOUNT, True)])
def test_rotating_the_held_accounts_secret_drops_the_token(rotated: str, kept: bool) -> None:
    with with_client() as (router, client):
        token = _hold(client, ACCOUNT.upper())
        mount_json(
            router,
            "POST",
            f"/api/v1/service-accounts/{rotated}/rotate-secret",
            200,
            ROTATED,
        )
        roles = mount_json(router, "GET", f"/api/v1/service-accounts/{ACCOUNT}/roles", 200, [])
        client.service_accounts.rotate_secret(rotated)
        if kept:
            client.service_accounts.list_roles(ACCOUNT)
            assert roles.calls[0].request.headers["Authorization"] == f"Bearer {token}"
        else:
            with pytest.raises(Exception, match="(?i)sign|log ?in|auth"):
                client.service_accounts.list_roles(ACCOUNT)
            assert not roles.calls, "the ended token was sent again"


async def test_the_async_client_drops_the_token_too() -> None:
    async with with_async_client() as (router, client):
        _hold(client, ACCOUNT)
        mount_json(
            router,
            "POST",
            f"/api/v1/service-accounts/{ACCOUNT}/rotate-secret",
            200,
            ROTATED,
        )
        await client.service_accounts.rotate_secret(ACCOUNT)
        assert client._session.bearer_token is None


def test_a_refused_rotation_keeps_the_token() -> None:
    with with_client() as (router, client):
        _hold(client, ACCOUNT)
        mount_json(
            router,
            "POST",
            f"/api/v1/service-accounts/{ACCOUNT}/rotate-secret",
            403,
            {"error": "authorization_denied"},
        )
        with pytest.raises(Exception, match="service_accounts.rotate_secret"):
            client.service_accounts.rotate_secret(ACCOUNT)
        assert client._session.bearer_token is not None


def test_register_finish_reads_the_algorithm() -> None:
    from tests.test_webauthn import (
        CREDENTIAL_WIRE,
        REGISTRATION_RESPONSE,
        STATE_TOKEN,
        W,
        _client,
        _signed_in,
    )

    with respx.mock as router:
        router.post(f"{W}/register/finish").mock(
            return_value=httpx.Response(201, json={**CREDENTIAL_WIRE, "algorithm": "ML-DSA-X"})
        )
        credential = _signed_in(_client()).webauthn_register_finish(
            state_token=STATE_TOKEN, credential_name="laptop", response=REGISTRATION_RESPONSE
        )
    assert credential.algorithm == "ML-DSA-X"


# --- gRPC ``custom_ca`` takes what the other transports take -------------------------------


def test_grpc_takes_the_ca_as_pem_text_or_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    roots: list[object] = []
    monkeypatch.setattr(
        grpc, "ssl_channel_credentials", lambda **kwargs: roots.append(kwargs["root_certificates"])
    )
    pem = "-----BEGIN CERTIFICATE-----\n" + "A" * 4000 + "\n-----END CERTIFICATE-----\n"
    build_channel_credentials(pem)
    build_channel_credentials(pem.encode())
    assert roots == [pem.encode(), pem.encode()]


@pytest.mark.parametrize("value", ["not-armoured " + "A" * 4000, b"not-armoured"])
def test_grpc_ca_errors_do_not_repeat_the_value(value: str | bytes) -> None:
    with pytest.raises((OSError, ValueError)) as excinfo:
        build_channel_credentials(value)
    assert "armoured" not in str(excinfo.value) and "AAAA" not in str(excinfo.value)
