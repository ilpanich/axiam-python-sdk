"""CONTRACT.md §34.15 (contract 1.71) -- ECDSA P-384 and P-521 keys.

``KeyAlgorithm`` gained ``EcdsaP384`` and ``EcdsaP521``. Clause (b) makes it an
**open** enumeration, exactly as §27.13 rule 2 made ``CertificateType`` one: a
value this SDK does not know decodes and is kept verbatim, so it cannot take a
whole certificate listing down with it. Clause (c): a request builder accepts
both new values, and an unknown value read from a response is never sent
back (§34.4 R-22). The §6.1 client-identity half of the clause (d) lives in
``test_mtls_client_cert.py``.
"""

from __future__ import annotations

import json
import uuid

import pytest

from axiam_sdk.management import models
from axiam_sdk.management._errors import ValidationError
from tests.management_support import (
    EXAMPLE_ID,
    ORG_ID,
    TENANT_ID,
    mount_json,
    with_async_client,
    with_client,
)

NEW_VALUES = ("EcdsaP384", "EcdsaP521")
"""The two values contract 1.71 adds."""

UNKNOWN = "MlDsa65"
"""A value no contract lists yet -- what a newer server might send."""


def _certificate(key_algorithm: str, **extra: object) -> dict[str, object]:
    """A ``Certificate`` wire fixture with the given ``key_algorithm``."""
    body: dict[str, object] = {
        "cert_type": "Device",
        "created_at": "2026-12-06T00:00:00Z",
        "fingerprint": "ab",
        "id": str(uuid.uuid4()),
        "issuer_ca_id": EXAMPLE_ID,
        "key_algorithm": key_algorithm,
        "metadata": {},
        "not_after": "2027-12-06T00:00:00Z",
        "not_before": "2026-12-06T00:00:00Z",
        "public_cert_pem": "pem",
        "status": "Active",
        "subject": "device-001",
        "tenant_id": TENANT_ID,
    }
    body.update(extra)
    return body


def _ca_certificate(key_algorithm: str, **extra: object) -> dict[str, object]:
    """A ``CaCertificate`` wire fixture with the given ``key_algorithm``."""
    body: dict[str, object] = {
        "created_at": "2026-12-06T00:00:00Z",
        "fingerprint": "cd",
        "id": str(uuid.uuid4()),
        "key_algorithm": key_algorithm,
        "not_after": "2036-12-06T00:00:00Z",
        "not_before": "2026-12-06T00:00:00Z",
        "organization_id": ORG_ID,
        "public_cert_pem": "pem",
        "status": "Active",
        "subject": "Acme Root CA",
    }
    body.update(extra)
    return body


def _page(items: list[dict[str, object]]) -> dict[str, object]:
    """A list envelope around ``items``."""
    return {"items": items, "total": len(items), "offset": 0, "limit": 50}


# ---------------------------------------------------------------------------
# (a) -- the generated type knows both values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "model",
    [
        models.CaCertificate,
        models.GeneratedCaCertificate,
        models.Certificate,
        models.GeneratedCertificate,
        models.CreateCaCertificateRequest,
        models.CreateCertificateRequest,
        models.CreateIntermediateCaRequest,
    ],
)
def test_every_key_algorithm_field_knows_the_two_new_values(model: type) -> None:
    """The regenerated models list both values among the known ones."""
    known = model._OPEN_ENUM_FIELDS["key_algorithm"]
    assert known == frozenset({"Rsa4096", "Ed25519", *NEW_VALUES})


# ---------------------------------------------------------------------------
# (b) -- open decoding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [*NEW_VALUES, UNKNOWN])
def test_a_certificate_decodes_every_key_algorithm(value: str) -> None:
    """A single ``Certificate`` decodes with each value, kept verbatim, and
    re-encodes to the same text."""
    decoded = models.Certificate.model_validate(_certificate(value))
    assert decoded.key_algorithm == value
    assert decoded.model_dump(by_alias=True)["key_algorithm"] == value


def test_certificates_list_survives_a_key_algorithm_this_sdk_does_not_know() -> None:
    """One certificate with an unknown algorithm must not take the whole page
    down with it (§34.15 (b), §27.13 rule 2)."""
    with with_client() as (router, client):
        mount_json(
            router,
            "GET",
            "/api/v1/certificates",
            200,
            _page([_certificate("EcdsaP384"), _certificate("EcdsaP521"), _certificate(UNKNOWN)]),
        )
        page = client.certificates.list()
    assert [c.key_algorithm for c in page.items] == ["EcdsaP384", "EcdsaP521", UNKNOWN]


@pytest.mark.asyncio
async def test_async_certificates_list_survives_an_unknown_key_algorithm() -> None:
    """The async client decodes the same page the same way."""
    async with with_async_client() as (router, client):
        mount_json(
            router,
            "GET",
            "/api/v1/certificates",
            200,
            _page([_certificate("EcdsaP521"), _certificate(UNKNOWN)]),
        )
        page = await client.certificates.list()
    assert [c.key_algorithm for c in page.items] == ["EcdsaP521", UNKNOWN]


def test_ca_certificates_list_survives_an_unknown_key_algorithm() -> None:
    """``CaCertificate`` listings decode openly too."""
    with with_client() as (router, client):
        mount_json(
            router,
            "GET",
            f"/api/v1/organizations/{ORG_ID}/ca-certificates",
            200,
            _page(
                [
                    _ca_certificate("EcdsaP384"),
                    _ca_certificate("EcdsaP521"),
                    _ca_certificate(UNKNOWN),
                ]
            ),
        )
        page = client.ca_certificates.list()
    assert [c.key_algorithm for c in page.items] == ["EcdsaP384", "EcdsaP521", UNKNOWN]


def test_generated_certificates_decode_the_new_values() -> None:
    """The one-shot ``Generated*`` responses carry the new values as well."""
    leaf = models.GeneratedCertificate.model_validate(
        _certificate("EcdsaP384", private_key_pem="k")
    )
    assert leaf.key_algorithm == "EcdsaP384"
    ca = models.GeneratedCaCertificate.model_validate(
        _ca_certificate("EcdsaP521", private_key_pem="k")
    )
    assert ca.key_algorithm == "EcdsaP521"


# ---------------------------------------------------------------------------
# (c) -- request builders accept both; an unknown decoded value is never sent
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", NEW_VALUES)
def test_certificates_generate_sends_the_new_values(value: str) -> None:
    """``certificates.generate`` accepts both values and puts them on the wire
    unchanged -- no client-side refusal."""
    with with_client() as (router, client):
        route = mount_json(
            router,
            "POST",
            "/api/v1/certificates",
            201,
            _certificate(value, private_key_pem="k"),
        )
        generated = client.certificates.generate(
            models.CreateCertificateRequest(
                cert_type="Server",
                issuer_ca_id=EXAMPLE_ID,
                key_algorithm=value,
                subject="api.lakeside.internal",
                validity_days=90,
            )
        )
    assert json.loads(route.calls.last.request.content)["key_algorithm"] == value
    assert generated.key_algorithm == value


@pytest.mark.parametrize("value", NEW_VALUES)
def test_ca_requests_accept_the_new_values(value: str) -> None:
    """The CA-side request bodies accept both values too."""
    ca = models.CreateCaCertificateRequest(
        key_algorithm=value, subject="Acme Root CA", validity_days=3650
    ).to_wire()
    assert ca["key_algorithm"] == value
    intermediate = models.CreateIntermediateCaRequest(
        key_algorithm=value,
        parent_ca_id=EXAMPLE_ID,
        subject="Acme Tenant CA",
        validity_days=365,
    ).to_wire()
    assert intermediate["key_algorithm"] == value


def test_an_unknown_decoded_key_algorithm_is_never_sent() -> None:
    """R-22: copying an unknown value from a response into a request is refused
    locally, and no request is made."""
    decoded = models.Certificate.model_validate(_certificate(UNKNOWN))
    with with_client() as (router, client):
        route = mount_json(router, "POST", "/api/v1/certificates", 201, _certificate("Ed25519"))
        with pytest.raises(ValidationError, match="never sent"):
            client.certificates.generate(
                models.CreateCertificateRequest(
                    cert_type="Device",
                    issuer_ca_id=EXAMPLE_ID,
                    key_algorithm=decoded.key_algorithm,
                    subject="device-002",
                    validity_days=90,
                )
            )
        assert route.call_count == 0, "an unknown value is never sent"
