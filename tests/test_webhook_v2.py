"""Webhook signature v2 (CONTRACT.md §13, contract 1.75), driven by the shared vectors in
``tests/fixtures``, which are copied unchanged."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from axiam_sdk.webhook import WebhookEvent, WebhookVerifyError, verify_webhook

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "webhook-signature-vectors.json").read_text()
)
CASES = {case["name"]: case for case in VECTORS["cases"]}


def _run(case: dict[str, Any], header: str | None = None) -> WebhookEvent:
    return verify_webhook(
        case["secret"],
        case["signature_header"] if header is None else header,
        bytes.fromhex(case["body_hex"]),
        tolerance=VECTORS["tolerance_secs"],
        now=datetime.fromtimestamp(case["now"], UTC),
        require_v2=case["require_v2"],
        delivery_id=case["delivery_header"],
        event_type=case["event_header"],
    )


def test_there_are_17_vectors() -> None:
    assert len(CASES) == 17


@pytest.mark.parametrize("name", list(CASES))
def test_vector(name: str) -> None:
    case = CASES[name]
    if case["expect"] == "reject":
        with pytest.raises(WebhookVerifyError):
            _run(case)
        return
    event = _run(case)
    assert event.signature_version == case["signed_by"]
    if case["signed_by"] == "v2":
        assert event.delivery_id == case["delivery_header"]
        assert event.event_type == case["event_header"]
    else:
        assert event.delivery_id is None
        assert event.event_type == "user.created"


MIXED = CASES["mixed"]
T, V1, V2 = MIXED["signature_header"].split(",")
WRONG_V1 = "v1=" + "00" * 32
WRONG_V2 = "v2=" + "00" * 64


def test_only_the_second_of_two_v1_matches() -> None:
    assert _run(CASES["v1_only_default"], f"{T},{WRONG_V1},{V1}").signature_version == "v1"


def test_only_the_second_of_two_v2_matches() -> None:
    assert _run(MIXED, f"{T},{V1},{WRONG_V2},{V2}").signature_version == "v2"


def test_a_value_that_does_not_decode_does_not_stop_the_others() -> None:
    assert _run(MIXED, f"{T},{V1},v2=zz,v2=ab,{V2}").signature_version == "v2"
    assert _run(CASES["v1_only_default"], f"{T},v1=zz,{V1}").signature_version == "v1"


@pytest.mark.parametrize(
    ("delivery", "event"),
    [
        ("", "user.created"),
        ("a b", "user.created"),
        ("x" * 129, "user.created"),
        (MIXED["delivery_header"], ""),
        (MIXED["delivery_header"], "x" * 256),
        (MIXED["delivery_header"], "user.créated"),
    ],
)
def test_unsignable_header_values_are_refused_although_v1_matches(
    delivery: str, event: str
) -> None:
    with pytest.raises(WebhookVerifyError):
        _run({**MIXED, "delivery_header": delivery, "event_header": event})


def test_one_header_value_alone_leaves_v1() -> None:
    event = _run({**MIXED, "event_header": None})
    assert (event.signature_version, event.delivery_id) == ("v1", None)


@pytest.mark.parametrize("t", ["-1", "+1785700000", "1_785_700_000", "9" * 400, "9" * 5000])
def test_t_that_is_not_a_usable_number_is_a_typed_refusal(t: str) -> None:
    with pytest.raises(WebhookVerifyError):
        _run(MIXED, f"t={t},{V1},{V2}")


@pytest.mark.parametrize("header", [f"{T},{WRONG_V1}", f"{T},{V1},{WRONG_V2}"])
def test_a_failed_comparison_names_neither_signature_nor_secret(header: str) -> None:
    body = bytes.fromhex(MIXED["body_hex"])
    expected_v1 = hmac.new(
        MIXED["secret"].encode(), f"{MIXED['now']}.".encode() + body, hashlib.sha256
    ).hexdigest()
    with pytest.raises(WebhookVerifyError) as caught:
        _run(MIXED, header)
    text = f"{caught.value!s} {caught.value!r} {caught.value.args}"
    for value in (expected_v1, V2.removeprefix("v2="), MIXED["secret"]):
        assert value not in text
