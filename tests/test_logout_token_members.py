"""CONTRACT.md §12.7.3 rule 5: a `sid` or `sub` that is present is a non-empty string."""

from __future__ import annotations

from typing import Any

import pytest
import respx

from axiam_sdk import AuthError
from tests._oidc_testkit import make_logout_token_claims, sign_id_token
from tests.test_logout import _fixture as logout_fixture


@pytest.mark.parametrize(
    "members",
    [
        {"sub": ""},
        {"sid": ""},
        {"sid": "", "sub": None},
        {"sid": 7},
        {"sid": "null"},
        {"sub": "null"},
    ],
    ids=str,
)
def test_an_unusable_sid_or_sub_refuses_the_logout_token(
    respx_mock: respx.MockRouter, members: dict[str, Any]
) -> None:
    client, key, kid = logout_fixture(respx_mock)
    # `None` omits a member in the testkit; "null" stands for an explicit JSON null.
    body = make_logout_token_claims(**members)
    body.update({k: None for k, v in members.items() if v == "null"})
    with pytest.raises(AuthError):
        client.verify_logout_token(sign_id_token(key, kid, body))
