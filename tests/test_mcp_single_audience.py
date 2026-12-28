"""CONTRACT.md §28.5 rule 3: a guard with a resource metadata URL admits one audience."""

from __future__ import annotations

import pytest

from axiam_sdk._jwks import JwksVerifier
from axiam_sdk.management._errors import ValidationError

METADATA = "https://mcp.example.com/.well-known/oauth-protected-resource"
RESOURCE = "https://mcp.example.com"


@pytest.mark.parametrize(
    "audiences", [[RESOURCE, "axiam:user"], ["axiam:user", RESOURCE]], ids=["first", "second"]
)
def test_a_metadata_url_with_several_audiences_refuses_to_start(audiences: list[str]) -> None:
    with pytest.raises(ValidationError, match="expected_audience"):
        JwksVerifier(
            "https://iam.example.test",
            expected_audience=audiences,
            resource_metadata_url=METADATA,
        )


def test_one_audience_named_twice_is_one_audience() -> None:
    JwksVerifier(
        "https://iam.example.test",
        expected_audience=[RESOURCE, RESOURCE],
        resource_metadata_url=METADATA,
    )
