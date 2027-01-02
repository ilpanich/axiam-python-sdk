"""A revocation feed behind a private CA loads with the CA given to the feed (CONTRACT.md §10.4)."""

from __future__ import annotations

from pathlib import Path

from axiam_sdk import RevocationFeed
from tests.test_jwks import _make_ed25519_keypair_and_jwk
from tests.test_jwks_custom_ca import _JwksHttpsServer
from tests.test_mtls_client_cert import _MtlsPki


def test_the_feed_fetches_with_the_custom_ca_and_not_without(tmp_path: Path) -> None:
    pki = _MtlsPki(tmp_path)
    _, jwk = _make_ed25519_keypair_and_jwk("k")
    with _JwksHttpsServer(pki, jwk, require_client_cert=False) as server:
        trusting = RevocationFeed(server.base_url, custom_ca=str(pki.ca_path))
        plain = RevocationFeed(server.base_url)
        with_ca = trusting._fetch_once().failure
        without_ca = plain._fetch_once().failure
    # The server answers a JWKS, which is no revocation document: reaching that says TLS passed.
    assert with_ca == "not a SHA-256 revocation document"
    assert without_ca == "ConnectError"
