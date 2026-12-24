"""Sign-in of the client that asks AXIAM for decisions, shared by the guard examples.

``require_access`` checks the *request's user* with ``subject_id``. The server admits that only
from a signed-in **service account** holding ``authz:check_as``; an OAuth2 client's own token is
not admitted on the authorization check. ``login_client_credentials`` returns its token without
adopting it in this SDK, so the service account signs in with its certificate (§6.1,
``authenticate_device``; see ``device_mtls_provisioning.py`` for how to bind one).

Set ``AXIAM_CLIENT_CERT`` and ``AXIAM_CLIENT_KEY`` to the PEM files.

The device token has no refresh token, so the client signs in again before it expires. When that
fails, the old token runs out and every check is refused: the guards fail closed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from axiam_sdk import AsyncAxiamClient, AxiamClient

#: Sign in again after this share of the token's lifetime, and retry a failure this soon.
RENEW_AFTER = 0.8
RETRY_SECONDS = 5.0

_log = logging.getLogger("examples.service_account")


def certificate() -> dict[str, str]:
    """``client_cert``/``client_key`` for the client's constructor, or nothing when unset (the
    sign-in then refuses before any request)."""
    cert = os.environ.get("AXIAM_CLIENT_CERT")
    key = os.environ.get("AXIAM_CLIENT_KEY")
    if not cert or not key:
        return {}
    return {"client_cert": Path(cert).read_text(), "client_key": Path(key).read_text()}


@asynccontextmanager
async def signed_in(client: AsyncAxiamClient) -> AsyncIterator[None]:
    """Sign ``client`` in and keep it signed in. Raises, so that nothing starts serving, when the
    first sign-in fails."""
    token = await client.authenticate_device()

    async def renew(expires_in: float) -> None:
        delay = expires_in * RENEW_AFTER
        while True:
            await asyncio.sleep(delay)
            try:
                delay = (await client.authenticate_device()).expires_in * RENEW_AFTER
            except Exception:  # noqa: BLE001 - keep trying; checks fail closed meanwhile
                _log.exception("service-account sign-in failed")
                delay = RETRY_SECONDS

    task = asyncio.create_task(renew(token.expires_in))
    try:
        yield
    finally:
        task.cancel()


def keep_signed_in(client: AxiamClient) -> None:
    """The same for the sync client: sign in now (raising on failure), then on a daemon timer."""

    def schedule(delay: float) -> None:
        timer = threading.Timer(delay, renew)
        timer.daemon = True
        timer.start()

    def renew() -> None:
        try:
            schedule(client.authenticate_device().expires_in * RENEW_AFTER)
        except Exception:  # noqa: BLE001 - keep trying; checks fail closed meanwhile
            _log.exception("service-account sign-in failed")
            schedule(RETRY_SECONDS)

    schedule(client.authenticate_device().expires_in * RENEW_AFTER)
