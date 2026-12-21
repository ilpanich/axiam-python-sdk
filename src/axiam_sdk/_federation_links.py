"""Linking a sign-in provider to an existing account — CONTRACT.md §38.

Three ways exist to attach a federated identity to an account that already
exists and whose owner is signed in; this SDK ships the first (a person in a
browser) and, through the generated §27 surface, the second (an administrator's
invitation, ``users.invite_provider_link``). The third, a native app presenting
an ID token, is a MAY for this SDK and is not provided.

**Console sign-in only (§38.1 rule 9).** Every operation here requires the
token of a console sign-in -- ``login()`` and the other first-party sign-ins. A
token minted for an OAuth2 client (every one from §12, §14, §33 or §37) is
refused ``403``, and this SDK does **not** try another credential it holds when
that happens: the ``403`` is raised as it is. An application that signed its
user in with a §37 native sign-in cannot link a second provider through these
operations; it sends the user to the AXIAM console.

**The SDK does not run the browser leg (§38.1 rule 11).** ``start_provider_link``
returns an ``authorize_url`` and a ``state``; the application sends the browser
there, and at its ``redirect_uri`` callback passes the returned ``state`` and
``code`` to ``complete_provider_link``. The SDK never opens the URL, follows a
redirect, makes PKCE or a nonce, or validates ``redirect_uri``.

**One cookie jar from start to completion (§38.1 rule 10).** The start response
sets the browser-binding cookie and the completion is refused ``401`` without
it. Start and complete a link on the **same client**: its §4 cookie jar carries
the cookie between the two calls.

**No retry, no fallback (§38.1 rule 12).** None of these requests is retried on
``400``/``401``/``403``/``409``/``429``, and none goes through the §9 refresh
guard, so a request carrying ``current_password`` is sent exactly once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from pydantic import BaseModel, SecretStr

from axiam_sdk._errors import error_from_http_status

if TYPE_CHECKING:  # pragma: no cover - typing only
    from axiam_sdk._session import _Session

__all__ = [
    "FederationLinkResult",
    "LinkableProvider",
    "LinkedProvider",
    "MyProviderLinks",
    "ProviderLinkStart",
]


class LinkedProvider(BaseModel):
    """One provider identity linked to the caller's account (``LinkedProviderResponse``)."""

    id: str
    federation_config_id: str
    provider_name: str
    provider_kind: str
    """Decoded openly (§27.13 rule 2): a kind this SDK does not know is kept as sent."""
    external_account: str
    """The provider account that is linked, as its owner can recognise it: the
    email the provider reported, or its subject masked to the last four
    characters. Show it to the person before calling a link done (§38.1 rule 13)."""
    external_email: str | None = None
    created_at: str

    model_config = {"frozen": True}


class LinkableProvider(BaseModel):
    """A provider the caller's tenant offers for linking (``LinkableProviderResponse``)."""

    id: str
    provider_name: str
    provider_kind: str
    """Decoded openly: ``google``, ``apple``, ``github``, ``generic_oidc`` and
    kinds added later."""
    protocol: str
    """Decoded openly: ``OidcConnect``, ``OAuth2``, ``Saml`` and protocols added later."""
    linkable_in_browser: bool
    linkable_with_native_token: bool

    model_config = {"frozen": True}


class MyProviderLinks(BaseModel):
    """``list_my_provider_links``: the caller's links and the providers they could add."""

    links: list[LinkedProvider]
    providers: list[LinkableProvider]

    model_config = {"frozen": True}


class ProviderLinkStart(BaseModel):
    """``start_provider_link``: where to send the browser, and the state to bring back."""

    authorize_url: str
    """The provider's authorization URL. The application sends the browser here."""
    state: str
    """Keep it to recognise this link at the callback; pass it to ``complete_provider_link``."""
    expires_in_secs: int

    model_config = {"frozen": True}


class FederationLinkResult(BaseModel):
    """``complete_provider_link``: the link, and whether it already existed."""

    link: LinkedProvider
    """The link. Surface ``link.external_account`` to the person (§38.1 rule 13)."""
    already_linked: bool
    """``True`` when the identity was already linked to the caller and nothing was
    written. A success, not an error (§38.1 rule 12)."""

    model_config = {"frozen": True}


def _expose(value: SecretStr | str) -> str:
    """Unwrap a ``SecretStr`` at the point of handing it to the transport."""
    return value.get_secret_value() if isinstance(value, SecretStr) else value


class _FederationLinksMixin:
    """Request builders and response parsers shared by the sync and async clients."""

    _session: _Session

    _FL_LIST = "/api/v1/users/me/federation-links"
    _FL_START = "/api/v1/users/me/federation-links/start"
    _FL_COMPLETE = "/api/v1/users/me/federation-links/complete"

    @staticmethod
    def _link_start_body(
        federation_config_id: str,
        redirect_uri: str,
        current_password: SecretStr | str,
        invitation_token: SecretStr | str | None,
    ) -> dict[str, Any]:
        """``StartFederationLinkRequest``; ``invitation_token`` is omitted when not given."""
        body: dict[str, Any] = {
            "federation_config_id": federation_config_id,
            "redirect_uri": redirect_uri,
            "current_password": _expose(current_password),
        }
        if invitation_token is not None:
            body["invitation_token"] = _expose(invitation_token)
        return body

    @staticmethod
    def _link_complete_body(state: str, code: SecretStr | str) -> dict[str, Any]:
        """``CompleteFederationLinkRequest``."""
        return {"state": state, "code": _expose(code)}

    @staticmethod
    def _link_unlink_body(current_password: SecretStr | str) -> dict[str, Any]:
        """``UnlinkFederationLinkRequest``, sent as the body of the ``DELETE``."""
        return {"current_password": _expose(current_password)}

    @classmethod
    def _link_path(cls, link_id: str) -> str:
        """``/api/v1/users/me/federation-links/{link_id}``."""
        return f"{cls._FL_LIST}/{quote(link_id, safe='')}"

    @staticmethod
    def _link_failure(response: Any, operation: str) -> Exception:
        """Map a refused link response per §38.2, once.

        ``400`` is a ``NetworkError``, ``401`` an ``AuthError``, ``403`` and
        ``409`` an ``AuthzError``, ``404`` the §27 not-found error and ``429``
        the §3 rate-limit ``NetworkError``. The message names the operation and
        the status only: no request value, and not the response body.
        """
        from axiam_sdk.management._errors import NotFoundError

        if response.status_code == 404:
            return NotFoundError(
                operation, f"{operation}: not found (or not visible to this account)"
            )
        return error_from_http_status(
            response.status_code, f"{operation} failed", response=response
        )

    def _parse_my_links(self, response: Any) -> MyProviderLinks:
        """Parse a ``MyFederationLinksResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, "list_my_provider_links")
        return MyProviderLinks.model_validate(response.json())

    def _parse_link_start(self, response: Any) -> ProviderLinkStart:
        """Parse a ``StartFederationLinkResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, "start_provider_link")
        return ProviderLinkStart.model_validate(response.json())

    def _parse_link_result(self, response: Any, operation: str) -> FederationLinkResult:
        """Parse a ``FederationLinkResultResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, operation)
        return FederationLinkResult.model_validate(response.json())

    def _parse_unlinked(self, response: Any) -> None:
        """An unlink answers ``204``."""
        if response.status_code not in (200, 204):
            raise self._link_failure(response, "unlink_provider")
