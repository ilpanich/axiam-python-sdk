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

**Confirming a change (contract 1.75).** ``start_provider_link``,
``unlink_provider`` and accepting a link offer need one proof: the current
password, or the token of a new sign-in at a provider that is already linked.
``LinkProof`` holds exactly one of the two. ``list_my_provider_links`` says
which the account has (``step_up``). The SDK never asks for a step-up by itself
after a ``403``.

**Link offers (contract 1.75, §38.3).** A sign-in through a provider that is
refused because an account with that address exists raises ``AuthzError`` with a
``link_offer``. The application shows who would be linked, has the person sign
in in the ordinary way on the same client, and then accepts. The SDK does
neither the sign-in nor the accept by itself.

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

from pydantic import BaseModel, SecretStr

from axiam_sdk._decode import reads_answer
from axiam_sdk._errors import AuthzError, error_from_http_status
from axiam_sdk._paths import path_segment
from axiam_sdk._second_factor import SecondFactorProof, proof_members

if TYPE_CHECKING:  # pragma: no cover - typing only
    import httpx

    from axiam_sdk._session import _Session

__all__ = [
    "FederationLinkResult",
    "LinkProof",
    "LinkableProvider",
    "LinkedProvider",
    "MyProviderLinks",
    "ProviderLinkOffer",
    "ProviderLinkStart",
    "ProviderLinkStepUp",
]


def callback_members(callback_config_id: str | None, iss: str | None) -> dict[str, str]:
    """The §12.1 rule 12e members the caller gave, unchanged: the provider whose callback
    address the browser came back to, and the ``iss`` parameter of that return."""
    given = {"callback_config_id": callback_config_id, "iss": iss}
    return {name: value for name, value in given.items() if value is not None}


class LinkProof:
    """What confirms a change to the account's provider links: the current password, or
    the step-up token of ``complete_provider_link_step_up``. It holds exactly one of the
    two, and shows neither in ``repr()``."""

    __slots__ = ("_member", "_value")

    def __init__(self, member: str, value: SecretStr | str) -> None:
        """Use :meth:`password` or :meth:`step_up_token`."""
        self._member = member
        self._value = value if isinstance(value, SecretStr) else SecretStr(value)

    @staticmethod
    def password(password: SecretStr | str) -> LinkProof:
        """The caller's current password (sent as ``current_password``)."""
        return LinkProof("current_password", password)

    @staticmethod
    def step_up_token(token: SecretStr | str) -> LinkProof:
        """The token of a step-up at a provider (sent as ``step_up_token``). It is good
        for one start, native link, unlink or accept of this session."""
        return LinkProof("step_up_token", token)

    def __repr__(self) -> str:
        """Name no member and show no value."""
        return "LinkProof(**********)"

    def _body(self) -> dict[str, str]:
        """The one member to put into the request body."""
        return {self._member: self._value.get_secret_value()}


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
    can_step_up: bool | None = None
    """Whether a new sign-in at this provider can confirm a change (contract 1.75).
    ``None`` from an older server means unknown, not ``False``."""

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
    step_up: str | None = None
    """How the account confirms a change (contract 1.75): ``password``, ``provider``,
    ``unavailable`` or a method added later. ``None`` from an older server."""
    first_password: str | None = None
    """With ``step_up="unavailable"``: how the account can get a password --
    ``reset_mail``, ``verify_email_first``, ``administrator`` or a route added
    later."""
    managed: bool = False
    """``True`` when a provider manages the accounts it signs in: the account changes none
    of its links itself, and those calls are refused with ``reason_code``
    ``managed_by_provider``. Only an administrator can change them (an invitation still
    works, so nothing is refused locally). ``False`` from a server that does not send it."""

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


class ProviderLinkStepUp(BaseModel):
    """``complete_provider_link_step_up``: the token that takes the password's place."""

    step_up_token: SecretStr
    """Pass it as ``LinkProof.step_up_token``."""
    expires_in_secs: int

    model_config = {"frozen": True, "hide_input_in_errors": True}


class ProviderLinkOffer(BaseModel):
    """``get_provider_link_offer``: who is about to be linked, as the provider said it.

    Show the person both ``external_name`` (when present) and ``external_account``: the
    account's address is that of the existing account too, so alone it does not show
    whose provider account this is. An offer does not mean that the account has a
    password."""

    provider_name: str
    provider_kind: str
    federation_config_id: str
    external_account: str
    external_name: str | None = None
    email: str
    """The address, to fill in on the sign-in page."""
    org_slug: str
    tenant_slug: str | None = None
    """Absent for the organization's own scope."""
    expires_in_secs: int

    model_config = {"frozen": True}


def _federation_sign_in_failure(response: httpx.Response, operation: str) -> Exception:
    """The error of a refused sign-in through a provider: the §2 mapping, with the link
    offer of a ``409`` (CONTRACT.md §38.3)."""
    error = error_from_http_status(
        response.status_code, f"{operation} request failed", response=response
    )
    if response.status_code == 409 and isinstance(error, AuthzError):
        try:
            body = response.json()
        except ValueError:
            body = None
        offer = body.get("link_offer") if isinstance(body, dict) else None
        if isinstance(offer, str) and offer:
            error.link_offer = SecretStr(offer)
    return error


def _expose(value: SecretStr | str) -> str:
    """Unwrap a ``SecretStr`` at the point of handing it to the transport."""
    return value.get_secret_value() if isinstance(value, SecretStr) else value


class _FederationLinksMixin:
    """Request builders and response parsers shared by the sync and async clients."""

    _session: _Session

    _FL_LIST = "/api/v1/users/me/federation-links"
    _FL_START = "/api/v1/users/me/federation-links/start"
    _FL_COMPLETE = "/api/v1/users/me/federation-links/complete"
    _FL_STEP_UP_START = "/api/v1/users/me/federation-links/step-up/start"
    _FL_STEP_UP_COMPLETE = "/api/v1/users/me/federation-links/step-up/complete"
    _FL_OFFER = "/api/v1/auth/federation/link-offer"
    _FL_OFFER_DECLINE = "/api/v1/auth/federation/link-offer/decline"
    _FL_OFFER_COMPLETE = "/api/v1/users/me/federation-links/offer/complete"

    @staticmethod
    def _link_proof_start_body(
        federation_config_id: str,
        redirect_uri: str,
        proof: LinkProof,
        invitation_token: SecretStr | str | None,
        factor_proof: SecondFactorProof | None = None,
    ) -> dict[str, Any]:
        """``StartFederationLinkRequest`` with the proof's one member."""
        body: dict[str, Any] = {
            "federation_config_id": federation_config_id,
            "redirect_uri": redirect_uri,
            **proof._body(),
            **proof_members(factor_proof=factor_proof),
        }
        if invitation_token is not None:
            body["invitation_token"] = _expose(invitation_token)
        return body

    @staticmethod
    def _link_offer_body(
        offer: SecretStr | str,
        proof: LinkProof | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> dict[str, Any]:
        """The offer, with the proof's member when there is one."""
        return {
            "offer": _expose(offer),
            **(proof._body() if proof else {}),
            **proof_members(factor_proof=factor_proof),
        }

    @reads_answer("start_provider_link")
    def _parse_step_up(self, response: Any) -> ProviderLinkStepUp:
        """Parse a step-up completion."""
        if response.status_code != 200:
            raise self._link_failure(response, "complete_provider_link_step_up")
        return ProviderLinkStepUp.model_validate(response.json())

    @reads_answer("start_provider_link")
    def _parse_link_offer(self, response: Any) -> ProviderLinkOffer:
        """Parse a ``LinkOfferResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, "get_provider_link_offer")
        return ProviderLinkOffer.model_validate(response.json())

    def _parse_declined(self, response: Any) -> None:
        """A decline answers ``204``, also when the offer is already gone."""
        if response.status_code not in (200, 204):
            raise self._link_failure(response, "decline_provider_link_offer")

    @staticmethod
    def _link_start_body(
        federation_config_id: str,
        redirect_uri: str,
        current_password: SecretStr | str,
        invitation_token: SecretStr | str | None,
        factor_proof: SecondFactorProof | None = None,
    ) -> dict[str, Any]:
        """``StartFederationLinkRequest``; ``invitation_token`` is omitted when not given."""
        body: dict[str, Any] = {
            "federation_config_id": federation_config_id,
            "redirect_uri": redirect_uri,
            **proof_members(current_password, factor_proof=factor_proof),
        }
        if invitation_token is not None:
            body["invitation_token"] = _expose(invitation_token)
        return body

    @staticmethod
    def _link_complete_body(
        state: str,
        code: SecretStr | str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> dict[str, Any]:
        """``CompleteFederationLinkRequest``."""
        return {"state": state, "code": _expose(code), **callback_members(callback_config_id, iss)}

    @staticmethod
    def _link_unlink_body(
        current_password: SecretStr | str, factor_proof: SecondFactorProof | None = None
    ) -> dict[str, Any]:
        """``UnlinkFederationLinkRequest``, sent as the body of the ``DELETE``."""
        return proof_members(current_password, factor_proof=factor_proof)

    @classmethod
    def _link_path(cls, link_id: str) -> str:
        """``/api/v1/users/me/federation-links/{link_id}``."""
        return f"{cls._FL_LIST}/{path_segment(link_id, 'link_id', 'unlink_my_federation')}"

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

    @reads_answer("list_my_provider_links")
    def _parse_my_links(self, response: Any) -> MyProviderLinks:
        """Parse a ``MyFederationLinksResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, "list_my_provider_links")
        return MyProviderLinks.model_validate(response.json())

    @reads_answer("start_provider_link")
    def _parse_link_start(
        self, response: Any, operation: str = "start_provider_link"
    ) -> ProviderLinkStart:
        """Parse a ``StartFederationLinkResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, operation)
        return ProviderLinkStart.model_validate(response.json())

    @reads_answer("complete_provider_link")
    def _parse_link_result(self, response: Any, operation: str) -> FederationLinkResult:
        """Parse a ``FederationLinkResultResponse``."""
        if response.status_code != 200:
            raise self._link_failure(response, operation)
        return FederationLinkResult.model_validate(response.json())

    def _parse_unlinked(self, response: Any, operation: str = "unlink_provider") -> None:
        """An unlink answers ``204``."""
        if response.status_code not in (200, 204):
            raise self._link_failure(response, operation)
