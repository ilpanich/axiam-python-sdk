"""AsyncAxiamClient — the AXIAM SDK's dedicated async REST surface (SDK-Q08).

A SEPARATE class from the sync :class:`~axiam_sdk.AxiamClient` (D-01/D-19,
CONTRACT.md §1 note on SDK-Q08's ruling): exposes the canonical operation
names (``login``, ``verify_mfa``, ``refresh``, ``logout``, ``check_access``,
``can``, ``batch_check``) as ``async def`` — NOT as ``async_*`` twins on the
sync client. Shares :class:`axiam_sdk._client._AxiamClientBase`'s
construction/body-building/response-parsing logic (one ``_Session``: cookie
jar, CSRF state, tenant/org context, refresh guard) with ``AxiamClient``; only
the transport (async httpx client) and the single-flight async refresh-guard
call path are specific to this class. Mirrors ``the Go SDK's client.go`` +
``the Go SDK's login.go`` + ``the Go SDK's authz.go``, adapted to Python's async idiom.
"""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, cast

import httpx
from pydantic import SecretStr

from axiam_sdk import _send_mark
from axiam_sdk._account import MfaEnrollment, PasswordResetContext
from axiam_sdk._authz_limits import require_within_limits
from axiam_sdk._ciba import (
    CIBA_SLOW_DOWN_INCREMENT_SECONDS,
    DEFAULT_CIBA_INTERVAL_SECONDS,
    AsyncCibaClock,
    AsyncSystemCibaClock,
    CibaDelivery,
    CibaInitiateResponse,
    CibaRequestSigner,
    ciba_poll_error,
    initiate_form,
    initiate_members,
    initiate_response,
    local_expiry,
    mark_terminal,
    poll_form,
    poll_step,
)
from axiam_sdk._client import (
    ACCESS_COOKIE,
    BATCH_CHECK_PATH,
    CHECK_PATH,
    DEVICE_AUTH_PATH,
    EPOCH_EXTENSION,
    LOGIN_PATH,
    MFA_VERIFY_PATH,
    OPAQUE_LOGIN_FINISH_PATH,
    OPAQUE_LOGIN_START_PATH,
    OPAQUE_REGISTER_START_PATH,
    TOKEN_EXTENSION,
    _AxiamClientBase,
    _expose_token,
    changes_credentials,
)
from axiam_sdk._decision_memo import memo_key
from axiam_sdk._decode import decode
from axiam_sdk._errors import (
    AuthError,
    NetworkError,
    error_from_http_status,
    error_from_oauth2_response,
    network_error_from_transport,
)
from axiam_sdk._federation_links import (
    FederationLinkResult,
    LinkProof,
    MyProviderLinks,
    ProviderLinkOffer,
    ProviderLinkStart,
    ProviderLinkStepUp,
    callback_members,
)
from axiam_sdk._models import (
    AccessCheck,
    AccessResult,
    AuthorizationRequest,
    BatchCheckResult,
    DeviceAuthorization,
    DeviceToken,
    ExchangedToken,
    FederationProviderList,
    IntrospectionResult,
    LoginResult,
    OidcConfiguration,
    OidcTokenSet,
    PushedAuthorizationRequest,
    RequestedPermission,
    RequestingPartyToken,
    ResourceSet,
    SsoCompleteResult,
    SsoStartResult,
    VerifiedLogoutToken,
)
from axiam_sdk._oidc import (
    DISCOVERY_PATH,
    SSO_CALLBACK_PATH,
    SSO_HANDOFF_PATH,
    SSO_OAUTH2_CALLBACK_PATH,
    SSO_OAUTH2_START_PATH,
    SSO_PROVIDERS_PATH,
    SSO_START_PATH,
    PollSchedule,
    _expose_secret,
    _refresh_flight_key,
)
from axiam_sdk._registration import (
    ClientRegistration,
    check_registration_uri,
    decode_registration,
    registration_error,
    registration_request,
)
from axiam_sdk._retry import retry_async, status_is_retryable
from axiam_sdk._second_factor import SecondFactorProof, proof_members
from axiam_sdk._webauthn import (
    WebauthnChallenge,
    WebauthnCredential,
    WebauthnLoginResult,
    WebauthnWorkspace,
)
from axiam_sdk.management.ops import AsyncManagementNamespaces


class AsyncAxiamClient(_AxiamClientBase, AsyncManagementNamespaces):
    """The AXIAM SDK's dedicated async REST entry point (CONTRACT.md §1-§10,
    SDK-Q08).

    ``await client.login(...)`` returns a typed
    :class:`~axiam_sdk._models.LoginResult` with ``mfa_required`` (SC#1) — the
    same contract as the sync :class:`~axiam_sdk.AxiamClient`, on its own
    dedicated async object. Constructing both an ``AxiamClient`` and an
    ``AsyncAxiamClient`` against the same ``base_url``/``tenant_slug`` gives
    each its own independent ``_Session`` (cookie jar, CSRF state, refresh
    guard) — the two classes do NOT share session state with each other, only
    each shares consistently within its own sync or async call path.
    """

    # ------------------------------------------------------------------
    # Lifecycle (D-19)
    # ------------------------------------------------------------------

    async def __aenter__(self) -> AsyncAxiamClient:
        """Async context-manager entry — returns ``self`` (D-19); no
        separate setup beyond what ``__init__`` already did."""
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        """Async context-manager exit — always calls :meth:`aclose`,
        regardless of whether the ``async with`` block raised (D-19)."""
        await self.aclose()

    async def aclose(self) -> None:
        """Release this client's local resources (D-19, CONTRACT.md §18).

        Idempotent — calling it twice is not an error. Cleanup runs from error
        paths, and an error path that itself raises hides the original failure.

        **This does not log out.** §18.1 rule 5: shutting down a client releases
        *local* resources and never reaches the network. The server-side session
        deliberately outlives the client object, which is what lets a process
        restart and resume; an ``aclose()`` that logged out would silently end
        every user's session on each deploy. Call :meth:`logout` first if
        ending the session is what you want.

        After this returns, any operation on the client raises ``NetworkError``
        rather than silently reconnecting.
        """
        self._closed = True
        self._decision_memo.clear()
        await self._session.aclose()

    # ------------------------------------------------------------------
    # acting tenant (CONTRACT.md §5.2 rule 1, contract 1.51)
    # ------------------------------------------------------------------

    def acting_tenant(self, tenant_id: str) -> AsyncAxiamClient:
        """A handle to this client that acts on ``tenant_id`` — CONTRACT.md
        §5.2 rule 1 (contract 1.51).

        Synchronous — it performs no I/O, only a client-side gate — and
        otherwise identical to :meth:`axiam_sdk.AxiamClient.acting_tenant`:
        the returned handle shares session, cookie jar, refresh guard,
        telemetry and decision memo with ``self``, and differs only in the
        ``X-Axiam-Tenant`` it sends. See that method's docstring for the
        gating rules and what the header does and does not reach.

        Raises:
            NetworkError: if ``tenant_id`` is not a UUID.
            AuthzError: per :meth:`axiam_sdk.AxiamClient.acting_tenant`.
        """
        normalized = self._check_acting_tenant_gate(tenant_id)
        handle = copy.copy(self)
        handle._acting_tenant = normalized
        return handle

    def clear_acting_tenant(self) -> AsyncAxiamClient:
        """A handle to this client that sends **no** ``X-Axiam-Tenant``. See
        :meth:`axiam_sdk.AxiamClient.clear_acting_tenant`."""
        handle = copy.copy(self)
        handle._acting_tenant = None
        return handle

    # ------------------------------------------------------------------
    # mTLS device login (CONTRACT.md §6.1 rules 6-10, contract 1.51)
    # ------------------------------------------------------------------

    @changes_credentials
    async def authenticate_device(self) -> DeviceToken:
        """``POST /api/v1/auth/device`` (CONTRACT.md §6.1) — the mTLS device
        login. See :meth:`axiam_sdk.AxiamClient.authenticate_device` for the
        full contract; this is its async twin."""
        self._ensure_open()
        self._reachable_only_with_client_cert("authenticate_device")
        request = self._session.async_client.build_request("POST", DEVICE_AUTH_PATH)
        # See AxiamClient.authenticate_device: this call mints the bearer
        # credential, so it must withhold the jar itself rather than rely
        # on _apply_bearer_credential, which only fires once one is held.
        request.headers["Cookie"] = ""
        response = await self._rest_send_async(request)
        return self._handle_device_auth_response(response)

    # ------------------------------------------------------------------
    # login / verify_mfa
    # ------------------------------------------------------------------

    @changes_credentials
    async def login(self, email: str, password: str) -> LoginResult:
        """``POST /api/v1/auth/login`` (CONTRACT.md §1). Returns a typed
        :class:`LoginResult`; check ``mfa_required`` before assuming the
        session is established (SC#1)."""
        self._ensure_open()
        self._on_credential_change()
        request = self._session.async_client.build_request(
            "POST", LOGIN_PATH, json=self._login_body(email, password)
        )
        response = await self._rest_send_async(request)
        return self._handle_login_response(response)

    @changes_credentials
    async def login_opaque(self, username_or_email: str, password: str) -> LoginResult:
        """OPAQUE login (CONTRACT.md §23) — the password never leaves this process.

        The async twin of :meth:`AxiamClient.login_opaque`; see that method for
        the full contract — including what the ``login/start`` response's
        ``mode`` field decides after a failed exchange (§23.4 rule 7): under
        ``"optional"`` this retries over :meth:`login` and returns that call's
        outcome, and under ``"required"``, an unrecognised value or no ``mode``
        at all it raises :class:`AuthError` and retries nothing. Returns the
        same :class:`LoginResult` as :meth:`login`, including the
        ``mfa_required`` case.

        The key-stretching function runs on the event loop thread and blocks it:
        Argon2id at 19 MiB by default is tens to hundreds of milliseconds. In a
        server handling other requests concurrently, wrap the call in
        :func:`asyncio.to_thread`.
        """
        from ._opaque import OpaqueLoginStart, start_login

        self._ensure_open()
        self._on_credential_change()

        exchange = start_login(password)

        request = self._session.async_client.build_request(
            "POST",
            OPAQUE_LOGIN_START_PATH,
            json=self._opaque_login_start_body(username_or_email, exchange.ke1),
        )
        response = await self._rest_send_async(request)
        if response.status_code != httpx.codes.OK:
            raise self._opaque_start_error(response, "login/start")
        started = decode("login_opaque", lambda r: OpaqueLoginStart.from_wire(r.json()), response)

        try:
            ke3 = self._opaque_finish_login(exchange, started, password)
        except AuthError:
            # §23.4 rule 7, decided identically to the sync client — the shared
            # `allows_password_fallback` is what keeps the two from drifting.
            if not started.allows_password_fallback:
                raise
            return await self.login(username_or_email, password)

        request = self._session.async_client.build_request(
            "POST",
            OPAQUE_LOGIN_FINISH_PATH,
            json={"opaque_session": started.opaque_session, "ke3": ke3},
        )
        response = await self._rest_send_async(request)
        # §23.2: the same 200/202/403 union as `login`, the pending MFA setup included.
        if response.status_code not in (httpx.codes.OK, httpx.codes.ACCEPTED) and not (
            response.status_code == httpx.codes.FORBIDDEN
            and self._mfa_setup_required(response) is not None
        ):
            raise error_from_http_status(response.status_code, "OPAQUE login/finish failed")
        return self._handle_login_response(response)

    async def opaque_enrollment(self, password: str) -> dict[str, Any]:
        """Build a registration record for *password*, sealed against the tenant
        this client is **acting on**.

        The async twin of :meth:`AxiamClient.opaque_enrollment`; see that method
        for the full contract, including why the caller's *own* password change
        wants :meth:`opaque_enrollment_for_self` instead.
        """
        return await self._enroll(password, None)

    async def opaque_enrollment_for_self(self, password: str) -> dict[str, Any]:
        """Build a registration record for the **caller's own** new password,
        sealed against the tenant the caller's account lives in.

        The async twin of :meth:`AxiamClient.opaque_enrollment_for_self`; see
        that method for the full contract (CONTRACT.md §5.2.2 rule 2).
        """
        with self._session.lock:
            tenant_id, epoch = self._principal_tenant_id, self._session.credential_epoch
        if tenant_id is None:
            raise NetworkError(
                "OPAQUE: no principal tenant is known yet — sign in before "
                "building a registration record for your own password"
            )
        return await self._enroll(password, tenant_id, epoch)

    async def _enroll(
        self, password: str, principal_tenant_id: str | None, epoch: int | None = None
    ) -> dict[str, Any]:
        """The shared body of the two enrolment methods; they differ only in the
        tenant the record is sealed against."""
        from ._opaque import KsfParams, start_registration

        self._ensure_open()
        exchange = start_registration(password)

        request = self._session.async_client.build_request(
            "POST",
            OPAQUE_REGISTER_START_PATH,
            json=self._opaque_register_start_body(exchange.request, principal_tenant_id),
        )
        if epoch is not None:
            request.extensions.update(_send_mark.pinned_to(epoch))
        response = await self._rest_send_async(request)
        if response.status_code != httpx.codes.OK:
            raise self._opaque_start_error(response, "register/start")
        started = decode("opaque_enrollment", lambda r: r.json(), response)

        return {
            "opaque_session": started["opaque_session"],
            "registration_record": exchange.finish(
                password, started["registration_response"], KsfParams.from_wire(started)
            ),
        }

    @changes_credentials
    async def verify_mfa(self, mfa_token: Any, code: str) -> LoginResult:
        """``POST /api/v1/auth/mfa/verify`` (CONTRACT.md §1) — completes the
        two-phase flow started by :meth:`login` when ``mfa_required`` was
        true."""
        self._ensure_open()
        self._on_credential_change()
        request = self._session.async_client.build_request(
            "POST", MFA_VERIFY_PATH, json=self._mfa_verify_body(mfa_token, code)
        )
        response = await self._rest_send_async(request)
        return self._handle_login_response(response)

    # ------------------------------------------------------------------
    # refresh — exactly one literal /api/v1/auth/refresh POST, routed
    # through the single-flight guard (Pitfall 4, §9.3)
    # ------------------------------------------------------------------

    async def refresh(self) -> None:
        """``POST /api/v1/auth/refresh`` (CONTRACT.md §1), routed through
        the shared single-flight guard (§9) so concurrent 401s collapse
        into exactly one in-flight refresh call. A 401 on the refresh call
        itself is ``AuthError`` with no retry (§9.3, Pitfall 4)."""
        self._ensure_open()
        self._on_credential_change()
        self._session.bind_to_sender()
        # A request refused for a token that has been renewed since it was sent is repeated with
        # the new one; asking for a second refresh would waste a rotation.
        sender = _send_mark.current.get()
        if sender is not None and self._session.renewed_at > sender.sent_at:
            return
        # Set when a 401 asked for this refresh: a refresh that already settled serves it only
        # if the refused request carried an earlier token. An explicit refresh finds nothing
        # here and always goes to the wire (§9 rule 6(d)).
        refused = _send_mark.refused.get()
        epoch = refused.epoch if refused else self._session.refresh_epoch()
        observed_access = self._session.cookie_value(ACCESS_COOKIE)
        if not observed_access:
            raise AuthError("no access token to refresh — call login() first")

        tenant_id, org_id = self._refresh_identifiers(observed_access)
        # D-15: diagnostic-only, never a token value. Off by default
        # (NullHandler); integrates with the consuming app's logging config.
        self._logger.debug("axiam_sdk: token refresh triggered")
        await self._session.refresh_guard.refresh_if_needed_async(
            refused.token if refused else None,
            lambda: self._do_refresh_async(tenant_id, org_id, epoch),
        )

    async def _do_refresh_async(self, tenant_id: str, org_id: str, epoch: int) -> dict[str, Any]:
        """Perform the actual ``POST /api/v1/auth/refresh`` call — the
        ``do_refresh`` closure passed to
        :meth:`~axiam_sdk.token.refresh_guard.RefreshGuard.refresh_if_needed_async`
        by :meth:`refresh`. Not called directly by SDK users; always routed
        through the single-flight guard so concurrent 401s collapse into
        one in-flight call (§9)."""
        # A session ended since the caller asked is an AuthError, whatever ended it.
        self._session.require_current(epoch)
        # The literal /api/v1/auth/refresh path is required so the
        # Path-scoped axiam_refresh cookie attaches (Pitfall 4).
        request = self._session.async_client.build_request(
            "POST", "/api/v1/auth/refresh", json=self._refresh_body(tenant_id, org_id)
        )
        self._apply_acting_tenant(request)
        self._apply_bearer_credential(request)
        # The last step before the send: one session's refresh never carries another's cookie.
        flight = self._session.sending_refresh(epoch)
        try:
            response = await self._session.send_refresh_async(request)
        except BaseException as exc:
            self._session.refresh_failed(epoch, flight, exc)
            if isinstance(exc, httpx.TransportError):
                self._session.require_current(epoch)
            raise
        flight.set_result(response)
        return self._commit_refresh(epoch, response)

    # ------------------------------------------------------------------
    # logout
    # ------------------------------------------------------------------

    async def logout(self) -> None:
        """``POST /api/v1/auth/logout`` (CONTRACT.md §1).

        The client holds nothing of the session from the start of the call, whatever the
        server answers. An expired or refused access token is renewed once, privately, so
        that the session also ends at the server (§9 rule 9). Only a ``204`` is success: a
        refused refresh raises like any other failure. After an error, do not tell the person
        that they are signed out.

        Raises:
            AuthError: if there was no session, or the server refused the logout.
            NetworkError: for any other failure: the session may still be live at the server.
        """
        self._ensure_open()
        try:
            steps = self._logout_steps()
            reply: Any = None
            error: BaseException | None = None
            while True:
                try:
                    kind, arg = steps.send(reply) if error is None else steps.throw(error)
                except StopIteration:
                    return
                reply = error = None
                try:
                    if kind == "send":
                        reply = await self._session.exchange_async(
                            self._session.bare_async_client, arg
                        )
                    else:
                        waiter = asyncio.wrap_future(arg)
                        waiter.add_done_callback(lambda done: done.cancelled() or done.exception())
                        reply = await asyncio.wait_for(
                            asyncio.shield(waiter), self._session.deadline
                        )
                except BaseException as exc:  # noqa: BLE001 - handed to the steps
                    error = exc
        except (httpx.HTTPError, TimeoutError) as exc:
            # §2: a connection, TLS or timeout failure is a NetworkError, never the
            # transport library's own exception.
            raise network_error_from_transport("logout", exc) from None

    # ------------------------------------------------------------------
    # REST authz: check_access / can / batch_check
    # ------------------------------------------------------------------

    async def check_access(
        self,
        action: str,
        resource_id: str,
        scope: str | None = None,
        *,
        subject_id: str | None = None,
    ) -> AccessResult:
        """``POST /api/v1/authz/check`` (CONTRACT.md §1).

        ``subject_id`` (CONTRACT.md §11.2), when supplied, checks the given
        subject's permissions rather than this client's own — the caller
        must hold ``authz:check_as`` server-side. This is what the
        declarative ``require_access`` helper (§11) passes to check the
        *request's* authenticated user rather than this client's own
        (often service-account) session.
        """
        self._ensure_open()
        require_within_limits("check_access", [(action, scope)])
        # §17: consult the memo first. Disabled by default, in which case this
        # is one dict lookup that always misses.
        key = memo_key(action, resource_id, scope, subject_id, self._acting_tenant)
        memoized = self._decision_memo.get(key)
        if memoized is not None:
            assert isinstance(memoized, AccessResult)
            return memoized

        body = self._access_check_body(action, resource_id, scope, subject_id)
        epoch = self._session.credential_epoch
        wire = await self._authz_post_async(CHECK_PATH, body, operation="check_access")
        result = decode("check_access", lambda w: AccessResult(**w), wire)

        # Only a decision the server actually returned is memoized: reaching
        # here means success, so §17.1 rule 7's ban on caching a failure is
        # structural rather than a check that could be forgotten.
        with self._session.lock:
            if epoch == self._session.credential_epoch:
                self._decision_memo.set(key, result)
        return result

    async def can(self, action: str, resource_id: str, scope: str | None = None) -> bool:
        """Alias for ``check_access`` returning only the allowed boolean
        (CONTRACT.md §1 note, browser/UI scenarios)."""
        result = await self.check_access(action, resource_id, scope)
        return result.allowed

    async def batch_check(self, checks: list[AccessCheck]) -> list[AccessResult]:
        """``POST /api/v1/authz/check/batch`` (CONTRACT.md §1) — results
        returned in the same order as ``checks``."""
        require_within_limits("batch_check", [(c.action, c.scope) for c in checks])
        body = {"checks": [c.model_dump(exclude_none=True) for c in checks]}
        wire = await self._authz_post_async(BATCH_CHECK_PATH, body, operation="batch_check")
        return decode("batch_check", lambda w: BatchCheckResult(**w).results, wire)

    async def _authz_post_async(
        self, path: str, body: dict[str, Any], *, operation: str
    ) -> dict[str, Any]:
        """POST an authz request body to *path* under the §16 retry policy.

        The call is a ``POST`` but changes no server state, so it is
        retry-eligible: §16.2's test is "changes no server state", NOT "is a
        GET". Gating on the verb would exclude the single most important
        operation this policy covers.

        The §9.3 refresh-then-retry-once on a 401 is a *different* mechanism and
        stays inside one §16 attempt: a 401 means the token expired, which
        refreshing fixes, and neither backing off nor counting it against the
        transport-failure budget would make sense.
        """
        epoch = self._session.credential_epoch
        return await retry_async(
            lambda attempt: self._authz_post_async_once(path, body, operation, attempt, epoch),
            operation=operation,
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
        )

    async def _authz_post_async_once(
        self, path: str, body: dict[str, Any], operation: str, attempt: int, epoch: int
    ) -> dict[str, Any]:
        """One §16 attempt, with its §19 request pair."""
        self._session.require_same_session(epoch, attempt)
        self._require_signed_in()
        request = self._session.async_client.build_request("POST", path, json=body)
        request.extensions[EPOCH_EXTENSION] = epoch
        with self._telemetry.request(operation, "POST", path, attempt) as span:
            response = await self._rest_send_async(request)

            # CONTRACT.md §6.1 rule 5 / CONTRACT 1.52 N4.5: a device
            # credential is never refreshed, on either transport. Leaving
            # `response` as the server's own 401 when one is held means the
            # status check below raises with the SERVER's message, never
            # the refresh guard's "no access token to refresh".
            if (
                response.status_code == httpx.codes.UNAUTHORIZED
                and self._session.bearer_token is None
            ):
                response = await self._retry_after_refresh_async(request)

            span.status = response.status_code
            if response.status_code < 200 or response.status_code >= 300:
                raise error_from_http_status(
                    response.status_code, "authz check failed", response=response
                )
            span.outcome = "success"
            result: dict[str, Any] = decode(operation, httpx.Response.json, response)
            return result

    async def _send_account_async(self, request: httpx.Request) -> httpx.Response:
        """Async twin of ``_send_account_sync``."""
        response = await self._rest_send_async(request)
        if response.status_code == httpx.codes.UNAUTHORIZED and self._session.bearer_token is None:
            response = await self._retry_after_refresh_async(request)
        return response

    async def _retry_after_refresh_async(self, original_request: httpx.Request) -> httpx.Response:
        """On a 401, refresh exactly once (via the shared single-flight
        guard) then retry the failed authz call exactly once. A second
        failure propagates through the caller's own status check (§9.3, no
        retry loop)."""
        # §9 rule 8: a request of an earlier session is never replayed under the next one.
        epoch = original_request.extensions.get(EPOCH_EXTENSION, self._session.credential_epoch)
        self._session.require_current(epoch)
        sent_with = original_request.extensions.get(TOKEN_EXTENSION)
        with _send_mark.refreshing_after(_send_mark.Refused(epoch, sent_with)):
            await self.refresh()
        retry_request = self._session.async_client.build_request(
            original_request.method,
            original_request.url,
            content=original_request.content,
            headers={
                k: v
                for k, v in original_request.headers.items()
                if k.lower() not in ("content-length", "x-csrf-token", "cookie")
            },
        )
        # Compared again immediately before the replay (§9 rule 8).
        self._session.require_current(epoch)
        retry_request.extensions.update(_send_mark.pinned_to(epoch))
        return await self._rest_send_async(retry_request)

    # ------------------------------------------------------------------
    # OIDC / SSO relying-party helpers (CONTRACT.md §12, Task T3, SDK-Q08)
    # ------------------------------------------------------------------

    async def oidc_discover(self) -> OidcConfiguration:
        """``GET /.well-known/openid-configuration`` (CONTRACT.md §12.1) —
        fetch the OIDC discovery document, cached per origin with a
        ≥5-minute TTL and single-flight de-duplication of concurrent calls
        (§12.3 rule 6)."""

        async def fetch() -> OidcConfiguration:
            """Perform the actual discovery-document GET; called by the
            discovery cache at most once per cache miss/expiry."""
            request = self._session.async_client.build_request("GET", DISCOVERY_PATH)
            response = await self._rest_send_async(request)
            return self._parse_discovery_response(response)

        return await self._discovery_cache.get_async(self._discovery_origin_key(), fetch)

    async def oidc_begin(
        self,
        *,
        configuration: OidcConfiguration,
        redirect_uri: str,
        scope: str | list[str] | None = None,
        extra_params: dict[str, str] | None = None,
        idp_hint: str | None = None,
    ) -> AuthorizationRequest:
        """Build an authorization request (CONTRACT.md §12.1) — **pure
        local computation, no network I/O**; this ``async def`` has no
        internal ``await`` (CONTRACT.md §12.2's Python naming table gives
        ``oidc_begin`` no synchronous carve-out the way it does for C#).
        Nothing is stored: persist the returned ``state``, ``nonce``, and
        ``code_verifier`` yourself (§12.3 rule 1).

        ``idp_hint`` (contract 1.65) names the provider to sign in with
        (a UUID, a ``provider_slug`` or a branded kind name such as ``google``) and
        is emitted once as ``axiam_idp_hint``; it is validated for emptiness and
        length only (``ValueError``). See :meth:`oidc_par` for PAR."""
        return self._oidc_begin_impl(
            configuration=configuration,
            redirect_uri=redirect_uri,
            scope=scope,
            extra_params=extra_params,
            idp_hint=idp_hint,
        )

    async def oidc_par(
        self,
        *,
        request: AuthorizationRequest,
        redirect_uri: str,
        scope: str | list[str] | None = None,
        dpop_jkt: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        idp_hint: str | None = None,
    ) -> PushedAuthorizationRequest:
        """``POST /oauth2/par`` (CONTRACT.md §26.1) — push the authorization
        request over the back channel and get an opaque handle to redirect
        with.

        PAR moves the authorization request off the browser. Instead of putting
        ``scope``, ``redirect_uri``, ``state`` and the PKCE challenge into a
        URL the user agent carries, the client POSTs them straight to AXIAM
        over an authenticated channel and puts an opaque ``request_uri`` in the
        redirect. What travels through the browser is then a random string that
        cannot be edited into meaning something else.

        **Required for a FAPI 2.0 client** — ``profile: "fapi2"`` refuses a
        registration that does not set ``require_par``, so such a client cannot
        authorize any other way (§21.1).

        A §12 extension, not a replacement: ``oidc_exchange`` afterwards is
        unchanged, and takes the ``code_verifier`` carried on the result.

        Not retried on a ``5xx`` or a transport failure — it is a POST that
        creates server state, so it falls outside §16.2's read-only
        eligibility exactly as ``oidc_exchange`` does. The safe recovery is a
        fresh push (§26.2 rule 4).

        ``dpop_jkt`` (RFC 9449 §10.1) binds the authorization code this push
        will produce to a DPoP key before the browser ever sees a redirect, so
        the code cannot be exchanged by whoever intercepts it. Pass the RFC
        7638 SHA-256 thumbprint of the public key the token request will prove
        possession of; :func:`axiam_sdk._dpop.jwk_thumbprint_s256` computes it
        from a JWK. It is caller-supplied rather than derived because this SDK
        holds no DPoP key of its own (§21.9): it verifies proofs, it does not
        mint them. Omitted from the form entirely when ``None``.

        ``idp_hint`` (contract 1.65, §26.2 rule 8) is pushed in the form body as
        ``axiam_idp_hint`` — exactly once, and absent when ``None``. The redirect
        built from the ``request_uri`` never carries it: the server reads the
        pushed one. Validated for emptiness and length only (``ValueError``).

        Raises:
            AuthError: when the discovery document advertises no
                ``pushed_authorization_request_endpoint``.
            OAuthProtocolError: on any ``error`` the server returns.
        """
        config = configuration or await self.oidc_discover()
        form = self._par_form(
            request=request,
            redirect_uri=redirect_uri,
            scope=scope,
            dpop_jkt=dpop_jkt,
            idp_hint=idp_hint,
        )
        url = self._par_url(config, tenant_id)
        http_request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(http_request)
        return self._build_pushed_request(response, configuration=config, request=request)

    async def oidc_exchange(
        self,
        *,
        code: str,
        code_verifier: SecretStr | str,
        redirect_uri: str,
        nonce: str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=authorization_code``
        (CONTRACT.md §12.1) — exchange an authorization code for a token
        set, validating the returned ID token in full before returning
        (§12.4). On ANY §12.4 failure the whole token set is discarded and
        ``AuthError`` is raised with the matching reason code (§12.4
        rule 7) — the access/refresh token from the same response is never
        returned."""
        config = configuration or await self.oidc_discover()
        form = self._exchange_form(
            code=code, code_verifier=code_verifier, redirect_uri=redirect_uri
        )
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        return await asyncio.to_thread(
            self._handle_token_response, response, config, nonce, require_id_token=True
        )

    async def oidc_refresh(
        self,
        *,
        refresh_token: SecretStr | str,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=refresh_token``
        (CONTRACT.md §12.1) — refresh an ``OidcTokenSet``.

        A **distinct operation** from :meth:`refresh`, which drives the
        cookie/opaque-token session path at ``POST /api/v1/auth/refresh``
        (§12.1 "``oidc_refresh`` vs ``refresh``") — the two are never
        merged, aliased, or made to fall back to one another. Concurrent
        ``oidc_refresh`` calls presenting the same refresh token (in the same
        effective tenant) collapse into exactly one wire call; a different
        token gets its own wire call and never waits on another's. It does not
        use the cookie-session refresh guard (§9 rule 7).

        The returned set's ``scope`` is the response's, which may be narrower
        than the original grant's: the server intersects the grant with the
        client's registration at every refresh, and drops the ID token once
        ``openid`` is gone (§12.1, contract 1.60). Read it from the result
        rather than assuming it is unchanged.
        """

        # Resolve the tenant once: the single-flight key and the wire request
        # both use this canonical value (§12.3 rule 4).
        tenant = self._canonical_oauth2_tenant_id(tenant_id)

        async def do_refresh() -> OidcTokenSet:
            """Perform the actual ``refresh_token`` grant call. De-duplicated
            across concurrent callers of the same (tenant, refresh token) by the
            keyed single-flight coalescer below, which is this operation's guard;
            callers of a different key never wait on it, and no thread is ever
            parked on a lock (§9 rules 5 and 7)."""
            config = configuration or await self.oidc_discover()
            form = self._refresh_form(refresh_token=refresh_token, scope=scope)
            url = self._token_endpoint_url(config, tenant)
            request = self._session.async_client.build_request("POST", url, data=form)
            response = await self._rest_send_async(request)
            # No nonce: rule 6 does not apply to a refresh-issued ID token.
            return await asyncio.to_thread(self._handle_token_response, response, config, None)

        result: OidcTokenSet = await self._oidc_refresh_single_flight_async.run(
            _refresh_flight_key(refresh_token, tenant), do_refresh
        )
        return result

    async def login_client_credentials(
        self,
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with ``grant_type=client_credentials``
        (CONTRACT.md §12.1) — service-account machine-to-machine login.
        Requests no ``openid`` scope, so the response carries no
        ``id_token``.

        Raises:
            AuthError: when no ``client_secret`` was configured — this
                grant cannot be performed by a public client.
        """
        config = configuration or await self.oidc_discover()
        form = self._client_credentials_form(scope=scope)
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        # No nonce: rule 6 does not apply to this grant.
        return await asyncio.to_thread(self._handle_token_response, response, config, None)

    async def login_with_provider_id_token(
        self,
        provider: str,
        id_token: SecretStr | str,
        nonce: SecretStr | str,
        *,
        scopes: Sequence[str] | None = None,
        resource: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """Native sign-in with a provider ID token (CONTRACT.md §37): ``POST
        /oauth2/token`` with
        ``grant_type=urn:axiam:params:oauth:grant-type:provider-id-token``.

        For a mobile or desktop app that holds the ID token Google, Apple or
        Facebook's native SDK produced. This is **not** token exchange
        (:meth:`token_exchange` refuses ID tokens) and it never falls back to it
        or to a browser flow.

        Args:
            provider: The provider's UUID or its ``provider_slug`` — sent
                verbatim (no trimming, case folding or lookup). A provider
                *kind* name such as ``google`` is **not** accepted here unless
                the operator also chose it as the slug.
            id_token: The provider's ID token. Accepted as a ``SecretStr`` or a
                plain string and never logged, repr'd or kept.
            nonce: The **raw** nonce — the preimage whose SHA-256 hex the
                provider's SDK was given. Sent byte for byte: never hashed,
                never replaced by the token's own ``nonce`` claim, never
                generated here. :meth:`native_nonce` produces the pair.
            scopes: Optional scopes, space-joined. None means *no scopes* (the
                server then issues no ID token) — ``openid`` is **not** added;
                pass it to receive ``id_claims``.
            resource: Optional RFC 8707 resource indicator.
            tenant_id: The tenant UUID for the ``tenant_id`` query parameter,
                else the one this client has resolved (§12.3 rule 4).

        Returns:
            The ordinary :class:`~axiam_sdk.OidcTokenSet`. A returned ID token is
            validated under §12.4 with the raw ``nonce`` as the expected nonce;
            ``token_type`` is read from the response. Like
            :meth:`login_client_credentials` and :meth:`device_login`, the set is
            **returned, not adopted**.

        Never retried — not on a status, not on a transport failure: the
        provider's token is single-use across the deployment and the server may
        already have spent it. Every refusal of it is the one generic
        ``OAuthProtocolError`` ``invalid_grant`` (the causes are not told apart);
        recover with a **fresh** provider token and a **fresh** nonce.
        ``consent_required`` also means the token is spent. A transport failure
        after the request left is a ``NetworkError`` (indeterminate).

        Raises:
            ValueError: an empty ``provider``, ``id_token`` or ``nonce`` (or a
                ``nonce`` over 512 bytes), before any request.
            AuthError: no ``client_id`` configured, or no tenant UUID available
                (a slug-only client), before any request.
            OAuthProtocolError: any ``error`` the server returns.
            NetworkError: a transport failure, or a ``5xx`` without an
                ``OAuth2ErrorResponse`` body.
        """
        form = self._provider_id_token_form(
            provider=provider, id_token=id_token, nonce=nonce, scopes=scopes, resource=resource
        )
        resolved_tenant = self._resolve_oauth2_tenant_id(tenant_id)
        config = configuration or await self.oidc_discover()
        url = self._token_endpoint_url(config, resolved_tenant)
        request = self._session.async_client.build_request("POST", url, data=form)
        try:
            response = await self._rest_send_async(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport("login_with_provider_id_token", exc) from None
        # §12.4 rule 6 with the RAW nonce (§37.2 rule 8): AXIAM's own ID token
        # carries the request's nonce as sent, not its hash.
        return await asyncio.to_thread(
            self._handle_token_response, response, config, _expose_secret(nonce)
        )

    async def device_authorize(
        self,
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> DeviceAuthorization:
        """``POST /oauth2/device_authorization`` (CONTRACT.md §14.1) — start
        the device grant and obtain the code pair.

        **The client authenticates as it is registered** (§14.1, contract 1.62):
        a configured ``client_secret`` is sent as the ``client_secret`` form
        member (never ``Authorization: Basic``), a §6.1 certificate is presented
        on the connection, and a **public** client sends ``client_id`` and no
        credential and is never refused for want of a secret. A ``401``
        ``invalid_client`` is an :class:`~axiam_sdk.OAuthProtocolError`: terminal,
        sent once, never refreshed.

        Async twin of :meth:`axiam_sdk.AxiamClient.device_authorize`; §14.4
        requires the same three names on both clients.
        """
        config = configuration or await self.oidc_discover()
        form = self._device_authorize_form(scope=scope)
        url = self._device_authorization_url(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        if response.status_code != httpx.codes.OK:
            raise error_from_oauth2_response(
                response.status_code, response, "device authorization request failed"
            )
        return decode(
            "device_authorize", lambda r: self._build_device_authorization(r.json()), response
        )

    async def device_poll(
        self,
        *,
        device_code: SecretStr | str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """``POST /oauth2/token`` with the device-code grant (§14.1) — **one**
        poll attempt.

        The five RFC 8628 §3.5 answers surface as ``OAuthProtocolError``,
        ``authorization_pending`` and ``slow_down`` included, so a hand-rolled
        loop sees exactly what :meth:`device_login` sees.

        ``client_id`` rides on every poll and the configured credential is sent
        as at :meth:`device_authorize` (§14.1, contract 1.62). A ``401``
        ``invalid_client`` is terminal and not retried (§14.2 rules 5 and 8);
        this SDK generates no DPoP proofs (§21.7.3), so it cannot drive a client
        registered for DPoP-bound tokens.

        The status is read before the body (rules 6 and 9, contract 1.64): a ``5xx``
        is a :class:`~axiam_sdk.NetworkError` whatever it says, and any ``429`` is an
        :class:`~axiam_sdk.OAuthProtocolError` with ``error == "rate_limit_exceeded"``
        and ``retry_after_ms`` from ``Retry-After`` -- never ``slow_down``, which only
        a ``400`` is.

        A ``5xx`` or a transport failure is retried **inside** the poll under §16
        (at most three requests in all, §14.2 rule 6, §16.2; the ``Retry-After`` of a
        ``5xx`` is a floor); a ``429`` never is, and with ``retry_enabled=False`` a
        poll is one request. A bare ``device_poll`` has no deadline;
        :meth:`device_login` bounds the retries by the grant's ``expires_in``.
        """
        return await self._device_poll(
            device_code=device_code,
            tenant_id=tenant_id,
            configuration=configuration,
            deadline=None,
        )

    async def _device_poll(
        self,
        *,
        device_code: SecretStr | str,
        tenant_id: str | None,
        configuration: OidcConfiguration | None,
        deadline: Callable[[], float] | None,
    ) -> OidcTokenSet:
        """One device poll (§14.1) with an optional deadline for its in-poll §16 retry.

        ``deadline`` returns the seconds left before the grant's ``expires_in``:
        ``device_login`` passes it so that no retry is sent at or after it (§14.2
        rule 4); the public ``device_poll`` passes ``None``.
        """
        config = configuration or await self.oidc_discover()
        form = self._device_poll_form(device_code=device_code)
        url = self._token_endpoint_url(config, tenant_id)

        async def attempt(_: int) -> httpx.Response:
            """One §16 attempt: send, mapping a transport failure or a 5xx to ``NetworkError``."""
            request = self._session.async_client.build_request("POST", url, data=form)
            try:
                response = await self._rest_send_async(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport("device_poll", exc) from None
            if response.status_code >= httpx.codes.INTERNAL_SERVER_ERROR:
                raise error_from_http_status(
                    response.status_code, "token request failed", response=response
                )
            return response

        # §14.2 rule 6, §16.2: see the sync twin.
        response = await retry_async(
            attempt,
            operation="device_poll",
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
            deadline=deadline,
        )
        return await asyncio.to_thread(self._handle_device_poll_response, response, config)

    @_send_mark.bound_to_session
    async def device_login(
        self,
        on_user_code: Callable[[DeviceAuthorization], None | Awaitable[None]],
        *,
        scope: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """The composed §14.3 helper: start the grant, hand the caller the
        user code, poll to completion.

        ``on_user_code`` is invoked — and **awaited when it returns an
        awaitable** — before the first poll (§14.3 rule 2). A device rendering
        a QR code may need to await a paint, and polling before that resolves
        would defeat the rule as surely as not calling back at all.

        Per §14.3 rule 4 (contract 1.7 errata) this SDK **returns** the token
        set rather than adopting it. Polling follows §14.2 — see the sync
        twin's docstring for the full rule set (the in-poll §16 retry and every wait
        are bounded by the grant's ``expires_in``, §14.2 rule 4).
        """
        config = configuration or await self.oidc_discover()
        authorization = await self.device_authorize(
            scope=scope, tenant_id=tenant_id, configuration=config
        )

        # The deadline runs from here (§14.2 rule 4): the callback below counts.
        schedule = PollSchedule(authorization.interval, authorization.expires_in, time.monotonic)

        # §14.3 rule 2 — before any polling.
        result = on_user_code(authorization)
        if isinstance(result, Awaitable):
            await result

        while True:
            if not schedule.tick():
                raise self._device_expired_error()
            await asyncio.sleep(schedule.wait_seconds)
            self._require_poll_allowed()
            try:
                return await self._device_poll(
                    device_code=authorization.device_code,
                    tenant_id=tenant_id,
                    configuration=config,
                    deadline=schedule.remaining,
                )
            except Exception as exc:  # noqa: BLE001 - classified by §14.2
                if self._device_poll_absorb(exc, schedule):
                    continue
                raise

    async def token_exchange(
        self,
        *,
        subject_token: SecretStr | str,
        subject_token_type: str,
        actor_token: SecretStr | str | None = None,
        scopes: Sequence[str] | None = None,
        audience: str | None = None,
        resource: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        client_ip: str | None = None,
    ) -> ExchangedToken:
        """``POST /oauth2/token`` with the RFC 8693 grant (§15.1) — exchange a
        token for a **narrower** one.

        Async twin of :meth:`axiam_sdk.AxiamClient.token_exchange`; see that
        docstring for what this method deliberately refuses to do (no
        defaulted ``actor_token``, no auto-narrowing, no adoption) and for
        ``subject_token_type``, which reaches the external exchange of §15.7
        and is never inferred from the token. ``client_ip`` is the end user's
        address as your backend saw it (§15.2 rule 11): a statement, not
        evidence, sent as given and never logged.
        """
        config = configuration or await self.oidc_discover()
        form = self._token_exchange_form(
            subject_token=subject_token,
            subject_token_type=subject_token_type,
            actor_token=actor_token,
            scopes=scopes,
            audience=audience,
            resource=resource,
            client_ip=client_ip,
        )
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        return self._handle_exchange_response(response)

    # ------------------------------------------------------------------
    # CIBA (CONTRACT.md §33, contract 1.58)
    # ------------------------------------------------------------------

    async def ciba_initiate(
        self,
        *,
        scope: str,
        login_hint: str | None = None,
        id_token_hint: str | None = None,
        binding_message: str | None = None,
        requested_expiry: int | None = None,
        acr_values: str | None = None,
        resource: str | None = None,
        delivery: CibaDelivery = "poll",
        client_notification_token: SecretStr | str | None = None,
        signer: CibaRequestSigner | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> CibaInitiateResponse:
        """Async twin of :meth:`AxiamClient.ciba_initiate
        <axiam_sdk.AxiamClient.ciba_initiate>` (CONTRACT.md §33.1). **Never
        retried**, and a success proves nothing about the user."""
        self._ensure_open()
        auth = self._ciba_client_auth("ciba_initiate")
        members = initiate_members(
            scope=scope,
            login_hint=login_hint,
            id_token_hint=id_token_hint,
            binding_message=binding_message,
            requested_expiry=requested_expiry,
            acr_values=acr_values,
            resource=resource,
            delivery=delivery,
            client_notification_token=client_notification_token,
        )
        config = configuration or await self.oidc_discover()
        url = self._ciba_endpoint_url(config, tenant_id)
        form = initiate_form(members, auth, signer, config.issuer)
        request = self._session.async_client.build_request("POST", url, data=form)
        try:
            response = await self._rest_send_async(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport("ciba_initiate", exc) from None
        return initiate_response(response)

    async def ciba_poll(
        self,
        auth_req_id: SecretStr | str,
        *,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> OidcTokenSet:
        """Async twin of :meth:`AxiamClient.ciba_poll
        <axiam_sdk.AxiamClient.ciba_poll>` (CONTRACT.md §33.1): one token
        request, §16 within the call on transport/``5xx`` (whatever its body,
        §34.2 P8)/``408``/bodiless ``429`` only. **Store the returned tokens
        before anything else.**"""
        return await self._ciba_poll(
            auth_req_id,
            tenant_id=tenant_id,
            configuration=configuration,
            deadline=None,
            sleep=None,
        )

    async def _ciba_poll(
        self,
        auth_req_id: SecretStr | str,
        *,
        tenant_id: str | None,
        configuration: OidcConfiguration | None,
        deadline: Callable[[], float] | None,
        sleep: Callable[[float], Awaitable[None]] | None,
    ) -> OidcTokenSet:
        """One CIBA poll; ``ciba_await`` passes its deadline and clock so that no §16
        retry is sent at or after ``expires_in`` (§34.2 P10); ``ciba_poll`` passes none."""
        self._ensure_open()
        auth = self._ciba_client_auth("ciba_poll")
        config = configuration or await self.oidc_discover()
        url = self._token_endpoint_url(config, tenant_id)
        form = poll_form(auth_req_id, auth)

        async def attempt(_: int) -> OidcTokenSet | Exception:
            """One §16 attempt; a decisive failure is returned, not raised."""
            request = self._session.async_client.build_request("POST", url, data=form)
            try:
                response = await self._rest_send_async(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport("ciba_poll", exc) from None
            if not response.is_success:
                error = ciba_poll_error(response)
                if isinstance(error, NetworkError) and status_is_retryable(response.status_code):
                    raise error
                return mark_terminal(error)
            try:
                wire = response.json()
            except ValueError:
                return mark_terminal(NetworkError("ciba_poll: the response is not JSON"))
            return await asyncio.to_thread(self._build_token_set, wire, config, None)

        outcome = await retry_async(
            attempt,
            operation="ciba_poll",
            enabled=self._retry_enabled,
            telemetry=self._telemetry,
            deadline=deadline,
            sleep=sleep,
        )
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    @_send_mark.bound_to_session
    async def ciba_await(
        self,
        initiated: CibaInitiateResponse,
        *,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
        clock: AsyncCibaClock | None = None,
    ) -> OidcTokenSet:
        """Async twin of :meth:`AxiamClient.ciba_await
        <axiam_sdk.AxiamClient.ciba_await>` (CONTRACT.md §33.7): the first
        poll after ``interval``, ``slow_down`` +5 s for good, transient
        failures waited out, and a local :class:`CibaExpiredTokenError` at the
        deadline; a failure's ``Retry-After`` (a ``5xx``'s or a ``429``'s) is the
        floor of the next wait, once. ``clock`` is injectable (``now()`` /
        ``async sleep()``)."""
        tick = clock or AsyncSystemCibaClock()
        config = configuration or await self.oidc_discover()
        deadline = initiated.received_at + initiated.expires_in
        interval = initiated.interval if initiated.interval > 0 else DEFAULT_CIBA_INTERVAL_SECONDS
        floor = 0.0
        while True:
            wait = max(interval, floor)
            floor = 0.0
            if tick.now() + wait >= deadline:
                raise local_expiry()
            await tick.sleep(wait)
            self._require_poll_allowed()
            try:
                return await self._ciba_poll(
                    initiated.auth_req_id,
                    tenant_id=tenant_id,
                    configuration=config,
                    deadline=lambda: deadline - tick.now(),
                    sleep=lambda ms: tick.sleep(ms / 1000.0),
                )
            except Exception as exc:  # noqa: BLE001 - classified by §33.3 rule 6
                step = poll_step(exc)
                if step == "slow_down":
                    interval += CIBA_SLOW_DOWN_INCREMENT_SECONDS
                elif step == "terminal":
                    raise
                else:
                    # §16.1: a 5xx's Retry-After survives a declined in-poll retry
                    # (C164-48); the next wait is at least that, checked against the deadline.
                    retry_after_ms = getattr(exc, "retry_after_ms", None)
                    if retry_after_ms is not None:
                        floor = retry_after_ms / 1000.0

    # ------------------------------------------------------------------
    # RFC 7592 client configuration (CONTRACT.md §28.12, contract 1.53)
    # ------------------------------------------------------------------

    async def read_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
    ) -> ClientRegistration:
        """Async twin of :meth:`AxiamClient.read_client_registration
        <axiam_sdk.AxiamClient.read_client_registration>` (CONTRACT.md §28.12):
        the same origin check before any I/O, the bearer on a session-free
        transport, and §16 retry on a transport failure, ``5xx``, ``408`` or
        bodiless ``429`` only."""
        self._ensure_open()
        operation = "read_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)

        async def attempt(_: int) -> ClientRegistration | Exception:
            """One §16 attempt; a decisive failure is returned, not raised."""
            request = registration_request("GET", url, registration_access_token)
            try:
                response = await self._session.bare_async_client.send(request)
            except httpx.TransportError as exc:
                raise network_error_from_transport(operation, exc) from None
            if response.is_success:
                return decode_registration(response, operation)
            error = registration_error(response, operation)
            if isinstance(error, NetworkError) and status_is_retryable(response.status_code):
                raise error
            return error

        outcome = await retry_async(
            attempt, operation=operation, enabled=self._retry_enabled, telemetry=self._telemetry
        )
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    async def update_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
        metadata: ClientRegistration,
    ) -> ClientRegistration:
        """Async twin of :meth:`AxiamClient.update_client_registration
        <axiam_sdk.AxiamClient.update_client_registration>` (CONTRACT.md §28.12).

        ``metadata`` is the **whole** registration. **Persist the returned
        ``registration_access_token`` before doing anything else**: the one
        presented is dead from the moment the server answers. **Never
        retried.**"""
        self._ensure_open()
        operation = "update_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)
        request = registration_request(
            "PUT", url, registration_access_token, metadata.update_body()
        )
        try:
            response = await self._session.bare_async_client.send(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport(operation, exc) from None
        return decode_registration(response, operation)

    async def delete_client_registration(
        self,
        registration_client_uri: str,
        registration_access_token: SecretStr | str,
    ) -> None:
        """Async twin of :meth:`AxiamClient.delete_client_registration
        <axiam_sdk.AxiamClient.delete_client_registration>` (CONTRACT.md
        §28.12). ``204`` returns ``None``. **Never retried.**"""
        self._ensure_open()
        operation = "delete_client_registration"
        url = check_registration_uri(self._session.base_url, registration_client_uri, operation)
        request = registration_request("DELETE", url, registration_access_token)
        try:
            response = await self._session.bare_async_client.send(request)
        except httpx.TransportError as exc:
            raise network_error_from_transport(operation, exc) from None
        if not response.is_success:
            raise registration_error(response, operation)

    async def uma_register_resource(
        self, pat: SecretStr | str, resource: ResourceSet
    ) -> ResourceSet:
        """``POST /uma2/rreg/resource_set`` — register a resource set
        (CONTRACT.md §20.1).

        The returned ``id`` **is** the AXIAM resource id, directly usable as
        the ``resource_id`` of a later :meth:`uma_request_ticket`.
        """
        request = self._session.async_client.build_request(
            "POST",
            self._uma_protection_url("/uma2/rreg/resource_set"),
            json=self._uma_resource_payload(resource),
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        wire = self._handle_uma_protection_response(response, "uma resource registration failed")
        return self._resource_set_from_wire(wire)

    async def uma_read_resource(self, pat: SecretStr | str, resource_id: str) -> ResourceSet:
        """``GET /uma2/rreg/resource_set/{id}`` — read a resource set (§20.1)."""
        request = self._session.async_client.build_request(
            "GET",
            self._uma_resource_url(resource_id),
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        wire = self._handle_uma_protection_response(response, "uma resource read failed")
        return self._resource_set_from_wire(wire)

    async def uma_update_resource(
        self, pat: SecretStr | str, resource_id: str, resource: ResourceSet
    ) -> ResourceSet:
        """``PUT /uma2/rreg/resource_set/{id}`` — replace a resource set (§20.1).

        **The scope list is replaced, not merged** (§20.2 rule 8). Whatever
        ``resource.resource_scopes`` holds becomes the complete declared set;
        omitting a scope removes it, which is how a resource server drops an
        authority. This method performs no read-before-write.
        """
        request = self._session.async_client.build_request(
            "PUT",
            self._uma_resource_url(resource_id),
            json=self._uma_resource_payload(resource),
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        wire = self._handle_uma_protection_response(response, "uma resource update failed")
        return self._resource_set_from_wire(wire)

    async def uma_delete_resource(self, pat: SecretStr | str, resource_id: str) -> None:
        """``DELETE /uma2/rreg/resource_set/{id}`` — deregister (§20.1)."""
        request = self._session.async_client.build_request(
            "DELETE",
            self._uma_resource_url(resource_id),
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        self._handle_uma_protection_response(response, "uma resource delete failed")

    async def uma_list_resources(self, pat: SecretStr | str) -> list[str]:
        """``GET /uma2/rreg/resource_set`` — list the ids **this client**
        registered (§20.1).

        Not the tenant's whole resource tree: a protection scope does not
        entitle a caller to enumerate it.
        """
        request = self._session.async_client.build_request(
            "GET",
            self._uma_protection_url("/uma2/rreg/resource_set"),
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        wire = self._handle_uma_protection_response(response, "uma resource list failed")
        return cast("list[str]", wire or [])

    async def uma_request_ticket(
        self, pat: SecretStr | str, permissions: Sequence[RequestedPermission]
    ) -> SecretStr:
        """``POST /uma2/perm`` — mint a permission ticket (§20.1).

        Scope names are validated **here**, against each resource's declared
        set. Asking for an undeclared scope is a ``400``, not a denial — the
        two are different failures, and this SDK surfaces the distinction the
        server draws rather than flattening it.
        """
        body = [
            {"resource_id": p.resource_id, "resource_scopes": list(p.resource_scopes)}
            for p in permissions
        ]
        request = self._session.async_client.build_request(
            "POST",
            self._uma_protection_url("/uma2/perm"),
            json=body,
            headers=self._uma_protection_headers(pat),
        )
        response = await self._rest_send_async(request)
        wire = cast(
            "dict[str, str]",
            self._handle_uma_protection_response(response, "uma ticket request failed"),
        )
        return SecretStr(wire["ticket"])

    async def uma_exchange_ticket(
        self,
        *,
        ticket: SecretStr | str,
        claim_token: SecretStr | str,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> RequestingPartyToken:
        """Async twin of :meth:`axiam_sdk.AxiamClient.uma_exchange_ticket`.

        ``POST /oauth2/token`` with the uma-ticket grant (§20.1) — exchange a
        ticket for an RPT.

        **This method never retries.** It issues exactly one request and is
        outside the §16 retry policy — not on ``5xx``, not on timeout, not on
        any transport failure (§20.2 rule 6). The ticket is consumed *before*
        the request is evaluated, so a failed exchange has already spent it: a
        retry cannot succeed, and under concurrency it is precisely the second
        concurrent redemption a server whose storage engine this SDK cannot
        attest may admit twice (ilpanich/axiam#302). On
        failure, request a **new** ticket.

        What this method deliberately does *not* do:

        * **No default ``claim_token``** (rule 2) — it is required. Defaulting
          it to the resource server's own PAT would mint an RPT for the
          resource server instead of for the user.
        * **No auto-narrowing on ``access_denied``** (rule 3). A partial grant
          is refused whole; whether two-of-three permissions is useful is the
          application's judgement, not this SDK's.
        * **No adoption** (rule 4). The RPT is the *requesting party's* token.
          Adopting it would re-privilege every later call this client makes as
          that user.

        The four ticket refusals — unknown, expired, already used, wrong client
        — all answer ``invalid_grant`` with one message. This SDK does not try
        to tell them apart (§20.4): the server collapses them so a caller
        cannot probe for live ticket handles.

        Raises:
            AuthError: when no ``client_secret`` was configured — client-side,
                with no wire call.
        """
        config = configuration or await self.oidc_discover()
        form = self._uma_ticket_form(ticket=ticket, claim_token=claim_token)
        url = self._token_endpoint_url(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        return self._handle_rpt_response(response)

    async def logout_url(
        self,
        *,
        id_token: SecretStr | str,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> str:
        """Build the RP-initiated logout URL (§12.7.2).

        Async only because discovery may need fetching; the URL construction
        itself performs no I/O, and this does **not** clear the client's own
        session.
        """
        config = configuration or await self.oidc_discover()
        return self._logout_url_impl(
            config,
            id_token=id_token,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
        )

    async def verify_logout_token(
        self,
        token: str,
        *,
        configuration: OidcConfiguration | None = None,
    ) -> VerifiedLogoutToken:
        """Verify a back-channel logout token (§12.7.3).

        Async twin of :meth:`axiam_sdk.AxiamClient.verify_logout_token`; see
        that docstring for the six checks and why each exists.
        """
        config = configuration or await self.oidc_discover()
        return await asyncio.to_thread(self._verify_logout_token_impl, token, config)

    async def introspect(
        self,
        *,
        token: SecretStr | str,
        token_type_hint: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> IntrospectionResult:
        """``POST /oauth2/introspect`` (RFC 7662, CONTRACT.md §12.1) — ask
        the server whether a token is active and, if so, for its metadata.
        Requires confidential-client credentials (§12.1 note 4). A ``401``
        here is a client-credential failure surfaced as
        ``OAuthProtocolError``; it never enters the §9 single-flight
        refresh guard (a client-credential failure is not a session
        expiry)."""
        config = configuration or await self.oidc_discover()
        form = self._introspect_form(token=token, token_type_hint=token_type_hint)
        url = self._endpoint_url_for_introspect(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        return self._handle_introspect_response(response)

    async def revoke(
        self,
        *,
        token: SecretStr | str,
        token_type_hint: str | None = None,
        tenant_id: str | None = None,
        configuration: OidcConfiguration | None = None,
    ) -> None:
        """``POST /oauth2/revoke`` (RFC 7009, CONTRACT.md §12.1) — revoke
        an access or refresh token. Idempotent: any ``200`` (including for
        a token the server has never seen) is success (§12.1 note 5); only
        a ``401`` (client authentication failed) is an error."""
        config = configuration or await self.oidc_discover()
        form = self._revoke_form(token=token, token_type_hint=token_type_hint)
        url = self._endpoint_url_for_revoke(config, tenant_id)
        request = self._session.async_client.build_request("POST", url, data=form)
        response = await self._rest_send_async(request)
        self._handle_revoke_response(response)

    async def sso_start(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> SsoStartResult:
        """``POST /api/v1/auth/federation/oidc/start`` (CONTRACT.md §12.1)
        — step 1 of first-time SSO against an upstream IdP. One tenant
        form and one org form must be resolvable, from the arguments or
        from the client's construction-time/resolved context (§5.1)."""
        body = self._sso_start_body(
            federation_config_id=federation_config_id,
            redirect_uri=redirect_uri,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
            org_id=org_id,
            org_slug=org_slug,
        )
        request = self._session.async_client.build_request("POST", SSO_START_PATH, json=body)
        response = await self._rest_send_async(request)
        return self._handle_sso_start_response(response)

    @changes_credentials
    async def sso_complete(
        self,
        *,
        state: str,
        code: str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/oidc/callback`` (CONTRACT.md
        §12.1) — step 2 of upstream SSO: consumes the single-use ``state``,
        provisions or links the user, and establishes the session via
        ``Set-Cookie`` (§4 cookie jar). §12.4 does not apply here — no ID
        token ever reaches the SDK on the federation path."""
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST",
            SSO_CALLBACK_PATH,
            json={"state": state, "code": code, **callback_members(callback_config_id, iss)},
        )
        response = await self._rest_send_async(request)
        return self._handle_sso_complete_response(response)

    async def sso_providers(
        self,
        *,
        org_id: str | None = None,
        org_slug: str | None = None,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
    ) -> FederationProviderList:
        """``GET /api/v1/auth/federation/providers`` (CONTRACT.md §12.1) —
        which "Sign in with X" buttons to render for a workspace.

        The identifiers travel as **query** parameters; this is a ``GET``
        and sends no body.

        **An empty list is a success.** An unknown organization, a known one
        with nothing configured, and a request naming no workspace at all
        all answer ``200`` with an empty ``providers`` array (§12.1 note 9).
        Every one of them comes back as an ordinary result, and nothing here
        synthesises a not-found: the endpoint is deliberately shaped so it
        cannot be used to enumerate organization or tenant slugs, and an SDK
        that reintroduced the distinction would reintroduce the oracle. A
        caller learns it named the workspace wrongly at the start
        operations, where every failure is a uniform ``401``.

        For the same reason this is the one federation operation that does
        **not** refuse client-side when no workspace resolves.
        """
        params = self._sso_providers_params(
            org_id=org_id,
            org_slug=org_slug,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
        )
        request = self._session.async_client.build_request("GET", SSO_PROVIDERS_PATH, params=params)
        response = await self._rest_send_async(request)
        return self._handle_sso_providers_response(response)

    async def sso_start_oauth2(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
        org_id: str | None = None,
        org_slug: str | None = None,
    ) -> SsoStartResult:
        """``POST /api/v1/auth/federation/oauth2/start`` (CONTRACT.md
        §12.1) — step 1 of a login through a **plain-OAuth2** upstream
        (GitHub, Facebook, ``generic_oauth2``).

        Call this, rather than :meth:`sso_start`, exactly when the
        provider's ``protocol`` is ``OAuth2`` (§12.1 note 10). The server
        refuses a mismatch with ``400`` rather than accepting it silently,
        so a client that assumes OIDC fails on every GitHub button.

        PKCE is mandatory on this path and is generated and stored
        **server-side**; nothing about it appears in the request or the
        response (§12.1 note 11).

        A ``400`` here can mean the ``redirect_uri`` is not on an origin the
        deployment accepts (§12.1 rule 12a); it surfaces as
        :class:`~axiam_sdk.NetworkError` and is not retried.
        """
        body = self._sso_start_oauth2_body(
            federation_config_id=federation_config_id,
            redirect_uri=redirect_uri,
            tenant_id=tenant_id,
            tenant_slug=tenant_slug,
            org_id=org_id,
            org_slug=org_slug,
        )
        request = self._session.async_client.build_request("POST", SSO_OAUTH2_START_PATH, json=body)
        response = await self._rest_send_async(request)
        return self._handle_sso_start_oauth2_response(response)

    @changes_credentials
    async def sso_complete_oauth2(
        self,
        *,
        state: str,
        code: str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/oauth2/callback`` (CONTRACT.md
        §12.1) — step 2 of a plain-OAuth2 login.

        The session arrives as ``Set-Cookie`` (§12.1 note 6) and is absorbed
        exactly as :meth:`sso_complete` absorbs it, so ``refresh()`` and
        ``logout()`` work afterwards.

        §12.4 does not apply: an ``OAuth2`` provider issues no ID token, so
        there is nothing to validate. The server authenticated the user by
        calling a configured userinfo endpoint with the access token it had
        just received — configuration and transport trust rather than
        cryptographic trust (§12.1 note 11).
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST",
            SSO_OAUTH2_CALLBACK_PATH,
            json={"state": state, "code": code, **callback_members(callback_config_id, iss)},
        )
        response = await self._rest_send_async(request)
        return self._handle_federation_session_response(response, "ssoCompleteOauth2")

    @changes_credentials
    async def sso_complete_handoff(self, *, code: str) -> SsoCompleteResult:
        """``POST /api/v1/auth/federation/handoff`` (CONTRACT.md §12.1) —
        redeem the single-use code the SAML and Apple flows deliver.

        Those two protocols return **cross-site**, so the server cannot set
        ``SameSite=Strict`` session cookies on that response. It instead
        redirects the browser to the SPA's callback URL with an
        ``axiam_handoff`` query parameter (``HANDOFF_QUERY_PARAM``); this
        call posts that code back same-origin, and *this* response is the
        one that carries the cookies (§12.1 note 12).

        **The code is gone either way.** It is valid for
        ``HANDOFF_CODE_TTL_SECONDS`` seconds and redeemable **once**. Redeem
        it from the same origin, immediately, and never retry a failed
        redemption: a ``401`` is terminal, and this method makes exactly one
        wire call so that it cannot become a retry by accident. Unknown,
        expired and already-redeemed all answer the same ``401``,
        deliberately — telling them apart is not something a caller gets to
        do.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", SSO_HANDOFF_PATH, json={"code": code}
        )
        response = await self._rest_send_async(request)
        return self._handle_federation_session_response(response, "ssoCompleteHandoff")

    # ------------------------------------------------------------------
    # §24 WebAuthn / passkeys — the relying-party layer (async twins)
    #
    # Python has no authenticator, so §24.6b's linked-API helper is
    # deliberately absent: §24.6b rule 2 forbids emulating one in software,
    # and a "credential" held in process memory is not a second factor. What
    # is here is the half that talks to AXIAM, plus §24.6a's JSON bridge —
    # which is what lets a Python service be the relying party for a ceremony
    # a handset ran.
    # ------------------------------------------------------------------

    async def webauthn_step_up_start(self) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/step-up/start`` (contract 1.77, §24.1).

        A challenge for a passkey or security key of the signed-in account. Run the
        ceremony, then pass ``SecondFactorProof.webauthn(state_token=..., response=...)``
        as ``factor_proof`` of the change. It signs nobody in and changes no session.
        A ``401`` means no session, or no passkey or security key on the account.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_step_up_start")
        request = self._session.async_client.build_request("POST", self._WA_STEP_UP_START)
        response = await self._send_account_async(request)
        return self._webauthn_challenge(response, "webauthn_step_up_start")

    async def webauthn_register_start(self) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/register/start`` (CONTRACT.md §24.1).

        Requires a session — enrolling a passkey is something a signed-in user
        does to their own account — and refuses **client-side with no wire
        call** when there is none.

        A ``503`` means the tenant's attestation policy requires attestation
        and the FIDO metadata service has no usable snapshot. That is a server
        configuration state, not a transient failure, so §24.4 rule 2
        deliberately does **not** retry it.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_register_start")
        request = self._session.async_client.build_request("POST", self._WA_REGISTER_START, json={})
        response = await self._send_account_async(request)
        return self._webauthn_challenge(response, "webauthn_register_start")

    async def webauthn_register_finish(
        self,
        *,
        state_token: SecretStr | str,
        credential_name: str,
        response: dict[str, Any] | str,
        current_password: SecretStr | str | None = None,
        step_up_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> WebauthnCredential:
        """``POST /api/v1/auth/webauthn/register/finish`` (CONTRACT.md §24.1).

        ``response`` is either the parsed authenticator answer or the
        platform's own JSON string (§24.6a rule 2) — Android's
        ``registrationResponseJson``, a browser's ``credential.toJSON()``. It
        reaches the server unchanged either way: it is the input to a
        signature check over bytes this SDK did not produce.
        """
        self._ensure_open()
        self._require_webauthn_session("webauthn_register_finish")
        body = self._webauthn_register_finish_body(
            state_token, credential_name, response, current_password, step_up_token, factor_proof
        )
        request = self._session.async_client.build_request(
            "POST", self._WA_REGISTER_FINISH, json=body
        )
        return self._webauthn_credential(await self._rest_send_async(request))

    async def webauthn_authenticate_start(
        self, *, challenge_token: SecretStr | str
    ) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/authenticate/start`` (CONTRACT.md §24.1).

        The **second-factor** ceremony: it continues a ``login()`` that
        answered ``mfa_required`` with ``"webauthn"`` among its methods, and
        ``challenge_token`` is that result's ``mfa_token``.

        A different flow from :meth:`webauthn_discoverable_start`, not the same
        one with an optional argument — see §24.2 for why they cannot be
        merged.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", self._WA_AUTH_START, json={"challenge_token": _expose_token(challenge_token)}
        )
        response = await self._rest_send_async(request)
        return self._webauthn_challenge(response, "webauthn_authenticate_start")

    async def webauthn_authenticate_finish(
        self, *, state_token: SecretStr | str, response: dict[str, Any] | str
    ) -> WebauthnLoginResult:
        """``POST /api/v1/auth/webauthn/authenticate/finish`` (CONTRACT.md §24.1).

        Leaves this client authenticated (§24.3 rule 1). That is not §14.3's
        "MAY adopt" posture: ``device_login`` mints tokens a caller may want to
        route elsewhere, and this is the SDK's own primary authentication —
        returning a token set without adopting it would make a passkey sign-in
        the one way to log in that does not log you in.
        """
        return await self._webauthn_finish_async(
            self._WA_AUTH_FINISH, state_token, response, "webauthn_authenticate_finish"
        )

    async def webauthn_discoverable_start(
        self, *, workspace: WebauthnWorkspace | None = None
    ) -> WebauthnChallenge:
        """``POST .../authenticate/discoverable/start`` (CONTRACT.md §24.1).

        The **primary-factor** ceremony: nothing precedes it, the server sends
        an empty ``allowCredentials``, and the assertion itself identifies the
        user. The workspace still has to be named — a discoverable credential
        is resolved inside one tenant — but it comes from this client's own
        configuration unless overridden, and slugs are accepted.
        """
        self._ensure_open()
        body = self._webauthn_discoverable_body(workspace)
        request = self._session.async_client.build_request(
            "POST", self._WA_DISCOVERABLE_START, json=body
        )
        response = await self._rest_send_async(request)
        return self._webauthn_challenge(response, "webauthn_discoverable_start")

    async def webauthn_discoverable_finish(
        self, *, state_token: SecretStr | str, response: dict[str, Any] | str
    ) -> WebauthnLoginResult:
        """``POST .../authenticate/discoverable/finish`` (CONTRACT.md §24.1).

        Leaves this client authenticated (§24.3). Unlike its username-bound
        twin, this fires the server's ``login.post_auth`` reactor hook (§22.5):
        there was no password step for the event to have been fired at.
        """
        return await self._webauthn_finish_async(
            self._WA_DISCOVERABLE_FINISH, state_token, response, "webauthn_discoverable_finish"
        )

    @changes_credentials
    async def _webauthn_finish_async(
        self,
        path: str,
        state_token: SecretStr | str,
        response: dict[str, Any] | str,
        operation: str,
    ) -> WebauthnLoginResult:
        """The shared tail of both authentication ceremonies."""
        self._ensure_open()
        # §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and
        # this call changes the subject.
        self._on_credential_change()
        body = self._webauthn_finish_body(state_token, response, operation)
        request = self._session.async_client.build_request("POST", path, json=body)
        http_response = await self._rest_send_async(request)
        result = self._webauthn_login_result(http_response, operation)
        # The server sets the same axiam_access/axiam_refresh/axiam_csrf triple
        # here as it does on a password login, so adoption is the same call.
        self._absorb_session_cookies()
        return result

    async def webauthn_setup_register_start(
        self, *, setup_token: SecretStr | str
    ) -> WebauthnChallenge:
        """``POST /api/v1/auth/webauthn/setup/register/start`` (CONTRACT.md
        §24.1, §25.2 rule 2 — contract 1.45).

        Enrols a passkey or security key as the account's **first** factor
        during the forced enrolment ``login()`` demanded — the WebAuthn twin
        of :meth:`mfa_setup_enroll`. Takes **no session**: the setup token
        from ``login()``'s ``mfa_setup_required`` outcome is the only
        credential, and it travels in the body. Unlike
        :meth:`webauthn_register_start`, this does **not** call the
        require-session guard and does **not** attach this client's own
        session credential — even one already configured (§24.8).
        """
        self._ensure_open()
        request = self._session._credential_free_request(
            "POST",
            self._WA_SETUP_REGISTER_START,
            self._webauthn_setup_register_start_body(setup_token),
        )
        response = await self._session._send_async_credential_free(request)
        return self._webauthn_challenge(response, "webauthn_setup_register_start")

    @changes_credentials
    async def webauthn_setup_register_finish(
        self,
        *,
        setup_token: SecretStr | str,
        state_token: SecretStr | str,
        credential_name: str,
        response: dict[str, Any] | str,
    ) -> LoginResult:
        """``POST /api/v1/auth/webauthn/setup/register/finish`` (CONTRACT.md
        §24.1, §25.2 rule 2 — contract 1.45).

        Completes the login ``login()`` interrupted, exactly as
        :meth:`mfa_setup_confirm` does for TOTP: adopts credentials on success
        (§24.3's five rules apply verbatim, per §25.2 rule 2) and clears the
        §17 decision memo because the subject changed. Takes no session, for
        the same reason :meth:`webauthn_setup_register_start` does not — a
        second credential on a call whose only credential is meant to be the
        setup token invites a server that changes its mind about which to
        trust.

        A ``403`` here is the tenant's attestation policy refusing **this
        authenticator** — an AAGUID that is not allow-listed, a missing FIDO
        certification, a revoked status — and its message is surfaced
        verbatim (§24.4 rule 1): it is the only way the person holding the
        key learns that a different one would work.
        """
        self._ensure_open()
        # §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and
        # this call changes the subject.
        self._on_credential_change()
        body = self._webauthn_setup_register_finish_body(
            setup_token, state_token, credential_name, response
        )
        request = self._session._credential_free_request(
            "POST", self._WA_SETUP_REGISTER_FINISH, body
        )
        http_response = await self._session._send_async_credential_free(request)
        return self._handle_setup_register_finish_response(http_response)

    # ------------------------------------------------------------------
    # §25 Account lifecycle and MFA enrolment (async twins)
    # ------------------------------------------------------------------

    async def mfa_enroll(self) -> MfaEnrollment:
        """``POST /api/v1/auth/mfa/enroll`` (CONTRACT.md §25.1) — start
        voluntary TOTP enrolment for the signed-in user.

        Changes nothing about the current session. In particular it does
        **not** clear the §17 decision memo: the subject has not changed, and
        discarding a warm memo on an unrelated profile action costs a round
        trip on every check that follows (§25.2 rule 3).
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request("POST", self._AC_MFA_ENROLL, json={})
        return self._mfa_enrollment(await self._send_account_async(request), "mfa_enroll")

    async def mfa_confirm(
        self,
        *,
        totp_code: str,
        current_password: SecretStr | str | None = None,
        step_up_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> bool:
        """``POST /api/v1/auth/mfa/confirm`` (CONTRACT.md §25.1) — activate the
        factor :meth:`mfa_enroll` offered.

        ``current_password`` (§5.2 rule 4) is the signed-in user's own
        password, sent only when given. The server requires it (``400``) when
        the account already has a confirmed second factor, and refuses a wrong
        one with ``401``, which counts toward the account's lockout; the
        request is issued exactly once either way.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "POST",
            self._AC_MFA_CONFIRM,
            json=self._mfa_confirm_body(totp_code, current_password, step_up_token, factor_proof),
        )
        return self._mfa_confirmed(await self._rest_send_async(request))

    # ------------------------------------------------------------------
    # §38 — linking a sign-in provider to the signed-in account
    # ------------------------------------------------------------------

    async def list_my_provider_links(self) -> MyProviderLinks:
        """``GET /api/v1/users/me/federation-links`` (CONTRACT.md §38).

        The caller's linked providers and the providers their tenant offers.
        Requires a console sign-in (§38.1 rule 9): a token minted for an OAuth2
        client is refused ``403`` and no other credential is tried.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request("GET", self._FL_LIST)
        return self._parse_my_links(await self._send_account_async(request))

    async def start_provider_link(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        current_password: SecretStr | str,
        invitation_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> ProviderLinkStart:
        """``POST /api/v1/users/me/federation-links/start`` (CONTRACT.md §38).

        Returns the provider's ``authorize_url`` and the ``state`` to bring
        back. This SDK does not open the URL (§38.1 rule 11): send the browser
        there, and at ``redirect_uri`` pass the returned ``state`` and ``code``
        to :meth:`complete_provider_link` **on this same client** -- the start
        response sets the browser-binding cookie into this client's cookie jar
        and the completion is refused ``401`` without it (rule 10).

        ``redirect_uri`` is sent verbatim and not validated. ``current_password``
        is the caller's own password (step-up; ``403`` for an account that has
        none); it and ``invitation_token`` are never logged. Issued exactly once
        (rule 12). Requires a console sign-in (rule 9).
        """
        self._ensure_open()
        self._require_signed_in()
        body = self._link_start_body(
            federation_config_id, redirect_uri, current_password, invitation_token, factor_proof
        )
        request = self._session.async_client.build_request("POST", self._FL_START, json=body)
        return self._parse_link_start(await self._rest_send_async(request))

    async def complete_provider_link(
        self,
        *,
        state: str,
        code: SecretStr | str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> FederationLinkResult:
        """``POST /api/v1/users/me/federation-links/complete`` (CONTRACT.md §38).

        ``state`` and ``code`` are what the provider returned to the
        application's ``redirect_uri``. ``already_linked=True`` is a success
        (§38.1 rule 12); show the person ``result.link.external_account``
        (rule 13). A ``409`` means the identity is linked to another account and
        is raised as it is: it is never turned into an unlink and re-link.
        """
        self._ensure_open()
        self._require_signed_in()
        body = self._link_complete_body(state, code, callback_config_id, iss)
        request = self._session.async_client.build_request("POST", self._FL_COMPLETE, json=body)
        return self._parse_link_result(
            await self._rest_send_async(request), "complete_provider_link"
        )

    async def unlink_provider(
        self,
        *,
        link_id: str,
        current_password: SecretStr | str,
        factor_proof: SecondFactorProof | None = None,
    ) -> None:
        """``DELETE /api/v1/users/me/federation-links/{link_id}`` (CONTRACT.md §38).

        The password travels as a JSON body on the ``DELETE``. ``409`` means
        removing the link would leave the account with no way to sign in.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "DELETE",
            self._link_path(link_id),
            json=self._link_unlink_body(current_password, factor_proof),
        )
        self._parse_unlinked(await self._rest_send_async(request))

    async def start_provider_link_step_up(
        self, *, link_id: str, redirect_uri: str
    ) -> ProviderLinkStart:
        """``POST /api/v1/users/me/federation-links/step-up/start`` (contract 1.75).

        Starts a new sign-in at a provider that is already linked, to confirm a
        change without a password. Send the browser to ``authorize_url`` and
        complete **on this same client** with
        :meth:`complete_provider_link_step_up`: the start sets the browser-binding
        cookie. Issued exactly once. A ``403`` with ``error``
        ``step_up_unavailable`` says why in ``reason_code``.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "POST",
            self._FL_STEP_UP_START,
            json={"link_id": link_id, "redirect_uri": redirect_uri},
        )
        return self._parse_link_start(
            await self._rest_send_async(request), "start_provider_link_step_up"
        )

    async def complete_provider_link_step_up(
        self,
        *,
        state: str,
        code: SecretStr | str,
        callback_config_id: str | None = None,
        iss: str | None = None,
    ) -> ProviderLinkStepUp:
        """``POST /api/v1/users/me/federation-links/step-up/complete`` (contract 1.75).

        Returns the ``step_up_token`` to pass, as ``LinkProof.step_up_token``, to one
        start, unlink or accept. Issued exactly once.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "POST",
            self._FL_STEP_UP_COMPLETE,
            json=self._link_complete_body(state, code, callback_config_id, iss),
        )
        return self._parse_step_up(await self._rest_send_async(request))

    async def start_provider_link_with_proof(
        self,
        *,
        federation_config_id: str,
        redirect_uri: str,
        proof: LinkProof,
        invitation_token: SecretStr | str | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> ProviderLinkStart:
        """:meth:`start_provider_link` with a :class:`LinkProof` in place of the password
        (contract 1.75). Issued exactly once."""
        self._ensure_open()
        self._require_signed_in()
        body = self._link_proof_start_body(
            federation_config_id, redirect_uri, proof, invitation_token, factor_proof
        )
        request = self._session.async_client.build_request("POST", self._FL_START, json=body)
        return self._parse_link_start(
            await self._rest_send_async(request), "start_provider_link_with_proof"
        )

    async def unlink_provider_with_proof(
        self, *, link_id: str, proof: LinkProof, factor_proof: SecondFactorProof | None = None
    ) -> None:
        """:meth:`unlink_provider` with a :class:`LinkProof` in place of the password
        (contract 1.75). Issued exactly once."""
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "DELETE",
            self._link_path(link_id),
            json={**proof._body(), **proof_members(factor_proof=factor_proof)},
        )
        self._parse_unlinked(await self._rest_send_async(request), "unlink_provider_with_proof")

    async def get_provider_link_offer(self, *, offer: SecretStr | str) -> ProviderLinkOffer:
        """``POST /api/v1/auth/federation/link-offer`` (contract 1.75, §38.3).

        Who the offer of a refused sign-in would link. No session is needed, but the
        offer works only on the client (cookie jar) of that sign-in. An offer that is
        gone raises ``AuthError`` with ``reason_code`` ``link_offer_invalid``.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", self._FL_OFFER, json=self._link_offer_body(offer)
        )
        return self._parse_link_offer(await self._rest_send_async(request))

    async def decline_provider_link_offer(self, *, offer: SecretStr | str) -> None:
        """``POST /api/v1/auth/federation/link-offer/decline`` (contract 1.75).

        Drops the offer; succeeds too when it is already gone. No session is needed.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", self._FL_OFFER_DECLINE, json=self._link_offer_body(offer)
        )
        self._parse_declined(await self._rest_send_async(request))

    async def accept_provider_link_offer(
        self,
        *,
        offer: SecretStr | str,
        proof: LinkProof | None = None,
        factor_proof: SecondFactorProof | None = None,
    ) -> FederationLinkResult:
        """``POST /api/v1/users/me/federation-links/offer/complete`` (contract 1.75).

        Links the offered identity to the signed-in account. Call it after an ordinary
        sign-in (MFA included) on the client of the refused sign-in. Pass ``proof``
        when a ``403`` asks for it (``reason_code`` ``current_password``, or ``error``
        ``step_up_required``). A ``409`` with ``reason_code``
        ``signed_in_to_another_account`` leaves the offer usable. Issued exactly once;
        show the person ``result.link.external_account``.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "POST", self._FL_OFFER_COMPLETE, json=self._link_offer_body(offer, proof, factor_proof)
        )
        return self._parse_link_result(
            await self._rest_send_async(request), "accept_provider_link_offer"
        )

    async def mfa_setup_enroll(self, *, setup_token: SecretStr | str) -> MfaEnrollment:
        """``POST /api/v1/auth/mfa/setup/enroll`` (CONTRACT.md §25.1) — start
        the enrolment a ``login()`` demanded.

        Reached when ``login()`` returns ``mfa_setup_required``: the tenant
        requires MFA and this account has none. There is no session yet — the
        setup token *is* the credential.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", self._AC_MFA_SETUP_ENROLL, json={"setup_token": _expose_token(setup_token)}
        )
        return self._mfa_enrollment(await self._rest_send_async(request), "mfa_setup_enroll")

    @changes_credentials
    async def mfa_setup_confirm(
        self, *, setup_token: SecretStr | str, totp_code: str
    ) -> LoginResult:
        """``POST /api/v1/auth/mfa/setup/confirm`` (CONTRACT.md §25.1) — finish
        forced enrolment and, with it, the login that was interrupted.

        Adopts credentials exactly as ``login()`` does, because it *is* the
        completion of a login (§25.2 rule 2).
        """
        self._ensure_open()
        self._on_credential_change()
        request = self._session.async_client.build_request(
            "POST",
            self._AC_MFA_SETUP_CONFIRM,
            json={"setup_token": _expose_token(setup_token), "totp_code": totp_code},
        )
        return self._handle_login_response(await self._rest_send_async(request))

    async def verify_email(self, *, token: SecretStr | str, tenant_id: str) -> None:
        """``POST /api/v1/auth/verify-email`` (CONTRACT.md §25.1).

        Unauthenticated: a user whose address is unverified may have no session
        at all. ``tenant_id`` is a **body** field here — this is not an
        ``/oauth2/*`` endpoint, so §12.1 rule 2's query-parameter convention
        does not reach it.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST",
            self._AC_VERIFY_EMAIL,
            json={"token": _expose_token(token), "tenant_id": tenant_id},
        )
        self._expect_no_content(await self._rest_send_async(request), "verify_email")

    async def resend_verification(self, *, email: str, tenant_id: str) -> None:
        """``POST /api/v1/auth/resend-verification`` (CONTRACT.md §25.1) — the
        **unauthenticated** resend, for a caller with no session.

        **Returns normally whatever the outcome.** The address may not exist,
        may already be verified, or may be over the daily limit, and this
        answers identically in all of them, because it takes an address from an
        anonymous caller and anything else is an oracle for which addresses have
        accounts (§25.7).

        A caller that *is* signed in wants :meth:`resend_own_verification`,
        which says which of those happened. Do not reach for this one because it
        is the name you already knew.
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "POST", self._AC_RESEND_VERIFICATION, json={"email": email, "tenant_id": tenant_id}
        )
        self._expect_no_content(await self._rest_send_async(request), "resend_verification")

    async def resend_own_verification(self) -> None:
        """``POST /api/v1/users/me/resend-verification`` (CONTRACT.md
        §25.1, §25.7) — resend the **signed-in caller's own** verification mail,
        and say what happened.

        Takes no address. The server reads it off the caller's own record, and
        this signature deliberately offers no way to name a different one: a
        parameter here would let an authenticated session mail an arbitrary
        address.

        Unlike :meth:`resend_verification` this reports the outcome, because the
        caller is signed in to the account it is asking about and none of the
        outcomes tells it anything it did not already know:

        * returns — a token was minted and the mail **enqueued**. Delivery is
          asynchronous and can still fail at the provider; a queue that accepts
          everything in front of one that rejects it looks exactly like this
          succeeding.
        * :class:`~axiam_sdk.ConflictError` (from ``409``) — already verified,
          or the account is in a state that must not be sent a live token.
        * :class:`~axiam_sdk.NetworkError` (from ``429``) — the daily limit.

        §25.7 rule 2 forbids falling back to the unauthenticated endpoint on
        either of those, and this SDK does not: the fallback would turn both
        failures back into a normal return and restore the bug this operation
        exists to fix, with an extra round-trip.
        """
        self._ensure_open()
        self._require_signed_in()
        request = self._session.async_client.build_request(
            "POST", self._AC_RESEND_OWN_VERIFICATION, json={}
        )
        self._expect_no_content(await self._send_account_async(request), "resend_own_verification")

    async def request_password_reset(
        self,
        *,
        email: str,
        org_slug: str | None = None,
        tenant_id: str | None = None,
        tenant_slug: str | None = None,
    ) -> None:
        """``POST /api/v1/auth/reset`` (CONTRACT.md §25.1) — ask for a reset
        mail.

        **Returns normally whether or not the address exists**, and this SDK
        exposes no way to tell the two apart. That is not an omission to
        improve on: a client that surfaced a "no such user" state — even one
        inferred from timing — would turn the endpoint into the account
        enumeration oracle its uniform response exists to prevent (§25.4).
        """
        self._ensure_open()
        body = self._password_reset_body(
            email=email, org_slug=org_slug, tenant_id=tenant_id, tenant_slug=tenant_slug
        )
        request = self._session.async_client.build_request("POST", self._AC_RESET, json=body)
        self._expect_no_content(await self._rest_send_async(request), "request_password_reset")

    async def password_reset_context(self, *, token: SecretStr | str) -> PasswordResetContext:
        """``GET /api/v1/auth/reset/context`` (CONTRACT.md §25.1) — the OPAQUE
        policy for the account a reset token belongs to.

        Call this before :meth:`confirm_password_reset` on any tenant that
        might have §23 enabled: the client has to build a registration record,
        and building one needs parameters it cannot know before it has a token
        to ask with. Sending a plaintext password to a tenant in
        ``opaque_mode: required`` is refused, and refused late (§25.4 rule 1).
        """
        self._ensure_open()
        request = self._session.async_client.build_request(
            "GET", self._AC_RESET_CONTEXT, params={"token": _expose_token(token)}
        )
        try:
            response = await self._rest_send_async(request)
        except httpx.HTTPError:
            response = None
        # Raised outside the ``except`` block: the transport's error holds the URL, token included.
        if response is None:
            raise NetworkError("password_reset_context: the request failed")
        return self._reset_context(response)

    async def confirm_password_reset(
        self,
        *,
        token: SecretStr | str,
        new_password: SecretStr | str,
        tenant_id: str,
        opaque: dict[str, Any] | None = None,
    ) -> None:
        """``POST /api/v1/auth/reset/confirm`` (CONTRACT.md §25.1)."""
        self._ensure_open()
        body = self._password_reset_confirm_body(
            token=token, new_password=new_password, tenant_id=tenant_id, opaque=opaque
        )
        request = self._session.async_client.build_request(
            "POST", self._AC_RESET_CONFIRM, json=body
        )
        self._expect_no_content(await self._rest_send_async(request), "confirm_password_reset")
