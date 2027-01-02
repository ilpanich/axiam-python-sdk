"""Official Python client SDK for AXIAM (Access eXtended Identity and
Authorization Management).

Re-exports the public surface: the sync :class:`AxiamClient` and async
:class:`AsyncAxiamClient` REST entry points, the ``AuthError``/``AuthzError``/
``NetworkError`` exception taxonomy (CONTRACT.md §2), and the request/response
models (``LoginResult``, ``User``, ``AccessCheck``, ``AccessResult``,
``BatchCheckResult``, ``UserInfo``). See CONTRACT.md §1-§10 for the
cross-language behavioral contract this SDK conforms to.

Also re-exports CONTRACT.md §28's two framework-agnostic MCP resource-server
operations, ``protected_resource_metadata`` and ``bearer_challenge`` (RFC 9728
+ RFC 6750) — both pure, I/O-free computation, like ``uma_parse_challenge``.
The third, ``serve_protected_resource_metadata``, registers a route and is
therefore framework-specific; find it on ``axiam_sdk.fastapi`` and
``axiam_sdk.django``.

This module MUST remain importable with ONLY the runtime dependencies
declared in ``[project.dependencies]`` (httpx, grpcio, protobuf, aio-pika,
pydantic, PyJWT[crypto], cryptography) — the optional web-framework
integrations (``axiam_sdk.fastapi``, ``axiam_sdk.django``, see
``[project.optional-dependencies]``) MUST NOT be imported from here.
"""

from axiam_sdk._account import MfaEnrollment, PasswordResetContext
from axiam_sdk._async_client import AsyncAxiamClient
from axiam_sdk._ciba import (
    CIBA_GRANT_TYPE,
    AsyncCibaClock,
    CibaAccessDeniedError,
    CibaClock,
    CibaExpiredTokenError,
    CibaInitiateResponse,
    CibaRequestSigner,
    SystemCibaClock,
)
from axiam_sdk._client import AxiamClient
from axiam_sdk._errors import (
    AuthError,
    AuthzError,
    NetworkError,
    OAuthProtocolError,
    SecondFactorRequired,
)
from axiam_sdk._federation_links import (
    FederationLinkResult,
    LinkableProvider,
    LinkedProvider,
    LinkProof,
    MyProviderLinks,
    ProviderLinkOffer,
    ProviderLinkStart,
    ProviderLinkStepUp,
)
from axiam_sdk._mcp import (
    ProtectedResourceMetadata,
    ProtectedResourceMetadataDocument,
    bearer_challenge,
    protected_resource_metadata,
)
from axiam_sdk._models import (
    AccessCheck,
    AccessResult,
    AuthorizationRequest,
    BatchCheckResult,
    DeviceAuthorization,
    DeviceToken,
    ExchangedToken,
    FederationProvider,
    FederationProviderList,
    IdTokenClaims,
    IntrospectionResult,
    LoginResult,
    MtlsEndpointAliases,
    OidcConfiguration,
    OidcTokenSet,
    ProviderNonce,
    PushedAuthorizationRequest,
    ReasonCode,
    RequestedPermission,
    RequestingPartyToken,
    ResourceSet,
    RptPermission,
    SsoCompleteResult,
    SsoStartResult,
    TokenCnf,
    TokenIntrospection,
    TokenValidation,
    UmaChallenge,
    User,
    UserInfo,
    VerifiedLogoutToken,
)
from axiam_sdk._oidc import (
    ACCESS_TOKEN_TYPE,
    HANDOFF_CODE_TTL_SECONDS,
    HANDOFF_QUERY_PARAM,
    JWT_TOKEN_TYPE,
    PROTOCOL_OAUTH2,
    PROTOCOL_OIDC_CONNECT,
    PROTOCOL_SAML,
    UMA_CLAIM_TOKEN_FORMAT,
    UMA_PROTECTION_SCOPE,
    UMA_TICKET_GRANT_TYPE,
    UmaChallenger,
    uma_challenge_header,
    uma_parse_challenge,
)
from axiam_sdk._oidc_state import MemoryOidcStateStore, OidcStateEntry, OidcStateStore
from axiam_sdk._registration import ClientRegistration

# CONTRACT.md §10.4 (contract 1.44) — the optional session-revocation feed
# poller. Off unless a caller hands one to a verifier.
from axiam_sdk._revocation_feed import RevocationFeed, revocation_entry_for
from axiam_sdk._webauthn import (
    WebauthnChallenge,
    WebauthnCredential,
    WebauthnFailure,
    WebauthnLoginResult,
    WebauthnWorkspace,
    classify_webauthn_error,
    webauthn_error_message,
    webauthn_request_json,
)

__version__ = "1.9.0"

from axiam_sdk._account import MailedLink, parse_mailed_link
from axiam_sdk._decision_memo import DecisionMemo
from axiam_sdk._pq_tls import PostQuantumKexAvailability
from axiam_sdk._second_factor import SecondFactorProof
from axiam_sdk._telemetry import (
    Refresh,
    RequestEnd,
    RequestStart,
    Retry,
    SsfUnjudged,
    TelemetryEvent,
    TelemetryHook,
)

__all__ = [
    "ACCESS_TOKEN_TYPE",
    "RevocationFeed",
    "revocation_entry_for",
    "JWT_TOKEN_TYPE",
    # §17 decision memo, §19 telemetry hooks (D5).
    "DecisionMemo",
    "TelemetryEvent",
    "TelemetryHook",
    "RequestStart",
    "RequestEnd",
    "Retry",
    "Refresh",
    "SsfUnjudged",
    # §6.2 post-quantum key exchange (contract 1.70).
    "PostQuantumKexAvailability",
    "__version__",
    "AxiamClient",
    "AsyncAxiamClient",
    "LoginResult",
    "User",
    "AccessCheck",
    "AccessResult",
    "DeviceAuthorization",
    "DeviceToken",
    "ExchangedToken",
    "RequestedPermission",
    "RequestingPartyToken",
    "ResourceSet",
    "RptPermission",
    "UmaChallenge",
    "UmaChallenger",
    "uma_parse_challenge",
    "uma_challenge_header",
    "UMA_TICKET_GRANT_TYPE",
    "UMA_PROTECTION_SCOPE",
    "UMA_CLAIM_TOKEN_FORMAT",
    "ReasonCode",
    "VerifiedLogoutToken",
    "BatchCheckResult",
    "UserInfo",
    "TokenCnf",
    "TokenValidation",
    "TokenIntrospection",
    "AuthError",
    "AuthzError",
    "SecondFactorRequired",
    "SecondFactorProof",
    "MailedLink",
    "parse_mailed_link",
    "NetworkError",
    "OAuthProtocolError",
    "OidcConfiguration",
    "MtlsEndpointAliases",
    "IdTokenClaims",
    "AuthorizationRequest",
    "OidcTokenSet",
    "IntrospectionResult",
    "SsoStartResult",
    "SsoCompleteResult",
    # Contract 1.38's public "Sign in with X" surface. `protocol` -- not
    # `provider_kind` -- selects which start operation to call (§12.1 note 10),
    # so the three discriminants are exported to compare against.
    "FederationProvider",
    "FederationProviderList",
    "PROTOCOL_OIDC_CONNECT",
    "PROTOCOL_OAUTH2",
    "PROTOCOL_SAML",
    "HANDOFF_QUERY_PARAM",
    "HANDOFF_CODE_TTL_SECONDS",
    "OidcStateStore",
    "OidcStateEntry",
    "MemoryOidcStateStore",
    # §24 WebAuthn / passkeys. The relying-party layer is on both clients; the
    # helpers below are §24.6a's JSON bridge and §24.6b rule 5's error
    # classification, both of which work with no authenticator present.
    "WebauthnChallenge",
    "WebauthnCredential",
    "WebauthnFailure",
    "WebauthnLoginResult",
    "WebauthnWorkspace",
    "classify_webauthn_error",
    "webauthn_error_message",
    "webauthn_request_json",
    # §25 account lifecycle and MFA enrolment.
    "FederationLinkResult",
    "LinkableProvider",
    "LinkedProvider",
    "LinkProof",
    "MfaEnrollment",
    "MyProviderLinks",
    "ProviderLinkOffer",
    "ProviderLinkStart",
    "ProviderLinkStepUp",
    "PasswordResetContext",
    # §26 pushed authorization requests (RFC 9126).
    "PushedAuthorizationRequest",
    # §37 native sign-in with a provider ID token: `login_with_provider_id_token` and
    # `native_nonce` are methods of both clients; this is the pair `native_nonce` returns.
    "ProviderNonce",
    # §28 MCP resource-server helpers (RFC 9728 + RFC 6750). Framework-agnostic
    # and I/O-free, so they live at the top level rather than under
    # `axiam_sdk.fastapi`/`axiam_sdk.django` — `serve_protected_resource_metadata`
    # is the one §28 operation that is framework-specific and stays there.
    "ProtectedResourceMetadata",
    "ProtectedResourceMetadataDocument",
    "bearer_challenge",
    "protected_resource_metadata",
    # §28.12 RFC 7592 client configuration: the three operations are methods of
    # both clients; this is the type they read, replace and return.
    "ClientRegistration",
    # §33 CIBA: the four operations are methods of both clients; these are the
    # types around them, and the two distinct terminal outcomes of §33.4.
    "CIBA_GRANT_TYPE",
    "AsyncCibaClock",
    "CibaAccessDeniedError",
    "CibaClock",
    "CibaExpiredTokenError",
    "CibaInitiateResponse",
    "CibaRequestSigner",
    "SystemCibaClock",
]
