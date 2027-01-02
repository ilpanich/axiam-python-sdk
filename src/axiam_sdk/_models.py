"""Typed Pydantic v2 models (D-06/D-07/D-21).

Token-bearing fields use ``SecretStr`` (D-07) — it *is* the Python §7
``Sensitive`` type: it redacts its value in ``repr``/``str``, in
``model_dump_json()``, and in ``model_dump(mode="json")``, and only exposes
the raw value via ``.get_secret_value()``. Plain ``model_dump()`` (python
mode, the default) does **not** itself redact — it returns the
``SecretStr`` object unchanged, so ``.get_secret_value()`` remains callable
on the dumped value; only ``str()``/``repr()`` of that object (or a JSON
dump) render the redacted form. Cross-SDK conformance review F-11.
"""

from __future__ import annotations

from pydantic import AliasChoices, BaseModel, Field, SecretStr

from axiam_sdk._errors import AuthError


class LoginResult(BaseModel):
    """Result of ``AxiamClient.login()`` / ``AsyncAxiamClient.login()`` (D-21, SDK-Q08).

    A single model with a literal ``mfa_required: bool`` field — the caller
    checks the flag, and if true, calls ``verify_mfa(mfa_token, code)``.

    ``mfa_token`` is the SDK's field-name for the server's wire-level
    ``challenge_token`` (``MfaRequiredResponse.challenge_token`` /
    ``MfaVerifyRequest.challenge_token`` in
    ``crates/axiam-api-rest/src/handlers/auth.rs``) — a snake_case-preserving
    rename matching this SDK's ``verify_mfa(mfa_token, code)`` signature.
    """

    mfa_required: bool
    mfa_token: SecretStr | None = None
    #: CONTRACT.md §25.2 rule 1 — the tenant requires MFA and this account has
    #: none. An outcome, not an error: the server answers ``403`` with a setup
    #: token, and before contract 1.28 that reached the caller as an
    #: ``AuthzError``, saying they lacked permission to log in when what the
    #: server said was recoverable. Pass :attr:`setup_token` to
    #: ``mfa_setup_enroll``, show the user the URI, then ``mfa_setup_confirm``,
    #: which completes this login.
    #:
    #: Additive here rather than a new variant, because this model has always
    #: been one type with flags rather than a discriminated union — so nothing
    #: that reads ``mfa_required`` today has to change.
    mfa_setup_required: bool = False
    setup_token: SecretStr | None = None
    user_id: str | None = None
    tenant_id: str | None = None
    session_id: str | None = None
    expires_in: int | None = None
    organization_level: bool = False
    """Whether the account that just signed in is an **organization-level**
    principal — CONTRACT.md §5.2.

    Such a principal's record lives in its organization's reserved tenant, so
    its global grants apply in every tenant of that organization, and it can act
    on a different one by sending a different ``X-Axiam-Tenant`` on the next
    request — no re-login, because it already is a principal of every tenant
    there.

    An ordinary tenant principal is a principal of exactly one tenant. Changing
    the header for one of those produces a ``403``, so this flag is what an
    application checks *before* offering a tenant switch, rather than
    discovering the answer from a failed request.

    ``False`` on a completed login against a server older than contract 1.31,
    and ``False`` on the two pending outcomes, where no principal has been
    established yet.

    Since contract 1.35 that reach can be narrowed per assignment, so this flag
    alone no longer decides what to offer: consult
    :attr:`reachable_tenant_ids` as well (§5.2.3 rule 3).
    """

    principal_tenant_id: str | None = None
    """The tenant this principal's record **lives in** — CONTRACT.md §5.2.2.

    Distinct from the tenant a request *acts on*: the two are the same value for
    every ordinary principal and diverge only once an organization-level one
    selects another tenant.

    This is where the account's own credentials belong, and what a §23
    registration record for *this* account must be sealed against — see
    ``AxiamClient.opaque_enrollment_for_self``.

    Falls back to the acting tenant the server reported when it omits this,
    which is exactly right there: a server older than contract 1.34 cannot
    switch the acting tenant, so the two cannot differ.
    """

    principal_tenant_slug: str | None = None
    """Slug of :attr:`principal_tenant_id` — ``"organization"`` for an
    organization-level principal. ``None`` when the server omits it.
    """

    org_id: str | None = None
    """The caller's organization as a UUID — CONTRACT.md §5.2.2 rule 3.

    Read this rather than resolving a slug through ``GET
    /api/v1/organizations``, which is ``super-admin``-only and, for a deployment
    operator from AXIAM 1.9.0, lists every organization: never take the first
    item for the caller's own.
    """

    reachable_tenant_ids: tuple[str, ...] | None = None
    """The tenants this caller's roles reach, when narrowed — CONTRACT.md
    §5.2.3.

    ``None`` means **unrestricted**, which is both the common case and the only
    thing a server older than contract 1.35 can mean. A present tuple is a
    deliberately narrowed organization-level account: confine any tenant switch
    to it, because naming anything outside is refused at the header (§5.2.3
    rule 4).

    Note the pairing with :attr:`organization_level`: a narrowed account still
    reports ``True`` there, so gating on that flag alone offers tenants the
    server will refuse.
    """

    model_config = {"frozen": True}


class DeviceToken(BaseModel):
    """``AxiamClient.authenticate_device()``'s result — CONTRACT.md §6.1
    rules 6-10 (contract 1.51), the mTLS device login.

    Adopted as the client's credential exactly as a :class:`LoginResult` is:
    subsequent REST calls carry ``access_token`` as ``Authorization: Bearer``
    (rule 6). **There is no refresh token** (D-6 of the dogfooding
    remediation plan): re-authenticating is calling
    :meth:`~axiam_sdk.AxiamClient.authenticate_device` again, which costs one
    TLS handshake, so a later ``401`` on this token is surfaced as
    ``AuthError`` without a refresh attempt.
    """

    access_token: SecretStr
    """The bearer credential. Adopted, never returned to a caller who did
    not ask for it — but unlike a cookie-jar session, this SDK has nowhere
    else to put it, so it is handed back here, wrapped (§7)."""

    token_type: str
    """Always ``"Bearer"`` — including for a certificate-bound token: rule 9
    says boundness is decided from the token's ``cnf`` claim alone, never
    from this field."""

    expires_in: int
    """The access-token lifetime in seconds (server default 900)."""

    model_config = {"frozen": True}


class User(BaseModel):
    """An authenticated identity, as returned by ``GET /api/v1/auth/me`` or
    resolved locally from a verified JWT's claims."""

    user_id: str
    tenant_id: str
    username: str | None = None
    email: str | None = None
    permissions: list[str] = []

    model_config = {"frozen": True}


class AccessCheck(BaseModel):
    """A single authorization check request (``check_access``/``can``)."""

    action: str
    resource_id: str
    scope: str | None = None

    model_config = {"frozen": True}


class AccessResult(BaseModel):
    """The result of a single authorization check."""

    allowed: bool
    """Whether the checked action is permitted.

    **This field alone carries the outcome.** :attr:`reason_code` explains it
    and never contradicts it.
    """

    reason: str | None = None
    """Human-readable explanation, when the server sent one."""

    reason_code: str | None = None
    """Machine-readable decision reason (CONTRACT.md §11 rule 9, B1
    deny-override): ``"allowed"``, ``"no_grant"`` or ``"denied_by_rule"``.

    **The two refusals mean opposite things to the person on the other end.**
    ``no_grant`` says *ask an admin for access*; ``denied_by_rule`` says *an
    admin has already decided*. An application that cannot tell them apart
    sends users to raise tickets that will be refused — which is why the
    contract forbids collapsing them into a bare ``False``.

    ``None`` when the server omits the field: a newer SDK against an older
    server treats it as absent, never as an error. An unrecognised value is
    surfaced verbatim and never changes :attr:`allowed`, which is why this is
    a plain ``str`` rather than an enum — a code the SDK has never heard of
    still reaches the caller intact.
    """

    model_config = {"frozen": True}


class ReasonCode:
    """The three ``reason_code`` values CONTRACT.md §11 rule 9 defines.

    Constants rather than an ``Enum``, so an unrecognised server value is
    still a valid :attr:`AccessResult.reason_code` and reaches the caller — an
    ``Enum`` would force the SDK to drop it or raise on it.
    """

    ALLOWED = "allowed"
    """An allow grant matched and no deny did."""

    NO_GRANT = "no_grant"
    """Nothing matched — default deny. *Ask an admin for access.*"""

    DENIED_BY_RULE = "denied_by_rule"
    """An explicit deny rule matched and overrode any allow. *An admin has
    already decided.*"""


class BatchCheckResult(BaseModel):
    """The result of a batch authorization check (``batch_check``) — one
    ``AccessResult`` per input ``AccessCheck``, in the same order."""

    results: list[AccessResult]

    model_config = {"frozen": True}


class MtlsEndpointAliases(BaseModel):
    """RFC 8705 §5 ``mtls_endpoint_aliases`` — the seven endpoints re-based on
    the host that performs the mutual-TLS handshake (wire schema
    ``MtlsEndpointAliases``, contract 1.40; the seventh,
    ``backchannel_authentication_endpoint``, contract 1.58).

    A TLS listener decides whether to request a client certificate during the
    handshake, before it has seen any HTTP, so "ask for a certificate on
    ``/oauth2/token`` but not on ``/oauth2/authorize``" is not something one
    listener can do. A deployment wanting both runs two, and this object names
    the second.

    Only these seven are ever aliased. ``authorization_endpoint`` and
    ``end_session_endpoint`` are front-channel and ``jwks_uri`` is public key
    material, so CONTRACT.md §21.3 rule 2 forbids synthesising an alias for any
    of them — sending a browser to an mTLS host raises a native
    certificate-chooser dialog most users cannot answer. ``issuer`` is not an
    endpoint and does not move either: §12.4 rule 3 still compares ``iss``
    against it by exact string.

    Every field is optional even though the server's schema marks all seven
    required. AXIAM builds them from one path through a shared macro and so
    always publishes the complete set, but RFC 8705 §5 permits an OP to alias
    fewer, and the shape of this member must never be why a client stops
    working — the same principle rule 2 point 1 states for the object as a
    whole, one level in. An absent entry falls back to the top-level endpoint
    of the same name, exactly as an absent object does.
    """

    token_endpoint: str | None = None
    """RFC 8705 §2 client authentication, and §3 the mint of a
    certificate-bound token."""

    userinfo_endpoint: str | None = None
    """OIDC Core §5.3, reached with an access token that may carry ``cnf``."""

    revocation_endpoint: str | None = None
    """RFC 7009 §2.1 — authenticates the client."""

    introspection_endpoint: str | None = None
    """RFC 7662 §2.1 — authenticates the caller."""

    device_authorization_endpoint: str | None = None
    """RFC 8628 §3.1 — authenticates the client."""

    pushed_authorization_request_endpoint: str | None = None
    """RFC 9126 §2 — authenticates the client."""

    backchannel_authentication_endpoint: str | None = None
    """CIBA Core §7 — authenticates the client (CONTRACT.md §33, the seventh
    alias of §21.3.1 since contract 1.58): a ``tls_client_auth`` CIBA client
    presents its certificate at ``bc-authorize`` as at the token endpoint."""

    model_config = {"frozen": True}


class OidcConfiguration(BaseModel):
    """The OIDC Discovery 1.0 metadata document served by ``GET
    /.well-known/openid-configuration`` (wire schema ``OidcDiscoveryDocument``,
    CONTRACT.md §12.1). Every field is required by the server's schema.

    Field names keep their wire (snake_case) spelling deliberately — this
    IS a protocol document, cross-referenced against OIDC Discovery 1.0 /
    RFC 8414 by field name, so renaming would be a lossy translation
    (mirrors ``the TypeScript SDK's src/node/oidcTypes.ts``).

    ``issuer`` is the **authoritative** issuer for ID-token validation
    (CONTRACT.md §12.4 rule 3). It may legitimately differ from the client's
    ``base_url`` when AXIAM runs behind a proxy, so this SDK never rejects a
    document on an issuer/base-URL mismatch (§12.3 rule 6). Likewise
    ``jwks_uri`` is read from here rather than hardcoded.
    """

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    revocation_endpoint: str
    introspection_endpoint: str
    response_types_supported: list[str]
    subject_types_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    scopes_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    claims_supported: list[str]
    grant_types_supported: list[str]

    device_authorization_endpoint: str | None = None
    """RFC 8628 device authorization endpoint (§14.1).

    Optional because a server that does not implement the device grant does
    not advertise it, and because this document may come from a non-AXIAM OP.
    Its absence is an error at call time, never a cue to build the URL by
    concatenation.
    """

    pushed_authorization_request_endpoint: str | None = None
    """RFC 9126 pushed authorization request endpoint (§26.1).

    Optional for the same reason as the two around it, and with the same rule:
    its absence is an error at call time, never a cue to build
    ``<issuer>/oauth2/par`` by concatenation.
    """

    end_session_endpoint: str | None = None
    """OIDC RP-Initiated Logout 1.0 endpoint (§12.7.2 rule 1).

    Optional for the same reason, and the rule is stricter here: §12.7.2
    rule 1 forbids synthesising this URL from the issuer. Code that
    concatenates works against AXIAM and breaks against every other OP the
    same application is pointed at.
    """

    backchannel_logout_supported: bool | None = None
    """Whether the OP sends back-channel logout tokens."""

    backchannel_logout_session_supported: bool | None = None
    """Whether those logout tokens carry ``sid``. AXIAM always sends it."""

    code_challenge_methods_supported: list[str] | None = None
    """RFC 8414 §2 / RFC 7636 §4.3 — the PKCE code-challenge methods the
    authorization endpoint accepts (contract 1.42, §21.5).

    AXIAM publishes ``["S256"]`` and refuses ``plain``. **Optional here even
    though ``openapi.json`` marks it required**, and deliberately so: §21.5
    spells out that RFC 8414 defines no default for this member, so its
    absence does not mean ``S256`` — it means a conforming client cannot
    establish that PKCE is available at all. Modelling it required would
    reject both a pre-1.42 AXIAM document (it was absent until the first OIDF
    conformance run reported it NOT FOUND) and every non-AXIAM OP that omits
    it, which is the same reason every neighbouring member here is optional.

    This SDK does not consult it: §12 always sends ``code_challenge_method=
    S256`` and has no ``plain`` fallback to negotiate away (§12.2 rule 2).
    """

    token_endpoint_auth_signing_alg_values_supported: list[str] | None = None
    """RFC 8414 §2 — the JWS algorithms the token endpoint accepts on a
    ``private_key_jwt`` client assertion (contract 1.42, §21.5).

    AXIAM publishes ``["PS256", "ES256", "EdDSA"]``. Optional for the same
    reason as the member above, and additionally because the member is
    meaningless to a deployment that registers no ``private_key_jwt`` client.
    """

    revocation_endpoint_auth_methods_supported: list[str] | None = None
    """RFC 8414 §2 — how the revocation endpoint authenticates a client
    (contract 1.60, §21.5): the token endpoint's list, public clients included.

    **Optional here even though ``openapi.json`` marks it required**: a server
    before 1.0.0 omits all four of these revocation/introspection members, and
    RFC 8414 then reads this one as ``client_secret_basic`` alone. Like
    ``token_endpoint_auth_methods_supported`` it describes the deployment and
    never changes the method this SDK authenticates with (§12.1 rules 3, 4).
    """

    introspection_endpoint_auth_methods_supported: list[str] | None = None
    """RFC 8414 §2 — how the introspection endpoint authenticates a client
    (contract 1.60, §21.5): the token endpoint's list without ``none``, since
    introspection refuses a public client. Optional, as above."""

    revocation_endpoint_auth_signing_alg_values_supported: list[str] | None = None
    """RFC 8414 §2 — the JWS algorithms a ``private_key_jwt`` assertion may
    use at the revocation endpoint (contract 1.60, §21.5). Optional, as above."""

    introspection_endpoint_auth_signing_alg_values_supported: list[str] | None = None
    """RFC 8414 §2 — the same, at the introspection endpoint (contract 1.60,
    §21.5). Optional, as above."""

    backchannel_authentication_endpoint: str | None = None
    """CIBA Core §4 backchannel authentication endpoint (CONTRACT.md §33.1,
    contract 1.58). Optional: its absence is "this server does not support
    CIBA", raised at call time, never a cue to build the URL."""

    backchannel_token_delivery_modes_supported: list[str] | None = None
    """CIBA delivery modes the server offers (AXIAM: ``["poll", "ping"]``). A
    statement about the server, not about this client's registration."""

    backchannel_user_code_parameter_supported: bool | None = None
    """Whether the server accepts a CIBA ``user_code`` (AXIAM: ``false``; this
    SDK never sends one)."""

    backchannel_authentication_request_signing_alg_values_supported: list[str] | None = None
    """The JWS algorithms a signed CIBA request may use (AXIAM:
    ``["PS256", "ES256", "EdDSA"]``, §33.2)."""

    mtls_endpoint_aliases: MtlsEndpointAliases | None = None
    """RFC 8705 §5 endpoint aliases for a deployment that terminates mutual
    TLS on a host other than the issuer's own (contract 1.40, §21.3 rule 2).

    Optional, and **``None`` means "no separate host", not "mTLS
    unsupported"**: a deployment running ``client_auth = optional`` on one
    listener serves both populations at the conventional endpoints and
    correctly publishes nothing here. A client treating absence as an error
    would refuse the most common mTLS topology AXIAM ships. The server omits
    the key rather than serialising ``null``.
    """

    model_config = {"frozen": True}


class IdTokenClaims(BaseModel):
    """The decoded, **already-validated** ID-token claim set carried by
    ``OidcTokenSet.id_claims`` (CONTRACT.md §12.1).

    Claim names are kept verbatim in their JWT/OIDC spelling (``iss``,
    ``sub``, ``aud``, ...) rather than renamed: they are protocol
    identifiers a caller cross-references against OIDC Core. ``extra =
    "allow"`` is mandated by §12.1 — the ID token's full claim set is not
    enumerated by ``openapi.json`` (the field is typed as an opaque string
    there), so unknown claims MUST be preserved and MUST NOT be rejected.
    """

    iss: str
    sub: str
    aud: str | list[str]
    exp: int
    iat: int
    nbf: int | None = None
    nonce: str | None = None
    azp: str | None = None

    model_config = {"frozen": True, "extra": "allow"}


class AuthorizationRequest(BaseModel):
    """The result of ``oidc_begin`` — everything the caller needs to start
    an authorization-code + PKCE login (CONTRACT.md §12.1).

    **The caller owns this state** (§12.3 rule 1). The SDK stores nothing:
    it keeps no copy of ``state``, ``nonce``, or ``code_verifier`` in
    process-global state or any implicit cache. Persist all three in your
    own HTTP session (or in an ``OidcStateStore``), redirect the browser to
    ``url``, and pass ``nonce`` + ``code_verifier`` back into
    ``oidc_exchange`` when the code arrives.
    """

    url: str
    state: str
    nonce: str
    code_verifier: SecretStr

    model_config = {"frozen": True}


class PushedAuthorizationRequest(BaseModel):
    """The result of ``oidc_par`` (CONTRACT.md §26.1).

    The server answered **201** — RFC 9126 §2.2 specifies Created, and a
    success predicate written ``== 200`` would treat every successful push as
    a failure.

    ``state``, ``nonce`` and ``code_verifier`` are carried straight through
    from the ``AuthorizationRequest`` that was pushed: §26.2 rule 1 forbids a
    second generator, and rule 6 wants exactly one ``code_verifier`` so there
    is no second place for the two to disagree.
    """

    authorization_url: str
    """Where to redirect the browser.

    Carries **exactly** ``client_id`` and ``request_uri``. Not
    ``response_type``, not ``redirect_uri``, not ``scope``, not ``state`` — the
    server refuses a request that mixes a ``request_uri`` with inline
    authorization parameters rather than merging them, because merging is
    where parameter confusion lives (§26.2 rule 2).
    """

    request_uri: SecretStr
    """The opaque, single-use handle.

    Secret per §26.5: short-lived and single-use are both reasons it gets
    treated as harmless, but between the push and the redirect it is a bearer
    handle to a fully-formed authorization request, and a log line is the wrong
    place for it to sit for the length of that window.
    """

    expires_in: int
    state: str
    nonce: str
    code_verifier: SecretStr

    model_config = {"frozen": True}


class OidcTokenSet(BaseModel):
    """A token set returned by the OAuth2 token endpoint (wire schema
    ``TokenResponse``), returned by ``oidc_exchange``, ``oidc_refresh``, and
    ``login_client_credentials`` (CONTRACT.md §12.1).

    ``access_token``, ``refresh_token``, and ``id_token`` are ``SecretStr``
    (§12.5) — the Python §7 ``Sensitive`` equivalent: ``repr``, ``str``,
    ``model_dump_json()``, and ``model_dump(mode="json")`` all redact them.
    Plain ``model_dump()`` (python mode) does **not** redact by itself — it
    hands back the ``SecretStr`` object, off which ``.get_secret_value()``
    still reaches the raw value; only stringifying or JSON-serializing that
    object redacts it. The raw value is otherwise reachable only through
    ``.get_secret_value()`` (cross-SDK conformance review F-11).

    ``id_claims`` is present exactly when ``id_token`` is, and holds the
    **already-validated** claim set (§12.4) — validation happens before
    this object is ever constructed, so an ``OidcTokenSet`` in your hands is
    never partially trusted (§12.4 rule 7).
    """

    access_token: SecretStr
    token_type: str
    expires_in: int
    scope: str | None = None
    refresh_token: SecretStr | None = None
    id_token: SecretStr | None = None
    id_claims: IdTokenClaims | None = None

    model_config = {"frozen": True}


class ProviderNonce(BaseModel):
    """The nonce pair of a native sign-in (CONTRACT.md §37.4), returned by
    :meth:`~axiam_sdk.AxiamClient.native_nonce`.

    ``raw`` is the **preimage**: the value
    :meth:`~axiam_sdk.AxiamClient.login_with_provider_id_token` sends to AXIAM.
    It is a ``SecretStr`` (§37.6) — unlike the nonce of §12.3 rule 2 it is a
    credential, because together with the provider's ID token it signs the user
    in — so ``repr``, ``str`` and JSON serialization redact it. Hold it only for
    the length of the attempt.

    ``hashed`` is ``SHA-256(raw)`` as 64 lower-case hexadecimal characters: the
    value to give the provider's native SDK as *its* nonce. It travels to the
    provider and into the token, so it is a plain string.
    """

    raw: SecretStr
    hashed: str

    model_config = {"frozen": True}


class IntrospectionResult(BaseModel):
    """The RFC 7662 introspection result (wire schema
    ``IntrospectionResponse``, CONTRACT.md §12.1). Only ``active`` is
    guaranteed; the server omits the metadata fields for an inactive
    token."""

    active: bool
    sub: str | None = None
    client_id: str | None = None
    scope: str | None = None
    token_type: str | None = None
    exp: int | None = None
    iat: int | None = None

    cnf: TokenCnf | None = None
    """The sender constraint of the token (RFC 8705 §3.2, RFC 9449 §6.2). A service that
    decides on introspection MUST apply the §10.1 rule 9 binding rule to it: ``None`` is
    unbound, while an object naming no known method (``{}`` included) is refused."""

    aud: str | list[str] | None = None
    """Who the token is for; ``None`` when the server says nothing."""

    permissions: tuple[RptPermission, ...] | None = None
    """An RPT's permissions (§20). ``None`` (not an RPT) differs from an empty tuple."""

    model_config = {"frozen": True}


class SsoStartResult(BaseModel):
    """The result of ``sso_start`` (wire schema ``OidcStartResponse``,
    CONTRACT.md §12.1).

    There is deliberately **no nonce**: on the federation path the nonce
    never leaves the server (§12.1 note 7). Round-trip ``state`` into
    ``sso_complete`` unmodified — the server stores it single-use with a
    10-minute TTL and recovers the whole login context from it.
    """

    authorize_url: str
    state: str
    expires_in_secs: int

    model_config = {"frozen": True}


class SsoCompleteResult(BaseModel):
    """The result of ``sso_complete`` (wire schema
    ``SsoLoginSuccessResponse``, CONTRACT.md §12.1).

    Carries **no token material** — the session arrives as ``Set-Cookie``,
    so the §4 cookie jar is what actually captures it (§12.1 note 6)."""

    user_id: str
    session_id: str
    expires_in: int
    redirect_uri: str

    model_config = {"frozen": True}


class FederationProvider(BaseModel):
    """One sign-in button (wire schema ``PublicFederationProvider``,
    CONTRACT.md §12.1).

    This is an **unauthenticated** response and carries only what a button
    needs. There is no ``client_id``, no ``metadata_url``, no endpoint URL
    and no secret — absent by construction rather than filtered out — and
    §12.1 note 9 forbids an SDK from expecting one.
    """

    id: str
    """Config id, to be echoed back to the matching start operation.

    Pass it through unmodified: inheritance is resolved server-side (§12.1
    note 13) and this id is how the server is told what resolution
    produced."""

    provider_kind: str
    """Which provider this is, for the button's branding — ``google``,
    ``github``, ``generic_oidc``, … **Not** what selects the start
    operation; see :attr:`protocol`."""

    display_name: str
    """The operator's display name for the provider."""

    protocol: str
    """``OidcConnect``, ``Saml`` or ``OAuth2`` — the value that selects
    which start operation to call (§12.1 note 10). Compare against
    ``PROTOCOL_OIDC_CONNECT``/``PROTOCOL_OAUTH2``/``PROTOCOL_SAML``.

    Kept as the wire string rather than narrowed to an enum: the server owns
    this vocabulary, and an SDK enum would turn a value added server-side
    into a validation failure for the whole list.

    An ``OAuth2`` provider issues **no ID token** — the server authenticates
    by calling a configured userinfo endpoint, so there is no signature, no
    ``nonce`` and no ``aud`` (§12.1 note 11). A surface rendering these
    buttons SHOULD make that distinction visible rather than presenting the
    two as equivalent."""

    has_bundled_mark: bool
    """Whether AXIAM ships this provider's own sign-in mark, which its
    button must then use. ``False`` for the generic kinds, whose buttons
    read "Sign in with ``display_name``" and use :attr:`button_icon` where
    the operator uploaded one."""

    inherited: bool
    """``True`` when the provider is inherited from the organization rather
    than configured on this tenant (§12.1 note 13). Informational — it is
    not needed to sign in, and nothing in this SDK computes it."""

    button_icon: str | None = None
    """The operator's uploaded button icon as a bounded raster ``data:``
    URL. ``None`` for most providers: present only for generic ones whose
    operator uploaded a mark."""

    model_config = {"frozen": True}


class FederationProviderList(BaseModel):
    """The result of ``sso_providers`` (wire schema
    ``PublicFederationProvidersResponse``, CONTRACT.md §12.1).

    An **empty** :attr:`providers` is a normal success, never an error
    (§12.1 note 9).
    """

    providers: list[FederationProvider]

    model_config = {"frozen": True}


class UserInfo(BaseModel):
    """The authenticated caller's OIDC-style identity claims returned by the
    gRPC-only ``get_user_info`` operation (CONTRACT.md §1.1) — the low-latency
    counterpart of the server's REST ``GET /oauth2/userinfo`` endpoint.

    ``sub``, ``tenant_id`` and ``org_id`` are always populated. ``email`` is
    present only when the access token carries the ``email`` scope, and
    ``preferred_username`` only with the ``profile`` scope; the server gates
    these exactly as the REST endpoint does, and the SDK maps an absent
    protobuf ``optional`` field to ``None``."""

    sub: str
    tenant_id: str
    org_id: str
    email: str | None = None
    preferred_username: str | None = None
    """May be ``None`` although the ``profile`` scope was granted: the server leaves out a
    username that reads as an address nobody vouches for."""

    email_verified: bool | None = None
    """Comes with :attr:`email`. Where it is ``False`` or ``None``, the address may be no more
    than what the account's holder entered: do not recognise a person by it."""

    model_config = {"frozen": True}


class TokenCnf(BaseModel):
    """RFC 7800 confirmation, as ``TokenService`` carries it over gRPC
    (CONTRACT.md §1.1.1 rule 3, §10.3, contract 1.51).

    Present on :attr:`TokenValidation.cnf` / :attr:`TokenIntrospection.cnf`
    **only** when the inspected token is sender-constrained — absent means
    unbound, which is why this model is never constructed for an unbound
    token (the field on the parent model is ``None`` instead). ``x5t_s256``/
    ``jkt`` are each ``None`` when that half of the confirmation was not set,
    which happens for an ordinary single-method binding and — per §10.3
    rule 3 — must NOT be read the same as this whole object being absent: a
    :class:`TokenCnf` with both members ``None`` names a confirmation method
    this SDK does not recognise, and :meth:`TokenValidation.verify_possession`
    / :meth:`TokenIntrospection.verify_possession` refuse it rather than
    treating it as unconstrained.
    """

    x5t_s256: str | None = Field(
        default=None,
        # The JSON member is "x5t#S256" (RFC 8705 §3.1).
        validation_alias=AliasChoices("x5t_s256", "x5t#S256"),
        serialization_alias="x5t#S256",
    )
    """RFC 8705 §3.1 — base64url-unpadded SHA-256 of the DER client
    certificate, when the token is certificate-bound."""

    jkt: str | None = None
    """RFC 9449 §6.1 — base64url-unpadded RFC 7638 DPoP key thumbprint,
    when the token is DPoP-bound."""

    model_config = {"frozen": True}


def _verify_cnf_possession(
    cnf: TokenCnf | None,
    *,
    certificate_thumbprint: str | None,
    dpop_thumbprint: str | None,
) -> None:
    """Shared by :meth:`TokenValidation.verify_possession` and
    :meth:`TokenIntrospection.verify_possession`: CONTRACT.md §10.3 rule 1
    points both back at §10.1 rule 9, so both apply the identical local and
    gRPC verification. Delegates to :func:`axiam_sdk._jwks.verify_token_binding`
    by building the same ``{"cnf": {...}}`` claims shape a JWT decode would
    produce — the rule-9 table lives in exactly one place either way.

    Raises:
        AuthError: per :func:`~axiam_sdk._jwks.verify_token_binding`.
    """
    from axiam_sdk._jwks import verify_token_binding

    claims: dict[str, object] = (
        {"cnf": {"x5t#S256": cnf.x5t_s256, "jkt": cnf.jkt}} if cnf is not None else {}
    )
    verify_token_binding(
        claims,
        certificate_thumbprint=certificate_thumbprint,
        dpop_thumbprint=dpop_thumbprint,
    )


class TokenValidation(BaseModel):
    """``TokenGrpcClient.validate_token()``'s result — every field
    ``axiam.v1.TokenService/ValidateToken`` returns (CONTRACT.md §1.1.1
    rule 3, contract 1.51)."""

    valid: bool
    """Signature, expiry and tenant check out. **Not** "usable as
    presented" — see :meth:`verify_possession` (§10.3 rule 2)."""

    subject_id: str | None = None
    tenant_id: str | None = None
    org_id: str | None = None
    exp: int | None = None

    cnf: TokenCnf | None = None
    """``None`` means unbound. **Boundness is decided from this field
    alone** — never from :attr:`token_type`, which reads ``"Bearer"`` for a
    certificate-bound token too (rule 5)."""

    token_type: str | None = None
    """``"Bearer"`` or ``"DPoP"`` (RFC 9449 §5) — redundant with, and
    subordinate to, :attr:`cnf` (rule 5)."""

    model_config = {"frozen": True}

    def verify_possession(
        self,
        *,
        certificate_thumbprint: str | None = None,
        dpop_thumbprint: str | None = None,
    ) -> None:
        """CONTRACT.md §10.3 rule 2 / §10.1 rule 9: raise unless the caller
        proves possession of the key :attr:`cnf` names. A **valid** token
        with :attr:`cnf` ``None`` is a bearer token and is accepted; a token
        that is not :attr:`valid` is always refused.

        Args:
            certificate_thumbprint: The peer certificate's ``x5t#S256`` on
                *this* connection, or ``None``.
            dpop_thumbprint: The ``jkt`` of a DPoP proof the caller has
                already verified for *this* request, or ``None``.

        Raises:
            AuthError: :attr:`valid` is false (a refused token has no binding to prove), or
                per :func:`~axiam_sdk._jwks.verify_token_binding`.
        """
        if not self.valid:
            raise AuthError("the token is not valid (CONTRACT.md §10.3 rule 5)")
        _verify_cnf_possession(
            self.cnf,
            certificate_thumbprint=certificate_thumbprint,
            dpop_thumbprint=dpop_thumbprint,
        )


class TokenIntrospection(BaseModel):
    """``TokenGrpcClient.introspect_token()``'s result — the RFC 7662 set
    ``axiam.v1.TokenService/IntrospectToken`` returns (CONTRACT.md §1.1.1
    rule 3, contract 1.51)."""

    active: bool
    """RFC 7662 §2.2. **Not** "usable as presented" — see
    :meth:`verify_possession` (§10.3 rule 2)."""

    sub: str | None = None
    tenant_id: str | None = None
    org_id: str | None = None
    iss: str | None = None
    iat: int | None = None
    exp: int | None = None
    jti: str | None = None
    scope: str | None = None
    client_id: str | None = None

    token_type: str | None = None
    """``"Bearer"`` or ``"DPoP"`` — see :attr:`TokenValidation.token_type`;
    the same rule-5 caution applies."""

    cnf: TokenCnf | None = None
    """``None`` means unbound — see :attr:`TokenValidation.cnf`."""

    permissions: tuple[RptPermission, ...] = ()
    """UMA 2.0 (§20) — present only on an RPT."""

    ext_exchange_iss: str | None = None
    """X4 cross-domain provenance — the foreign issuer whose subject token
    bought this one, when there was one."""

    model_config = {"frozen": True}

    def verify_possession(
        self,
        *,
        certificate_thumbprint: str | None = None,
        dpop_thumbprint: str | None = None,
    ) -> None:
        """Identical rule to :meth:`TokenValidation.verify_possession`,
        applied to this operation's :attr:`active` and :attr:`cnf`.

        Raises:
            AuthError: :attr:`active` is false, or the binding is not proven.
        """
        if not self.active:
            raise AuthError("the token is not active (CONTRACT.md §10.3 rule 5)")
        _verify_cnf_possession(
            self.cnf,
            certificate_thumbprint=certificate_thumbprint,
            dpop_thumbprint=dpop_thumbprint,
        )


class DeviceAuthorization(BaseModel):
    """The ``DeviceAuthorizationResponse`` — what the device shows its user,
    plus the ``device_code`` it polls with (CONTRACT.md §14.1).

    ``device_code`` is a :class:`~pydantic.SecretStr` (§14.5): a bearer
    credential for the lifetime of the grant. ``user_code`` deliberately is
    **not** — it exists to be read aloud and typed by a human, and wrapping it
    would defeat the one thing it is for. Neither may be logged; displaying
    ``user_code`` is the caller's job.
    """

    device_code: SecretStr
    """The device's polling credential (§14.5 secret)."""

    user_code: str
    """The short code the human types into the verification page."""

    verification_uri: str
    """Where the human goes to enter :attr:`user_code`."""

    verification_uri_complete: str | None = None
    """The verification URI with the user code already embedded, when the
    server sent one — prefer it when the device can render a QR code.

    Never synthesised by concatenation when absent (§14.3): its format is the
    server's to choose.
    """

    expires_in: int
    """Seconds until the grant expires. Polling stops here (§14.2 rule 4)."""

    interval: int
    """Seconds between polls, from the response, defaulted to 5 s when the
    server omitted it (§14.2 rule 2)."""

    model_config = {"frozen": True}


class ExchangedToken(BaseModel):
    """The result of an RFC 8693 exchange (wire schema
    ``TokenExchangeResponse``, CONTRACT.md §15.1).

    **There is no ``refresh_token`` field, and that is deliberate** (§15.2
    rule 4). RFC 8693 issues none, so the model cannot represent one: an
    application that wants a fresh exchanged token re-runs the exchange. This
    result also never enters the §9 single-flight refresh guard — there is
    nothing to refresh.
    """

    access_token: SecretStr
    """The issued token (§15.5 secret)."""

    issued_token_type: str
    """What the server actually issued. Mandatory in RFC 8693 §2.2.1 and
    surfaced rather than dropped (§15.2 rule 6), so a client that asked for
    one type and got another can tell."""

    token_type: str
    """The token type (``Bearer``)."""

    expires_in: int
    """Lifetime in seconds — never longer than the subject token's remaining
    life, since the server caps it so an exchange cannot launder lifetime."""

    scope: str | None = None
    """**The granted scope, which may be narrower than requested** even on
    success (§15.2 rule 7). Read it rather than assuming the request was
    honoured verbatim."""

    model_config = {"frozen": True}


class VerifiedLogoutToken(BaseModel):
    """What a verified back-channel logout token names (CONTRACT.md §12.7.3).

    Deliberately **not** a bare ``bool``: the RP has to know *which* session to
    end, and a verifier that only says "valid" would force the caller to
    re-parse the token themselves, with none of the checks this model is proof
    of.
    """

    sid: str | None = None
    """The session that ended. **When present, end only this session** —
    falling back to "every session for ``sub``" is over-reach the AXIAM server
    itself refuses to make."""

    sub: str | None = None
    """The subject whose session ended."""

    jti: str
    """Replay identifier.

    **The RP dedups on this, not the SDK.** Back-channel delivery is
    at-least-once with retry, so a valid token legitimately arrives twice; the
    SDK has no durable store and an in-memory guard would silently drop a real
    second logout after a restart. Surfaced, never consumed.
    """

    model_config = {"frozen": True}


# ---------------------------------------------------------------------------
# §20 UMA 2.0 — Protection API and ticket grant
# ---------------------------------------------------------------------------


class ResourceSet(BaseModel):
    """A UMA resource set — an AXIAM resource seen through the Protection API
    (CONTRACT.md §20.1).

    ``id`` is **the AXIAM resource id**, not a parallel identifier: the same
    UUID is directly usable as the ``resource_id`` of a later
    :class:`RequestedPermission`, and as the resource id anywhere else in this
    SDK.
    """

    id: str | None = None
    """Assigned by the server on registration; absent on the way in."""

    name: str
    """Human-readable name, shown in the admin UI."""

    type: str | None = None
    """Free-form resource type. Defaults server-side to ``uma_resource`` when
    omitted, so a resource server that leaves it out does not produce a row
    that sorts oddly next to hand-made ones."""

    resource_scopes: list[str] = []
    """The scope names a resource server may ask for on this resource.

    **Replaced wholesale by an update, never merged** (§20.2 rule 8). This SDK
    does not read the current scopes and fold them into an update payload as a
    convenience — doing so would make removing a scope impossible through it.
    """

    model_config = {"frozen": True}


class RequestedPermission(BaseModel):
    """One ``(resource, scopes)`` pair a resource server requires (§20.1)."""

    resource_id: str
    """The AXIAM resource id — the same UUID the Protection API returned as
    ``_id``."""

    resource_scopes: list[str]
    """Scope names, each of which the resource must already declare. Matched
    exactly: no prefix or wildcard semantics in either direction."""

    model_config = {"frozen": True}


class RptPermission(BaseModel):
    """One entry of an RPT's ``permissions`` claim.

    **A record of a decision already made, not a live authorization answer**
    (§20.2 rule 7). These are the pairs the engine allowed when the RPT was
    minted; a grant revoked afterwards does not empty a live RPT. Do not cache
    them beyond the token's own expiry — which is why that expiry is short.
    """

    resource_id: str
    resource_scopes: list[str]
    exp: int
    """Absolute expiry, seconds since the epoch."""

    model_config = {"frozen": True}


class RequestingPartyToken(BaseModel):
    """The result of the uma-ticket grant (§20.1).

    **There is no ``refresh_token`` field, and that is deliberate** (§20.2
    rule 5). The grant issues none, so an RPT cannot outlive the ticket that
    authorised it; an application that wants a fresh one re-runs the grant.
    This result never enters the §9 single-flight refresh guard — there is
    nothing to refresh.
    """

    access_token: SecretStr
    """The RPT itself (§20.6 secret)."""

    token_type: str
    """Always ``Bearer``."""

    expires_in: int
    """``min(claim_token remaining, server ceiling, 300 s)``."""

    model_config = {"frozen": True}


class UmaChallenge(BaseModel):
    """A parsed ``WWW-Authenticate: UMA`` challenge (§20.3)."""

    realm: str | None = None
    """The protection realm the resource server named."""

    as_uri: str | None = None
    """The authorization server the resource server nominates.

    **Not automatically trusted.** See
    :func:`axiam_sdk.uma_parse_challenge`."""

    ticket: SecretStr | None = None
    """The ticket to exchange — a bearer credential for its 60-second life."""

    model_config = {"frozen": True}
