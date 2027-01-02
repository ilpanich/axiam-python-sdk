# axiam-sdk (Python)

[![CI](https://github.com/ilpanich/axiam-python-sdk/actions/workflows/sdk-ci-python.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-python-sdk/actions/workflows/sdk-ci-python.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-python-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-python-sdk?branch=main)
[![PyPI](https://img.shields.io/pypi/v/axiam-sdk.svg)](https://pypi.org/project/axiam-sdk/)
[![Python versions](https://img.shields.io/pypi/pyversions/axiam-sdk.svg)](https://pypi.org/project/axiam-sdk/)
[![Docs](https://img.shields.io/badge/docs-pdoc-blue.svg)](https://ilpanich.github.io/axiam-python-sdk/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official Python client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

## Package identity

- **Repository:** [github.com/ilpanich/axiam-python-sdk](https://github.com/ilpanich/axiam-python-sdk)
- **PyPI package:** `axiam-sdk`
- **Registry:** [pypi.org/project/axiam-sdk](https://pypi.org/project/axiam-sdk/)
- **Version tags:** `vX.Y.Z`
- **Stability:** stable from 1.0.0, versioned by [Semantic Versioning](https://semver.org/):
  a contract record may **add a member or widen a type** in a minor release, and a
  **removal** (or any other breaking change to the public API) waits for the next major
  version, 2.0.0
- **API docs:** [ilpanich.github.io/axiam-python-sdk](https://ilpanich.github.io/axiam-python-sdk/)
- **License:** Apache-2.0
- **Python:** `>=3.11` (D-11) — see [Supported Python versions](#supported-python-versions)

## Contract conformance

This SDK conforms to **contract 1.77** ([what it adds](#contract-177--security-audit-2026-12-31)),
and to **contract 1.76** ([what it adds](#contract-176--axiam-190)). The released
**1.4.0** conforms to **contract 1.74**: CONTRACT.md §1–§13 and §12.7, §14, §15, §17,
§19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §34 and
§36 (the P1 – P12 clarifications, as contract 1.60 amends them), with §32.7 and §33.2 signed (including §6.1 mTLS, the §10.1 minimum
local-verification set, and §1.1.1/§10.3's gRPC token operations), and — new in contract 1.65 —
**§37** (native sign-in with a provider ID token) with the `idp_hint` input of `oidc_begin` and
`oidc_par` (§12.1, §26.2 rule 8; `oidc_par` pushes the begin URL's hint when its own
argument is unset). **Server floor:** federation-config admin calls (`federation.create_config`,
`get_config`, `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server
**1.2.0 or later**: `FederationConfigResponse.native_login` is required from 1.2.0, and a
response from an older server fails to decode. Contract 1.66 (§34.10) adds no operation:
a federated sign-in is bound to the client that started it (§12.1 rule 12b), so send the
start and the completion of one sign-in through the **same client instance** — its §4 cookie
jar carries the `axiam_fed_bind` cookie, and a completion without it is a terminal `401`. §12 is
implemented in full at its 1.38 shape: all **thirteen** operations, including the
four public "Sign in with X" entry points, on both clients.

CONTRACT.md's Conformance Statement for §36 (network segments, reply profiles and the
RADIUS decision, a §27 namespace, ported from the merge commit that carries the routes):

> This SDK conforms to CONTRACT.md §1–§13, §14, §15, §17, §19, §27, §28, §28.12, §29, §30, §31, §32, §33, §36 and §37.

Manifest pruning: not offered in any namespace (§27.10; pruning is a MAY, §27.6 rule 4).

§12.7, §14, §15, §20, §22, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §32.7
and §33 are named rather than folded into the range because they landed after this
SDK already claimed §1–§13: widening the range silently would turn a statement that
was true when written into a different claim without anyone editing it. The §21.3.1
amendment of contract 1.58 (the seventh `mtls_endpoint_aliases` member,
`backchannel_authentication_endpoint`) is decoded and honoured on an mTLS CIBA call.
Contract 1.59 adds no section: its §34 clarifications (P1 – P12) bind §28.12 – §33's
behaviour, and this SDK's follow-up (F-59-03) implements the ones its review named —
`poll` returns what it judged and lists the SETs a
failed key fetch or replay store left unjudged (P1, second form), a `5xx` on `ciba_poll` is
transient whatever its body (P8), an unknown union arm renders for a log line (P12.2), and
a `None` write-only secret is omitted, never sent as `null` (P12.3).

### Contract 1.77 — security audit 2026-12-31

This SDK conforms to **contract 1.77** (§34.21): the contract artifacts are re-vendored, the
management layer is regenerated, and the clauses that name this SDK are implemented and tested,
with every case of `conformance-vectors.json`.

- **`https` only**, with the loopback exception and no opt-out; a custom CA is added to the system
  roots, except on gRPC where it replaces them ([TLS policy](#tls-policy-6)).
- **Algorithms:** `EdDSA` and `ES384`, each with its own key type; DPoP proofs `PS256`, `ES256`,
  `ES384`, `EdDSA`.
- **Limits:** a batch over 100 checks, or a name over 256 bytes, is refused, not split.
- **Type-level guards** (§11.2 rule 14): none. The §11 helpers are FastAPI dependencies and Django
  view decorators; a class has no declaration a subclass could inherit or lose.
- **Reset and confirmation links** carry the token in the fragment. An application with its own page
  reads it with `parse_mailed_link(url)`, which also accepts the `?token=` of older links, then
  removes both from the address bar.
- **Second factor:** [`SecondFactorRequired` and `factor_proof`](#a-second-factor-for-a-change-contract-177).

### Contract 1.76 — AXIAM 1.9.0

§34.20's normative clauses that name this SDK are implemented. §27 is now 218 operations in 30
namespaces, 13 of them `replace` writes. **The `email_templates` namespace and
`privacy.get_oidc_consent_client` need AXIAM 1.9.0 or later**; everything else keeps working
against an older server.

- **Email templates.** `client.email_templates`: `list_`, `get_`, `set_` and `delete_` for
  `_org` and `_tenant`. `set_*` replaces all three texts. An unknown `kind` or `source` decodes.
- **Exports return their content.** `privacy.download_export` and `tenants.export_audit` return
  `bytes`, the body as received. Both hold personal data. The personal download link works once
  and the call is never retried: store the bytes, and request a new export if the answer was
  lost. The audit trail is held in memory. The client's `timeout` bounds the whole request, the
  transfer included (connect plus read): a large export can need a longer one.
  `httpx`'s own logger writes full request URLs at `INFO`, the single-use tokens of
  `download_export`, `cancel_delete` and `password_reset_context` included: keep it quiet with
  `logging.getLogger("httpx").setLevel(logging.WARNING)`.

  ```python
  exported = client.privacy.download_export(token)
  Path("my-data.json").write_bytes(exported)
  trail = client.tenants.export_audit(tenant_id)  # NDJSON
  Path("audit.ndjson").write_bytes(trail)
  ```

- **No session needed.** `platform.health`, `platform.ready` and `privacy.cancel_delete` work on
  a client that never signed in: someone whose account is marked for deletion cannot sign in.
- **Consent screen.** `privacy.get_oidc_consent_client(client_id, redirect_uri=None)`.
- **Optional members.** `ServiceAccountResponse.tokens_valid_after`,
  `AccountLockReport.address_history` (empty when absent; no address of a report appears in
  `repr` or `str`), `link_deletion_grace_days` on the directory models
  (`set_directory_config` carries it), and `algorithm` on `MfaMethodResponse`,
  `ComplianceReportEntry` and `WebauthnCredential`.
- **Rotating your own secret.** `service_accounts.rotate_secret` of the account whose token the
  client holds (`authenticate_device`) drops that token: sign in again.
- **Cancelling `AsyncAxiamClient`'s `manifest.apply`.** A role rebind still ends with the old or
  the new binding in place; `CancelledError` follows once that is settled, within the request
  deadline. A pair that ends without the binding is logged as one error. **Closing the client,
  signing out or signing in as somebody else ends the pair too: await `apply` first.**
  After a rebind whose assign and restore both failed, run `plan` and look before running `apply`
  again.
- **Two runs on one client.** `manifest.plan` and `apply` of one client (sync or async, and every
  handle that shares its session) wait for each other; the wait of an `async` run can be
  cancelled. Another client or process is not waited for.
- **Undecodable answers** raise `NetworkError`, naming the operation and members and never a
  value.
- **Path parameters** are one percent-encoded segment each; `""`, `"."` and `".."` are refused.
- **Guards** log a refused token and a failed JWKS fetch on the `axiam_sdk` loggers, without the
  token. A guard that finds its verifier misconfigured at a request answers `500`
  `internal_error`; the login callback's `401` says an RFC 6749 `error` code or
  `the sign-in failed`, the rest goes to the log.
- **Organizations.** A deployment operator's `organizations.list` now returns every
  organization: match on id or slug, never take the first item.

### Contract 1.74 — security audit 2026-12-16 remediation (§34.18, §38)

This SDK conforms to **contract 1.74** (§34.18 (a), (b), (d), (e), and the §38 rows below).
`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored (206 operations,
digest `sha256:95142398…a785`; `proto/` is unchanged) and the §27 layer is regenerated.

- **Own-account step-up (§5.2 rule 4, §27.16 (b), (d)).** `UpdateUserRequest.current_password` is a
  `SecretStr`; `users.delete_mfa_method(user_id, method_id, current_password=None)` and
  `users.reset_mfa(user_id, current_password=None)` take it as an optional argument and send
  `{"current_password": ...}` only when it is given (no body, no `Content-Type` otherwise);
  `mfa_confirm(..., current_password=None)` and `webauthn_register_finish(..., current_password=None)`
  likewise. A request carrying `current_password` is sent exactly once: the §9 refresh guard does
  not re-send it after a `401`. The same holds for `mfa_confirm`, `webauthn_register_finish` and
  the provider-link start, complete and unlink calls. `mfa_enroll`, `webauthn_register_start`,
  `list_my_provider_links` and `resend_own_verification` refresh once and repeat once after a
  `401`.
- **Account-lock reports (§27.16 (b), (c)).** `users.list_lock_reports`, `get_lock_report` and
  `resolve_lock_report`, with `AccountLockReport`, `UnlockRequest` and `UnlockResponse`; their
  `status` and `outcome` are open enumerations.
- **Role sources (§27.16 (a)).** `users.list_roles` returns `UserRoleAssignment` rows (`source`,
  `group_id`, `group_name`) instead of `RoleAssignment`. **Source-breaking** for code that
  annotates the row type by name; every field and the `inherits` property of the old type remain.
- **Legacy OIDC link pair (§27.16 (f)).** `OidcAuthorizeRequest.current_password` (`SecretStr`),
  `OidcAuthorizeResponse.state` and `OidcCallbackResponse.external_account`.
- **§38 provider linking.** `users.invite_provider_link` (generated) and, on both clients,
  `list_my_provider_links`, `start_provider_link`, `complete_provider_link` and `unlink_provider`;
  see [Linking a sign-in provider (§38)](#linking-a-sign-in-provider-38).
- **No code change:** a refused sign-in for an account status is a uniform `401` "invalid
  credentials" (§34.18 (h)); the SDK never infers an account's status from it.

§38.6 posture row:

| SDK | Row 1 (browser link) | Row 3 (native link) | Row 2 (`users.invite_provider_link`) |
|---|---|---|---|
| Python | MUST — implemented | MAY — not implemented | MUST — implemented |

### Contract 1.73 — TLS 1.3 minimum (§6.3)

This SDK conforms to **contract 1.73 §6.3** (§34.17 (a), (b), (d), and (c) for gRPC below). Every
TLS context the SDK builds itself sets `minimum_version = ssl.TLSVersion.TLSv1_3`: the REST
transport (`AxiamClient`, `AsyncAxiamClient`, with or without `custom_ca`, and the §6.1 mTLS
context), the JWKS/discovery fetch behind `JwksVerifier` and the §12 helpers (now always an
SDK-built context, never `urllib`'s default), and the AMQP reactor dialer (`aio_pika_dialer`). A
server, load balancer or broker that offers only TLS 1.2 fails the handshake, surfaced as the
transport's existing error (`NetworkError` on REST). The floor is set per context; nothing on the
`ssl` module, `OPENSSL_CONF` or a default context changes. §6.2's hybrid-first group preference
is unchanged.

- **No opt-out.** No parameter lowers the floor. An `ssl.SSLContext` you pass as `custom_ca` is
  never modified (§6.2 rule 3), so it must already carry `minimum_version = TLSv1_3`; one that
  still allows TLS 1.2 is a `ValueError` at construction. **This is a breaking change** for a
  caller passing `ssl.create_default_context()` unchanged: add
  `context.minimum_version = ssl.TLSVersion.TLSv1_3`.
- **gRPC — floor enforced by the server (rule 4).** `grpcio` exposes no minimum-version setting
  to Python (its bundled BoringSSL's client floor is TLS 1.2 and only the C core can raise it), so
  `AuthzGrpcClient`/`AsyncAuthzGrpcClient` cannot refuse a TLS 1.2 peer themselves. AXIAM's gRPC
  listener refuses anything older than TLS 1.3; a TLS-terminating proxy in front of it must be
  configured the same way.
- **Caller-owned transports (rule 4).** A channel you open yourself for the §8 consumer or
  requester, and a custom `ReactorTransport` (§22.11), carry whatever floor you give them.

### Contract 1.71 — ECDSA P-384 and P-521 keys (§34.15)

This SDK conforms to **contract 1.71 §34.15**. `KeyAlgorithm` is
`"Rsa4096" | "Ed25519" | "EcdsaP384" | "EcdsaP521"`, regenerated from the re-vendored
`openapi.json` and `management-registry.json` (a). It decodes **openly** on `CaCertificate`,
`GeneratedCaCertificate`, `Certificate`, `GeneratedCertificate` and every list of them, as
`cert_type` already does (§27.13 rule 2): a value this SDK does not know is kept verbatim as a
`str` rather than failing the response (b). `ca_certificates.generate`, the tenant signing-CA
requests and `certificates.generate` accept both new values; an unknown value decoded from a
response is refused locally with `ValidationError` and never sent (§34.4 R-22) (c).

- **(d) Client identities — P-384 and P-521: supported on both transports.** A PEM PKCS#8 ECDSA
  key on either curve loads and is presented by the REST transport (the standard library's
  OpenSSL) and by the gRPC transport (`grpcio`'s BoringSSL), which signs with P-521 when the
  server offers it, as AXIAM's listeners do.
  `grpcio` 1.86.1 is excluded for this reason: its BoringSSL no longer signs with a P-521
  client key (`NO_COMMON_SIGNATURE_ALGORITHMS`); 1.86.0 does.
- **(e) Server chains.** REST verifies a P-384 or P-521 server leaf under a P-384 or P-521 CA
  trusted through `custom_ca`. **gRPC verifies a P-384 leaf under a P-384 or P-521 CA, but not a
  P-521 server leaf**: `grpcio`'s BoringSSL does not offer `ecdsa_secp521r1_sha512`, so the
  handshake with such a listener fails. Give a listener that gRPC clients reach a P-384 (or RSA)
  certificate.

`EcdsaP384` is the value for a `Server` certificate a browser will validate: browsers refuse
Ed25519 and a P-521 TLS leaf.

### Contract 1.70 — post-quantum key exchange (§6.2)

This SDK conforms to **contract 1.70 §6.2**. Every TLS connection the SDK opens itself offers the
hybrid group `X25519MLKEM768` (ML-KEM-768 + X25519) **first** wherever its TLS stack can, keeps
X25519, P-256 and P-384 as fallbacks, and never *requires* it: against a classical-only server
or below the floors here the handshake proceeds with classical key exchange and nothing fails.
It changes key exchange only; certificates, signatures and verification are untouched. No
process-global TLS state is changed (no `OPENSSL_CONF`, no default context, nothing on the
`ssl` module); only the contexts the SDK builds are configured.

```python
client.post_quantum_kex_available()
# PostQuantumKexAvailability(rest=True, grpc=True, amqp=True)
client.negotiated_key_exchange_group()  # after a REST call, Python 3.15+: "X25519MLKEM768"
```

| Transport | TLS stack | Offers `X25519MLKEM768` first from | Below that floor |
|---|---|---|---|
| REST (`AxiamClient`, `AsyncAxiamClient`) | httpx over the standard library's `ssl`, i.e. the OpenSSL your Python links | **OpenSSL 3.5** (any supported Python; `ssl.OPENSSL_VERSION` tells you which) | classical (X25519 first); query `rest=False` |
| gRPC (`AuthzGrpcClient`, `AsyncAuthzGrpcClient`) | `grpcio`'s bundled BoringSSL | **`grpcio` 1.83** | `grpcio` 1.78 – 1.82 offer P-256 only (no X25519 either); query `grpc=False` |
| AMQP (the §22 reactor dialer, `aio_pika_dialer`) | aio-pika over the standard library's `ssl` | **OpenSSL 3.5**, as REST | classical; query `amqp=False` |

- **Defaults or explicit configuration.** On **Python 3.15+** (`SSLContext.set_groups`) with
  OpenSSL 3.5+, the SDK names the groups on its own REST, JWKS and AMQP contexts, replacing a list
  from a system OpenSSL configuration: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
  then X25519, P-256, P-384 and the rest of OpenSSL's classical defaults, with a key share for
  `X25519MLKEM768` and X25519 only and no pure ML-KEM group. On Python 3.11 – 3.14 there is no
  per-context group setting, so the SDK leaves the list as the runtime builds it: with OpenSSL 3.5+
  that already offers `X25519MLKEM768` first. The python.org and most Linux-distribution builds of
  3.11 – 3.14 link OpenSSL 3.0 – 3.4, which has no ML-KEM: REST and AMQP are classical there.
  `grpcio` exposes no group setting at all; the SDK reports what the installed release does.
- **The two further hybrid groups** (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, for a peer limited
  to the NIST curves) are offered by REST and AMQP on Python 3.15+ only. They are declined below
  3.15 (no per-context group list, and OpenSSL's default list lacks them) and on gRPC (no setting in
  `grpcio`). There is no `prefer_strongest_kex` setting. `post_quantum_kex_available()` still
  reports on `X25519MLKEM768` alone.
- **The query is derived, not declared.** `rest` and `amqp` come from asking the actual context
  for the ClientHello it would send (into memory, never to a socket) and reading its
  `supported_groups`; `grpc` from the installed `grpcio` release and its bundled BoringSSL (a
  source build against a system OpenSSL reports `False`, because the SDK cannot vouch for it). No
  network I/O.
- **Your own context is reported honestly and never modified.** An `ssl.SSLContext` passed as
  `custom_ca` is used as-is; `rest` reports what *that* context offers. A channel you open
  yourself for the §8 consumer or requester is yours; `amqp` covers only the reactor dialer.
- **Negotiated group (rule 5).** `negotiated_key_exchange_group()` returns the `NamedGroup` name
  (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`) of the latest REST response's connection on
  **Python 3.15+** (`SSLObject.group()`); on 3.11 – 3.14 the standard library cannot report it
  and the accessor returns `"unknown"`. Before the first response it returns `None`. The gRPC transport (`grpcio` exposes no TLS details) and the
  AMQP transport do not report it.
- **No "require post-quantum" option** is offered (rule 2 permits one; nothing here needs it).

### Contract 1.69 — the 1.4.0 release

CONTRACT.md 1.69 (server #880, #881, #883): `verify_logout_token` selects the key by the logout
token's `kid` (the server now sends one; a token with no `kid`, or an unknown one, is refused with
`AuthError.reason == "unknown_kid"`, and §10.1 rules 10 and 11 stay off the logout and ID-token
paths); the AMQP requester has no unsigned-response option and emits the §8 discard event.

### Contract 1.68 — the 1.4.0 release (security audit 2026-11-14, wave 3)

Ported from `CONTRACT.md` §8 ("Signed authorization responses"), §10.1 rules 10 – 12, §11.2 rule 11
and §12.8. Four of these are **behaviour changes** for integrators; the migration for each is in
[`CHANGELOG.md`](./CHANGELOG.md) under `[1.4.0]`.

- **`require_role` reads the `roles` claim only (N15, D-1).** It no longer maps the OAuth `scope`
  claim onto roles and **fails closed (403)** when the token carries no `roles` claim. Request the
  `roles` scope for it to work. `require_scope` checks granted scopes. `AxiamUser` gains `scopes`
  and `roles_claim_present`.
- **The access-token guards refuse tokens that are not access tokens (N14).** A `typ` other than
  `at+jwt`, a `purpose` claim and a header with no `kid` are all refused on
  `verify_access_token` / `verify_with_proofs` / `verify_sender_constrained`.
- **The login glue binds the callback to the browser that started it (C7)** with a
  `__Host-axiam_oidc_bind` cookie, and **only follows a same-origin relative `return_to` (C6)**.
- **A new AMQP authorization requester (N2)**, `axiam_sdk.amqp.AuthzRequester`, which verifies the
  server's signed response.

### Contract 1.62 — the 1.1.0 release (§34.6)

Contract 1.62 adds one management namespace, `network`, and changes how a device client
authenticates; the rest is two request-member rules and a read-modify-write form. In this
SDK, which releases it as **1.1.0** (1.0.1 was never tagged, so the 1.61 fields below ship
in the same release):

- **§36 — `client.network`** (and `client.management.network`, on both clients): twelve
  generated operations, `list_segments`, `create_segment`, `get_segment`,
  `replace_segment`, `delete_segment`, `list_profiles`, `create_profile`, `get_profile`,
  `replace_profile`, `delete_profile`, `get_policy` and `replace_policy` — **202
  operations across 29 namespaces**. Every write is conditional on the `version` you read
  and sent exactly (`delete_segment(id, version)` and `delete_profile(id, version)` take it
  as an `int`; a profile write also carries `segment_version`), is **never retried**, and a
  `409` is a `ConflictError` whose **`reason_code`** (`stale_version`, `strands_profile`,
  `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`, `duplicate_rank`,
  `profile_exists`, `other`, or a value this SDK has not seen, verbatim) says which — branch
  on it, never on the message. A reply profile is read as its **effective** profile
  (`session_timeout_secs` is `min(stored, cap)`, `session_timeout_clamped` says so), and a
  clamped profile cannot be written back to restore its stored timeout: raise the cap first.
  The decision route `POST /api/v1/network/decide` is FreeRADIUS's, not an SDK's, and has no
  method here.
- **§27.6.2 — `network` in the manifest.** `ManagementManifest(network=NetworkSpec(policy=,
  segments=, profiles=))`. A segment is keyed by **site + kind + name** with `kind` the wire
  spelling, `"access"` or `"quarantine"` (this SDK has no other spelling); a profile by its
  segment; the policy is a singleton. `plan` reads `get_policy`, `list_segments` and
  `list_profiles` and judges **every stated member on the value as read** — a profile's
  *effective* timeout included, so a stated `session_timeout_secs` above the cap is an
  `Update` whose `apply` the server refuses with `403` (reported as given; `apply` stops,
  nothing is lowered or retried). `filter_ids` is compared **as a set** (a reorder is
  `NoChange`; a repeated Filter-Id in one segment is refused at `plan` with no request) and
  sent in the order you state. An unstated member is carried from the read; a member stated
  `None` is left out of the replacement body (`UNSET` is the unstated value). Order: policy,
  segments, profiles. A profile's `segment_version` is the `version` of this `apply`'s own
  segment write. A `409` fails that action — `StepOutcome.reason_code` /
  `ManifestFailure.reason_code` — and re-running `apply` is the recovery. **No pruning**: this
  SDK prunes nothing in any namespace, so no segment or profile is ever deleted by a manifest.
- **§14 — the device grant authenticates its client.** A client built with a
  `client_secret` sends it as the `client_secret` form member at `device_authorize` **and**
  at every poll (never `Authorization: Basic`, whichever way it is registered); a client with
  a §6.1 certificate presents it on both; a **public** client sends no credential and is not
  refused; the poll sends `client_id`; a `401 invalid_client` is an `OAuthProtocolError`,
  terminal and never refreshed. See [Device authorization grant](#device-authorization-grant-14).
- **§32.2 — `management.ssf_stream_edit(stream, changes)`**, the change-taking
  read-modify-write form: it sends `events_requested` and `expected_updated_at` as read (the
  server's own string; `[]` stays `[]`) and cuts `events_requested` to a lowered
  `events_allowed`. `ssf_stream_input` stays, and its documentation names the caller's duty;
  `update_stream`'s documentation states the three meanings of `events_requested` — absent
  **resets** to every allowed event, `[]` is none, a list is stored as given and refused
  outside `events_allowed`.
- **§27.11 rule 5 — held already.** An assigned `None` on `user_id`
  (`certificates.generate`, `sign_csr`) or `expected_updated_at` (`ssf.update_stream`,
  `scim_targets.update`) is "none": the key is omitted, `null` is never sent. The request
  `user_id` is a plain `str | None`, so a malformed value reaches the server and its `400`
  is raised as `ValidationError`.

### Contract 1.61 — the 1.0.1 fields (§34.5)

Contract 1.61 is additive and clarifying: no route and no operation, one new optional
member on each of three models, and a rule about what a read-modify-write sends. In this
SDK:

- **§27.11 rule 5** — `Certificate.user_id` (and `GeneratedCertificate.user_id`): a UUID
  string, `null` and an absent member all decode, the last two as `None` ("no account
  named"), never synthesised from `metadata`. On `CreateCertificateRequest` and
  `SignCertificateCsrRequest` it is sent exactly as given, and the key is absent when
  you name no account — an assigned `None` is dropped, never sent as `null`. The SDK does
  not judge the value; the server answers `400`.
- **§32.2 / §32.3 rule 4** — `SsfStreamInput.expected_updated_at`, sent exactly as the
  stream's `updated_at` was read (not re-formatted) and absent when unset. A stream written
  since — a receiver's pause or narrowing included — answers `409` (`ConflictError`),
  which is never retried. `ssf_stream_input` fills it with the `updated_at` it read and
  always carries `events_requested` as read, `[]` as `[]` (absent would reset the
  receiver's narrowing to every allowed event); if you lower `events_allowed` yourself,
  cut `events_requested` to it.
- **§33.3 rule 16** — `CibaPendingList.total_pending` and `truncated` are not modelled:
  the type belongs to the console's `GET /api/v1/ciba/requests` route, which no registry
  operation returns and no SDK drives.

### Contract 1.60 — what changed here

Contract 1.60 adds no section; it answers the questions the 1.59 ports raised (§34.4)
and writes the 1.0.0 server changes into the sections they live in. In this SDK:

- **§32.7 / §34.2 P1, P3, P4, P6** — a replay store that cannot answer makes
  `verify_set` raise `NetworkError` with the store's exception as its `__cause__`;
  in a `poll` batch the store is then asked nothing more, a later SET that fails
  steps 1–8 is still refused, and one that passes them is unjudged. The SSF key cache
  expires after 300 s (the contract's bound is 10 minutes), and a failed fill or a
  failed refresh of an expired cache counts toward the once-a-minute fetch limit.
- **§19.1** — the `ssf_unjudged` event (`SsfUnjudged`): a `poll` that returns leaving
  SETs unjudged says so to the telemetry hook — how many, and whether a key fetch or
  the replay store left them — with no `jti`.
- **§34.2 P12.1** — an unknown union arm keeps its discriminator and nothing else.
- **§31** — `ScimTargetInput.expected_updated_at`, sent exactly as given;
  `scim_target_input` fills it with the `updated_at` it read, so an update another
  administrator overtook is a `409` (`ConflictError`) rather than a silent overwrite.
- **§27.15** — `window_minutes` on the notification rules, passed through and never
  clamped; the federation configuration's `allow_sha1_signatures` (absent decodes as
  `False`) and `idp_metadata_signing_cert_pem`; and on `federation.update_config` an
  explicit `None` on any of the ten nullable members sends `null` and clears it, while
  a member left unset is not sent and stays as stored.
- **§12.1 / §21.5** — an `oidc_refresh` result carries the response's `scope`, which may
  be narrower than the grant's; `OidcConfiguration` decodes the four revocation and
  introspection discovery members as optional.
- **§1.1.1 rule 7** — `introspect_token` returns `active: False` for a user whose
  account may no longer sign in; it never raises for it.
- **§15.2 rule 9, §8** — the actor token comes from the same client's
  `client_credentials` grant; a broker confirm is not evidence AXIAM saw a message.

§28 (MCP resource-server helpers) is SHOULD-level, additive and off by default: a
guard built without `resource_metadata_url` is byte-for-byte what it was before §28
existed. See [MCP resource-server helpers (§28)](#mcp-resource-server-helpers-28).

### Contract 1.53 – 1.58 — what this SDK ships

Everything below is on **both** `AxiamClient` and `AsyncAxiamClient`, under the same
names. Nothing in these sections is carved out.

| Section | Here |
|---|---|
| §28.12 RFC 7592 client configuration | `read_client_registration`, `update_client_registration`, `delete_client_registration`; `ClientRegistration` — see [RFC 7592 client configuration](#rfc-7592-client-configuration-2812) |
| §29 SAML service providers | `client.saml` — eleven generated operations with the call-site notes, `ParseSamlSpMetadata.from_url` / `.from_xml`, `management.saml_service_provider_input` |
| §30 directory | `client.directory` — six generated operations; `bind_secret` a `SecretStr`; an explicit `None` on `update` sends `null` for `group_base_dn` / `group_filter`, while a `None` secret is omitted (kept), never `null`; `management.set_directory_config` |
| §31 outbound SCIM targets | `client.scim_targets` — six generated operations; `credential` a `SecretStr`; `management.scim_target_input` |
| §32 SSF streams | `client.ssf` — five generated operations; `authorization_header` a `SecretStr`; `management.ssf_stream_input` and, from contract 1.62, the change-taking `management.ssf_stream_edit` |
| §36 network segments, reply profiles and the cap | `client.network` — twelve generated operations; `ConflictError.reason_code`; the decision route is not SDK work |
| §32.7 SSF receiver helper | `axiam_sdk.ssf.SsfReceiver` / `AsyncSsfReceiver` — `verify_set`, `poll` — see [SSF receiver](#ssf-receiver-327) |
| §33 CIBA | `ciba_initiate`, `ciba_poll`, `ciba_await`, `ciba_handle_ping` — see [CIBA](#ciba-33) |
| §33.2 signed request | `CibaRequestSigner` (PS256, ES256, EdDSA; the caller's key and algorithm, no defaults) |

Contract 1.58 also made `PyJWT[crypto]` (and `cryptography`) a declared runtime
dependency: EdDSA verification and every signing path need `cryptography`, which a
plain `PyJWT` install does not bring.

### Contract 1.51 — the dogfooding remediation

The [`claude_dev/dogfooding-findings-fix-plan.md`](https://github.com/ilpanich/axiam/blob/main/claude_dev/dogfooding-findings-fix-plan.md)
plan's C-3 task. Shipped:

| Item | Shipped as |
|---|---|
| §5.2 rule 1 — the acting tenant | `AxiamClient(acting_tenant=...)` / `AsyncAxiamClient(acting_tenant=...)` at construction; `client.acting_tenant(uuid)` / `client.clear_acting_tenant()` on an existing client (Python's own handle idiom — see [Acting on another tenant](#acting-on-another-tenant-52-rule-1)) |
| §6.1 rules 6–10 — the mTLS device login | `AxiamClient.authenticate_device()` / `AsyncAxiamClient.authenticate_device()` — see [The mTLS device login](#the-mtls-device-login-61-rules-6-10) |
| §1.1.1 / §10.3 — gRPC `validate_token` / `introspect_token` | `AuthzGrpcClient.validate_token()`/`.introspect_token()` and the `AsyncAuthzGrpcClient` twins, on the same channel `check_access`/`get_user_info` already use |
| §10.1 rule 9 at the default entry point | **Fixed, breaking.** `JwksVerifier.verify_access_token` now refuses any `cnf`-bearing token; the new `verify_with_proofs` is the accept-with-evidence path. See [Local token verification (§10.1)](#local-token-verification-101) |
| §27.6.1 — `resources[].metadata` | Shipped: `ResourceSpec(metadata=...)` |
| §27.6.1 — the resource-scoped, non-inheriting role binding | Shipped: `ScopedRoleBinding(role=, resource=, inherit=False)`, anywhere a `RoleBinding` is accepted (`GroupSpec.roles`, `UserSpec.roles`, `ServiceAccountSpec.roles`). One role on several scopes: the listed scopes are the complete list (`remove` entries); needs AXIAM 1.8.0 or later |
| §27.6.1 — `service_accounts` in the manifest | Shipped: `ServiceAccountSpec`, `ManagementManifest(service_accounts=...)`, `axiam_service_account` |
| §27.6.2 — `network` in the manifest | Shipped (contract 1.62): `NetworkSpec`, `NetworkSegmentSpec`, `NetworkProfileSpec`, `NetworkPolicySpec`, `ManagementManifest(network=...)` |
| §27.6 `webhooks` | **Declined.** The contract names it and leaves it unspecified; no consumer has asked for it |

§27 is the management API — 218 administrative operations across 30 namespaces,
generated from the vendored [`management-registry.json`](./management-registry.json)
and re-checked against it in CI. See [Management API (§27)](#management-api-27).

See [`CONTRACT.md`](./CONTRACT.md) for the full cross-language behavioral contract.

## Status

Implemented (Phase 19). `AxiamClient` (sync) and the dedicated
`AsyncAxiamClient` (async, SDK-Q08) each expose the same canonical operation
names — `login`, `verify_mfa`, `refresh`, `logout`, `check_access`, `can`,
`batch_check`, `authenticate_device` (§6.1, contract 1.51), and the thirteen
§12 OIDC/SSO relying-party operations (see below) — as sync or `async def`
methods respectively (never an `async_*`-prefixed twin on the sync class).
Both also accept `acting_tenant=` at construction and offer
`acting_tenant(uuid)`/`clear_acting_tenant()` on an existing client (§5.2
rule 1, contract 1.51). Each client owns its own session, cookie jar, and
single-flight refresh guard. gRPC (sync `grpcio` + async `grpc.aio`) covers
`check_access`/`batch_check`, `get_user_info`, and — contract 1.51 —
`validate_token`/`introspect_token`, all on the same channel. AMQP
(async-only `aio-pika`), a FastAPI dependency plus an `oidc_login_router`,
and a Django middleware plus `oidc_login_views`, are all available. Both
framework surfaces also carry the §28 MCP resource-server helpers —
`protected_resource_metadata`/`bearer_challenge` (framework-agnostic) plus a
`serve_protected_resource_metadata` per framework — opt-in and off by
default. Seven runnable examples live under [`examples/`](./examples).

## Installation

```bash
pip install axiam-sdk
```

The FastAPI dependency and Django middleware are optional extras — install
only what you need, since a pure REST/gRPC/AMQP consumer should not be
forced to pull in FastAPI or Django:

```bash
pip install "axiam-sdk[fastapi]"
pip install "axiam-sdk[django]"
```

`[speed]` adds `uvloop` for async workloads — measured at −20% client CPU and
a materially tighter p95 on the `check_access` path. The SDK never installs a
loop policy for you; see [PERFORMANCE.md](PERFORMANCE.md), which also explains
why a single CPython process tops out around 310 checks/s and what to do about
it:

```bash
pip install "axiam-sdk[speed]"
```

```python
from axiam_sdk import AxiamClient
```

## Supported Python versions

| | Version | Why this one |
|---|---|---|
| **Floor** | 3.11 | The oldest interpreter still receiving upstream security fixes (3.10 reached end of life on 2026-10-31). `requires-python = ">=3.11"`, so `pip` refuses to install below it. |
| **Newest** | 3.15 | The newest GA interpreter (released 2026-10-09). |

Everything between the two — 3.12, 3.13, 3.14 — is supported and carries a
trove classifier.

**The SDK is built against the floor, and runs on everything up to the newest.**
Those are two different claims and CI proves both of them separately: the
gating matrix in `sdk-ci-python.yml` runs the full test suite on 3.11 **and**
on 3.15 (D-18). The floor leg is what stops a 3.12-only stdlib API or a
PEP 695 `type` statement from slipping in; the newest leg is what catches a removal
or a deprecation that has become an error. A version between two green legs is
interpolation, which is why the matrix is two legs rather than five — 3.12
additionally runs the whole suite under the Coverage and docs workflows.

If you are on a newer interpreter than the floor, you do not need to do
anything: the published wheel is pure Python and version-agnostic, and the
newest leg is the evidence that it works.

`tests/test_language_version_policy.py` fails the build if `requires-python`,
the trove classifiers and the CI matrix ever stop agreeing with each other —
they are three independent declarations of the same fact and nothing else
compares them.

## Quickstart

### Login + MFA (§1, §5) — sync `AxiamClient` or async `AsyncAxiamClient`

`AxiamClient` (sync) and `AsyncAxiamClient` (async, SDK-Q08) are separate
classes, each with their own session — pick the one that matches your call
site's paradigm.

```python
from axiam_sdk import AxiamClient

# tenant_slug is required — AXIAM is multi-tenant and there is no default
# tenant (§5). login/refresh also require organization context (§5.1) — a
# tenant slug is only unique within an org — so pass org_slug too. TLS is
# always verify=True (§6); the only escape hatch is an explicit custom_ca
# parameter, never a boolean bypass.
with AxiamClient(base_url="https://localhost:8443", tenant_slug="acme", org_slug="acme") as client:
    result = client.login(email, password)
    if result.mfa_required:
        result = client.verify_mfa(result.mfa_token, totp_code)
    print(result.session_id, result.expires_in)
```

```python
import asyncio
from axiam_sdk import AsyncAxiamClient


async def main() -> None:
    async with AsyncAxiamClient(
        base_url="https://localhost:8443", tenant_slug="acme", org_slug="acme"
    ) as client:
        result = await client.login(email, password)
        if result.mfa_required:
            result = await client.verify_mfa(result.mfa_token, totp_code)
        print(result.session_id, result.expires_in)


asyncio.run(main())
```

See [`examples/login_mfa.py`](./examples/login_mfa.py).

### REST authorization checks — check_access / can / batch_check (§1)

```python
result = client.check_access("resource:read", resource_id)
can_write = client.can("resource:write", resource_id)

from axiam_sdk import AccessCheck

results = client.batch_check(
    [
        AccessCheck(action="resource:read", resource_id=resource_id),
        AccessCheck(action="resource:delete", resource_id=resource_id, scope="admin"),
    ]
)
```

A batch holds at most **100** checks, and an `action` or `scope` at most **256
bytes of UTF-8**. The SDK does not split a longer batch or cut a name: it raises
the management `ValidationError` before any request, on REST and gRPC alike
(§11.2 rule 15). Over AMQP the server answers an over-long name with a refusal.

`AsyncAxiamClient` exposes the same `check_access`/`can`/`batch_check` names
as `async def` methods, each backed by that client's own session and
single-flight refresh guard (§9). See
[`examples/rest_authz.py`](./examples/rest_authz.py).

### gRPC authorization checks (§1, §5, §9, §6)

`AuthzGrpcClient` (sync, `grpcio`) and `AsyncAuthzGrpcClient` (async,
`grpc.aio`) are both first-class transports — the async client is not a
thread-pool bridge over the sync one.

```python
from axiam_sdk.grpc import AuthzGrpcClient

client = AuthzGrpcClient(
    "localhost:9443",
    token_fn=lambda: current_access_token,  # non-blocking cache read
    tenant_id=tenant_id,
    refresh_fn=refresh_fn,  # invoked exactly once on UNAUTHENTICATED, then one retry (§9.3)
)
decision = client.check_access(subject_id, "resource:read", resource_id)
```

See [`examples/grpc_checkaccess.py`](./examples/grpc_checkaccess.py).

#### gRPC-only userinfo — `get_user_info` (§1.1)

`get_user_info` is the low-latency gRPC counterpart of the server's REST
`GET /oauth2/userinfo` endpoint (CONTRACT.md §1.1, contract 1.3). It has no
REST form in the SDK vocabulary. The request is empty — identity is derived
entirely server-side from the bearer token — and it returns a typed
`UserInfo(sub, tenant_id, org_id, email, preferred_username, email_verified)`.
`email` is populated only when the access token carries the `email` scope and
`preferred_username` only with the `profile` scope, and may be `None` even then.
`email_verified` comes with `email`: where it is `False` or `None`, the address
may be no more than what the account's holder entered, so do not recognise a
person by it. `sub`/`tenant_id`/`org_id` are always present. Calling it with no token raises
`AuthError` client-side without a wire call, and a gRPC `UNAUTHENTICATED`
drives the same single-flight refresh-and-retry-once path as `check_access`
(§9). It is exposed as `get_user_info()` on both `AuthzGrpcClient` (sync) and
`AsyncAuthzGrpcClient` (async).

```python
info = client.get_user_info()
print(info.sub, info.tenant_id, info.org_id, info.email, info.preferred_username)
```

#### gRPC token validation — `validate_token` / `introspect_token` (§1.1.1, §10.3, contract 1.51)

The gRPC-only wrappers around `TokenService/ValidateToken` and
`/IntrospectToken`, on the same channel and interceptor `check_access`/
`get_user_info` use. **The caller's own token authenticates the call**
(metadata, via the interceptor); the token being **inspected** is the
argument, and is never defaulted to the caller's own:

```python
result = client.validate_token(some_other_access_token)
if not result.valid:
    raise PermissionError("invalid token")  # your own refusal
# `valid: True` is NOT "usable as presented" (§10.3 rule 2): a sender-constrained
# token needs proof of possession. This raises AuthError without it (and for an
# invalid token); a valid unbound token passes.
result.verify_possession(certificate_thumbprint=peer_thumbprint)
print(result.subject_id, result.tenant_id, result.token_type)

full = client.introspect_token(some_other_access_token)  # RFC 7662 set + cnf + permissions
```

- **`result.cnf` decides boundness — never `token_type`**, which reads
  `"Bearer"` for a certificate-bound token too (rule 5).
- **`verify_possession(certificate_thumbprint=, dpop_thumbprint=)`** applies
  CONTRACT.md §10.1 rule 9 with your evidence; called with neither, it
  raises for any bound token — the same rule the local
  [`JwksVerifier`](#local-token-verification-101) applies, so a gRPC-validating
  guard and a JWKS-verifying one never disagree about whether a token is a
  bearer token.
- A no-token call (this client's own) raises `AuthError` client-side, with no
  wire call, exactly like `get_user_info`.

### AMQP event consumer (§8)

```python
from axiam_sdk.amqp import ErrDrop, consume


async def handler(event: dict) -> None:
    if "action" not in event:
        raise ErrDrop("poison message")  # nack without requeue
    ...  # None return -> ack; any other exception -> nack with requeue


await consume(
    channel,
    "axiam.authz.request",
    signing_key,
    handler,
    tenant_id=tenant_id,  # the tenant whose subkey `signing_key` is
    message_type="authz_request",  # the ONE signed type this consumer accepts
    prefetch=10,
)
```

Every delivery's HMAC-SHA256 signature is verified BEFORE the handler is
ever invoked — an unverified message never reaches your code. The consumer is
**typed** (contract 1.69): `message_type` is `"authz_request"` or `"audit_event"`,
and a body with any other signed layout (the other event type included) is refused
as `malformed` before the HMAC is computed; an application consuming both types
runs two consumers.

A correctly signed message whose `tenant_id` is not the `tenant_id` you configured, compared as
UUIDs, is discarded as `malformed` (contract 1.76): the handler never runs and its nonce is not
spent. Every holder of the tenant's subkey can sign, so the signature alone does not show which
tenant a message is for. `consume` refuses a `tenant_id` that is not a UUID.

An empty `signing_key` is refused (`ValueError`) before the broker is touched. When a handler error
requeues a delivery, the consumer first releases its nonce with `nonce_store.forget(nonce)`, so the
redelivery is not discarded as a replay. A `NonceStore` subclass that keeps nonces elsewhere (a
shared cache, a database) MUST override `forget`.

Every discard (including a body that starts with a byte-order
mark, which is refused and never stripped) logs one warning on the `axiam_sdk.amqp`
logger carrying `timestamp`, `exchange`, `routing_key`, `tenant_id` (the `tenant_id`
you configured, never one read from the body) and `reason` (`malformed`, `unsigned`,
`signature`, `key_version`, `stale`, `replay`) — never a signature, nonce or key. See
[`examples/amqp_consumer.py`](./examples/amqp_consumer.py).

**A broker confirm is not evidence that AXIAM saw a message** (§8, contract
1.60). A publisher confirm, or the broker's `basic.ack` of a publish, means only
that the broker accepted the message; it never means AXIAM decided the request
or recorded the event. A server running in the **minimal profile**
(`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue at all — it does not consume
`axiam.authz.request` or `axiam.audit.events`, whatever a broker holds — so this
SDK does not treat a confirm as evidence of that, and neither should you.
Against a minimal-profile server use REST or gRPC; `GET /health` reports
`profile: minimal` and lists `amqp_authz` and `amqp_audit_ingestion` under
`unavailable`.

### AMQP authorization requester (§8, contract 1.68)

`AuthzRequester` is the publishing side of AMQP authorization: it sends a signed `AuthzRequest`
on `axiam.authz.request` (default exchange) with a **private** `reply_to` queue — an exclusive,
auto-delete, broker-named `amq.gen-…` queue only this requester consumes — and accepts only the
server's signed answer to *that* request. If you supply your own `AuthzTransport` and it replies to
a **named** queue (neither a broker-named `amq.gen-…` one nor direct reply-to), the operator must
list that queue in the server's `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`, or every check times out.

```python
from axiam_sdk.amqp import AioPikaAuthzTransport, AuthzRequester

# `channel` is an aio-pika channel you opened over amqps:// (§8b).
async with await AuthzRequester.open(
    AioPikaAuthzTransport(channel),
    tenant_id=tenant_id,  # the requester's OWN tenant
    signing_key=tenant_subkey,  # that tenant's AMQP subkey for key_version 2 (§8.1)
) as requester:
    decision = await requester.check(user_id, "documents:read", document_id, "confidential")
    if decision.allowed:
        ...
```

A response completes a `check` only when, over the **received bytes** with the trailing
`hmac_signature` member cut out (never a re-serialization — `json.dumps` would escape the `é` a
`reason` can carry and fail to verify the genuine answer), the HMAC-SHA256 under your tenant's
subkey verifies in constant time, `tenant_id` is yours, and `correlation_id` **and** `nonce` match a
request still outstanding. Anything else — a tampered decision, another tenant's or another
request's response, a duplicate or case-variant key, an `allowed` that is not a JSON boolean — is
nacked without requeue, logged as a security event (never a signature value), is **never an
allow**, and `check` keeps waiting for the genuine answer until its timeout (`TimeoutError`).

**Server requirement.** The AMQP authorization requester requires an AXIAM server of 1.68 or
later (contract 1.68). Such a server signs every authorization response with the tenant's AMQP
subkey and answers on the requester's private `reply_to` queue. A server older than 1.68 ignores
`reply_to` and answers, unsigned, only on the shared `axiam.authz.response` queue, which this
requester never reads: against it every check times out. There is no option to accept unsigned
responses (CONTRACT 1.69 §8): no AXIAM server sends one to a reply queue, so an unsigned response
can only have been published by someone else, and it is discarded and logged. During a rolling
upgrade from a pre-1.68 server, use REST or gRPC authorization until every replica runs 1.68 or
later.

**The discard event (contract 1.69, #883).** Every discarded response logs one warning on the
requester's logger carrying `timestamp`, `exchange` (`""`, the default exchange), `routing_key` (the
requester's own reply queue), `tenant_id` (the requester's own, never the one the response claims)
and `reason` (`malformed`, `unsigned`, `signature`, `tenant` or `unknown_request`), both as `extra`
members and in the message text. It never carries a signature value, a nonce or any member of the
body. An unexpected exception while handling one delivery is logged (its type only), the delivery
is nacked and the requester keeps serving; if the reply queue itself ends, that is logged once and
every outstanding and later `check` raises `AuthzRequesterClosedError`. The `reason` is the first
that applies, in the contract's order: not one JSON object (`malformed`); no `hmac_signature`
member (`unsigned`, whatever else is missing); a bad signature member or a missing or ill-typed
`allowed`, `tenant_id`, `nonce` or `correlation_id` (`malformed`); a failing HMAC (`signature`);
another tenant (`tenant`); no outstanding request (`unknown_request`). After `close()` a late
answer is not decoded or dispatched: it is nacked without requeue and logs no event.

The reply queue name must not be empty or start with `axiam.`. Where more than one service of a
tenant publishes authorization requests, the exclusive `reply_to` is what keeps them apart; deny SDK
principals read access on `axiam.authz.request` at the broker (§8, trust boundary). Against a server
in the minimal profile (AMQP off) use REST or gRPC.

**`consume(...)` verifies the received bytes too (server #882).** The event consumer checks the
HMAC over the delivery body with its trailing `hmac_signature` member cut out, and your handler
receives the object parsed from those same verified bytes. A genuine message containing `<`, `>`,
`&`, non-ASCII or a `\u` escape verifies; a body with a duplicate key (at any depth), anything after
the closing `}` (whitespace included), a `hmac_signature` that is `null` or not the last member,
members in another order or of another message type (a validly signed `AuthzResponse` or
cache-invalidation message) is nacked without requeue and never reaches the handler. An unsigned
message is always refused: there is no lenient mode.

### Reactors — AMQP extension actors (§22)

A **reactor** is an external process that subscribes to named hook events on the AMQP bus and
answers back — allow, deny, or a field-allow-listed mutation — inside a timeout the server
declared. It is AXIAM's answer to Zitadel Actions and Keycloak SPIs, and the difference is the
whole design: those load third-party code *into* the authorization server, and this keeps it
outside, reachable only through a signed reply schema the server validates before it believes
a word of it.

```python
from axiam_sdk.amqp import (
    LOGIN_POST_AUTH,
    TOKEN_PRE_ISSUE,
    ReactorConfig,
    ReactorDecision,
    ReactorEvent,
    aio_pika_dialer,
    allow,
    deny,
    mutate,
    reactor_serve,
)


async def decide(event: ReactorEvent) -> ReactorDecision:
    # token.pre_issue is mutable — the `ext.` namespace, and nothing else.
    if event.event == TOKEN_PRE_ISSUE:
        return mutate({"ext.cost_center": "42"})
    # login.post_auth is veto-only, plus step-up.
    if event.event == LOGIN_POST_AUTH and event.payload.get("ip", "").startswith("198.51.100."):
        return deny("embargoed region")
    return allow()


await reactor_serve(
    aio_pika_dialer("amqps://reactor:secret@broker.example.com:5671"),
    ReactorConfig(
        tenant_id="11111111-1111-1111-1111-111111111111",
        reactor_id="99999999-9999-9999-9999-999999999999",
        signing_key=subkey,  # the tenant's HKDF-derived AMQP subkey, never the master key
    ),
    decide,
)
```

#### Binding handlers per event (§22.14)

The `if` chain above is the shape every multi-event reactor grows, and its last line —
`return allow()` — answers on behalf of code that never ran. That is the defect §22.10
rule 2 forbids the *runtime* from committing, relocated into your file where the rule does
not reach it: an operator who set `fail_closed` on the registration has it defeated there.

`ReactorRouter` is §22.14's declarative form, in the spirit of the §11 declarative
authorization helpers:

```python
from axiam_sdk.amqp import LOGIN_POST_AUTH, TOKEN_PRE_ISSUE, ReactorRouter, reactor_serve

router = ReactorRouter()


@router.on(TOKEN_PRE_ISSUE)
def enrich_token(event: ReactorEvent) -> ReactorDecision:  # sync or async, both work
    return mutate({"ext.cost_center": "42"})


@router.on(LOGIN_POST_AUTH)
async def screen_login(event: ReactorEvent) -> ReactorDecision:
    return deny("embargoed region") if await embargoed(event) else allow()


await reactor_serve(dialer, config, router.handler())
```

- **A misspelled event is refused when you bind it** — `ReactorRouter` accepts only §22.5
  registry names, which is also how it refuses the three hot-path operations §22.7
  excludes: they are in no registry row.
- **An unbound event abstains** — no reply, and the registration's `failure_policy` decides
  (§22.8), exactly as it decides a timeout. Never a synthesized `allow`.
- A duplicate binding raises rather than silently overwriting, and `router.events` feeds
  `default_failure_policy_for` so you can see what an unreachable reactor costs before you
  go live.

For a class-based reactor, mark the methods and collect them — bound methods keep their
instance:

```python
from axiam_sdk.amqp import on_reactor_event, reactor_handlers


class Reactor:
    @on_reactor_event(TOKEN_PRE_ISSUE)
    def enrich(self, event: ReactorEvent) -> ReactorDecision: ...


handler = reactor_handlers(Reactor())  # or reactor_handlers({TOKEN_PRE_ISSUE: fn})
```

It is pure sugar: the value it produces is exactly the handler `reactor_serve` already
takes. It opens nothing, verifies nothing, signs nothing, does not filter a patch, and a
handler's own exception reaches the runtime unchanged so nothing is published.

See [`examples/reactor.py`](./examples/reactor.py) for a complete three-hook reactor with
graceful shutdown and a telemetry hook.

#### The five hookable events, and their allow-lists

| Event | Mutable | Complete allow-list | Default failure policy |
|---|---|---|---|
| `token.pre_issue` | yes | the **`ext.`** namespace only | `fail_open` |
| `login.post_auth` | no | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `user.pre_update` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `grant.pre_assign` | no | — (veto only) | `fail_closed` |

An entry ending in `.` is a **namespace prefix** and needs at least one character after the
dot: `ext.` admits `ext.department` and `ext.a.b.c`, and refuses `ext.` itself, `ext`, `extra`,
`external_id` and `evil.ext.department`. So a reactor can never reach `sub`, `aud`, `exp`,
`scope` or any other standard claim — a **correctly signed** reply setting `sub` is refused
exactly as a forged one is.

Registrations that name no `failure_policy` get **the strictest default among their events**,
in either array order — `default_failure_policy_for([...])` computes it, and "take the first
event's default" is specifically what §22.8 forbids, because it lets the order of a JSON array
decide whether an unreachable fraud check passes.

#### The authorization hot path is not hookable, and this SDK does not pretend otherwise

The single check, the batch check and token introspection are absent from `EVENT_REGISTRY`,
from `REACTOR_EVENT_NAMES` and from every example here (§22.7, a normative MUST NOT). A
reactor round-trip is milliseconds; the check path's budget is microseconds. An application
that needs external input on an authorization decision writes a **deny grant**, which the
engine evaluates in the hot path at hot-path cost — and there is deliberately no client-side
interceptor in this SDK offering itself as the reactor equivalent.

#### What the runtime guarantees

- **Both directions are signed.** The server signs the event with the tenant's HKDF-derived
  AMQP subkey; the reactor signs its reply with the same key. An unsigned or stale reply is
  not a weak reply — the server discards it as though the reactor had never answered. Every
  event is verified (`key_version >= 2`, MAC, ±300 s freshness in both directions, nonce
  seen-set) *before* your handler is called.
- **Three canonicalization traps, all of them silent failures if missed.** A reactor body
  signs `hmac_signature` as **`null`**, where §8's own two message types omit it;
  `json.dumps` must run with `ensure_ascii=False`, because `serde_json` escapes no non-ASCII
  and Python escapes all of it by default; and `issued_at` is `chrono`'s RFC 3339
  (`…T12:00:00Z`, no fraction on a whole second), not `datetime.isoformat()`'s `+00:00` with
  six digits. All three are pinned by server-generated vectors rather than by memory — see
  [`testdata/reactor_v2_reference_vectors.json`](./testdata/reactor_v2_reference_vectors.json)
  and [`tests/test_reactor_vectors.py`](./tests/test_reactor_vectors.py).
- **Limits come before the signature** (contract 1.77, §22.3). A body above 1 MiB
  (`REACTOR_MAX_EVENT_BYTES`) or nested more than 128 levels (`REACTOR_MAX_EVENT_DEPTH`) is
  refused before it is parsed or hashed, and the MAC is checked over the **received bytes**.
- **Every delivery is settled.** Whatever it holds, and whatever the handler raises, a delivery
  is acked, or nacked without requeue, and the reactor serves the next. A handler that outruns
  `timeout_ms` is cancelled and no longer waited for; what it returns later is discarded. Handlers
  must not block the event loop.
- **Read `grantee_kind` on `grant.pre_assign`** and answer `deny` for a value you do not know
  (§22.5), as [`examples/reactor.py`](./examples/reactor.py) does.
- **It declares no topology.** No queue declare, no exchange declare, no bind — the server
  owns all three, and the transport protocol this runtime is written against does not even
  offer them. A reactor that can bind is a reactor that can bind itself to
  `*.token.pre_issue` and read another tenant's issuance events.
- **It fails closed on its own errors.** A handler that raises, a body that will not parse, a
  window that has already closed: each publishes **nothing**, so the registration's
  `failure_policy` decides. Synthesizing an `allow` would override the operator's
  `fail_closed` setting from inside the library. `abstain()` is the explicit form of the same
  thing.
- **It does not filter your patch.** One forbidden key rejects the whole patch server-side;
  pruning it here would leave you believing a field was set when it was dropped. Check
  yourself with `patch_field_allowed(spec, field)` if you want to know before you send.
- **It honours `timeout_ms`.** The handler runs inside the window the server declared, and a
  reply whose window has closed is abandoned rather than published late.
- **Shutdown drains (§18).** Cancel the `reactor_serve` task; it stops taking deliveries, lets
  every dispatch already running finish — handler, signature, publish — and only then closes
  the channel and connection.
- **TLS is not optional (§8b).** `aio_pika_dialer` accepts `amqps://` only and refuses a
  plaintext URL rather than downgrading. `ca_bundle=` takes a path or inline PEM for a
  privately-issued broker certificate; there is no verification-skip switch under any name.

#### Registering a reactor (§22.9)

Registration is a REST admin call, not part of this runtime:

```bash
curl -X POST https://axiam.example.com/api/v1/reactors \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"fraud-check","events":["login.post_auth"],"mode":"intercept","timeout_ms":500}'
```

The response's `id` is what `reactor_id` takes, and the server declares the queue.
`timeout_ms` defaults to **500** and is refused outside `1…5000`; the chain's wall-clock
ceiling is **5000 ms** and the per-tenant in-flight cap is **64**. This SDK exposes those as
constants (`DEFAULT_REACTOR_TIMEOUT_MS`, `MAX_REACTOR_TIMEOUT_MS`,
`DEFAULT_REACTOR_MAX_IN_FLIGHT`) but ships **no typed client for the CRUD endpoints** — call
them through the REST client and let the server validate; §22.9 explicitly warns against
re-deriving `PUT` merge semantics or the `failure_policy` re-derivation client-side.

#### Logging

The `payload`, `patch`, `reason` and `decision` are tenant business data — readable by design,
since a handler that cannot inspect the event cannot decide anything, but this runtime never
logs them at info level and yours should not either (§22.12). The signing key is never logged
at any level and never appears in an error payload; `signing_key_fingerprint()` gives eight
hex characters for an operational log instead. `nonce`, `correlation_id` and `hmac_signature`
are not secrets and may be logged for correlation.

### Local token verification (§10.1)

Both framework guards below verify the access token **locally** and therefore
apply the complete CONTRACT.md §10.1 minimum local-verification set, through
the single entry point `JwksVerifier.verify_access_token(...)`:

| # | Claim | What this SDK does |
|---|-------|--------------------|
| 1 | signature | `alg` `EdDSA` or `ES384`, checked **before** any JWKS lookup and then only with its own key type (Ed25519, P-384), so `alg: none` and HS-family confusion are rejected without ever consulting a key |
| 2 | `exp` | **Required** and must be a JSON number — a token with no `exp` is a permanent credential and is rejected, and a numeric *string* `exp` (which PyJWT would coerce) is rejected too |
| 3 | `nbf` | Honoured when present; absent is valid |
| 4 | `tenant_id` | **Required** and asserted against the configured tenant; no configured tenant fails closed |
| 5 | `iss` | Checked **only** when `expected_issuer` is configured (optional, unset by default — no issuer is ever assumed) |
| 6 | `aud` | Must contain an `expected_audience` value (one or several). **A guard needs it or the named opt-out**, see [below](#the-expected-audience-is-required-101-rule-6-at-start-up) |
| 7 | clock skew | `DEFAULT_CLOCK_SKEW_SECONDS` (60 s), bounded by `MAX_CLOCK_SKEW_SECONDS` — never settable to an unbounded value |
| 9 | `cnf` (sender-constrained tokens, contract 1.51) | A token carrying `cnf` is refused: this entry point has no transport evidence to accept a certificate- or DPoP-bound token with. `JwksVerifier.verify_with_proofs(token, expected_tenant_id=, certificate_thumbprint=, dpop_thumbprint=)` is the entry point that CAN accept one, given the evidence; `verify_sender_constrained(...)` is its certificate-only shape. An unbound token is unaffected either way — rule 9 constrains tokens that claim a constraint, not every token |
| 10 | `typ` (contract 1.68) | When the header carries `typ` it must be `at+jwt` (ASCII case-insensitive, with or without `application/`); `JWT`, `logout+jwt`, `secevent+jwt` and the `axiam-…+jwt` purpose types are refused. A header with no `typ` passes this rule. **Upgrade note:** a pre-1.67 server's access token carries `typ: JWT` and is refused until the holder refreshes |
| 11 | `purpose` (contract 1.68) | A token whose claims contain a `purpose` member — an MFA challenge, an MFA setup token, the WebAuthn state token — is refused whatever its value and whatever `typ` says |
| 12 | `kid` (contract 1.68) | Required: the key is selected by `kid`, never by "the only key in the set". A token with no `kid` is refused (PyJWT's key client already behaves this way; `tests/test_access_token_kind.py` pins it) |
| 13 | `sub` | Required and a non-empty string |
| 14 | `permissions` (UMA RPT) | A token carrying this member is refused unless the guard accepts permission tokens, see [below](#uma-permission-tokens-are-refused-by-default-101-rule-14) |

Rules 10 – 12 apply on the **access-token path only** — the ID token, the back-channel logout token and the SSF event token are verified by their own routines.

```python
from axiam_sdk._jwks import (
    DEFAULT_CLOCK_SKEW_SECONDS,
    RECOMMENDED_RESOURCE_SERVER_AUDIENCE,
    JwksVerifier,
)

verifier = JwksVerifier(
    base_url,
    expected_issuer="https://axiam.example.com",  # optional
    expected_audience=RECOMMENDED_RESOURCE_SERVER_AUDIENCE,  # required by every guard
    clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS,  # bounded
)
```

#### The expected audience is required (§10.1 "Rule 6 at start-up")

A guard built without an expected audience raises `ValidationError` when it is built: from the
FastAPI `require_*` factories, from the Django middleware when Django loads it, and from the
`verify_access_token` / `verify_with_proofs` / `verify_sender_constrained` calls. Set
`"axiam:user"` for a resource server that serves people, `"axiam:m2m"` for one that serves
machines, a list to admit any of several, or your own resource URI. Nothing is filled in for you,
and an empty string or list (an unset environment variable) counts as not set.

To keep admitting every access token of the tenant, whatever it was issued for, say so by name:
`JwksVerifier(..., accept_any_tenant_audience=True)` (Django:
`AXIAM_ACCEPT_ANY_TENANT_AUDIENCE = True`). Every other rule still applies. It cannot be combined
with an expected audience or `resource_metadata_url`. The ID token, logout token and discovery
paths do not ask for an audience.

#### UMA permission tokens are refused by default (§10.1 rule 14)

An RPT is not a sign-in: a guard answers it with 401. A UMA resource server opts in with
`accept_permission_tokens=True` (Django: `AXIAM_ACCEPT_PERMISSION_TOKENS = True`). The identity
then has `permissions`: `None` for an ordinary token, otherwise the RPT's unexpired entries,
possibly none. `require_access` refuses a resource and action no entry names (403, no authz check),
`require_role` and `require_scope` refuse every RPT, and a handler behind the bare guard must look
at `permissions` itself. See [`examples/uma_resource_server.py`](./examples/uma_resource_server.py).

`JwksVerifier.verify_signature_only_unchecked(...)` is the raw signature-only
primitive §10.1 permits for integrators implementing their own policy. Its
name states the omission: it checks **no** claims at all, and the SDK's own
guards never call it.

**JWKS cache (§12.4 rule 2, contract 1.69).** The verifier keeps the key set for its TTL (`lifespan=`
or the response's `Cache-Control: max-age`; 300 s by default, never more than 300 s: a larger
`lifespan=` is clamped and reported once as a `config_clamped` event through `telemetry_hook=`). A
refresh that fails (transport error, any other status, a body that is not a JWKS, an empty key set)
keeps the held keys and never moves the cache's age, so a short JWKS outage does not refuse every
token; the held keys verify until exactly TTL + 300 s after the last successful fetch (a `200` with
a key, or a `304` to the conditional request), then every token is refused until a fetch succeeds.
An unknown `kid` costs at most one refresh per 60 s window, failed attempts included.

### The session-revocation feed (contract 1.44, CONTRACT.md §10.4, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued
and has not expired, never that the session behind it still exists. A logout or
a role removal does not reach a token already in a caller's hands until it
expires — up to fifteen minutes. The documented answer has been "route the
decision through gRPC introspection instead", which is correct and costs a round
trip **per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of the
sessions revoked within the last access-token lifetime. Attach a poller and a
guard rejects a revoked session within **one poll interval** instead, for one
cacheable fetch per interval:

```python
from axiam_sdk import JwksVerifier, RevocationFeed

verifier = JwksVerifier(
    "https://iam.example.com",
    expected_issuer="https://iam.example.com",
    revocation_feed=RevocationFeed("https://iam.example.com"),
)
```

**It is not a control, and every property follows from that.** It is off unless
you pass one. It is fetched **in the background** (contract 1.77): a guard that finds a poll
due starts one fetch, never two at once, and is answered from the held set; only the guards
that arrive before the first attempt has ended wait for it, at most 10 s. The held set ages out
after the document's `ttl`, and three failures in a row are logged once on
`axiam_sdk.revocation_feed`. And it **never fails closed**: an
unreachable feed, a non-`200`, a body that does not parse, or an `alg` this
build does not know all behave exactly as no feed at all — and specifically not
as an empty list, which would assert that nothing has been revoked and is a
guard silently honouring no revocations while appearing to honour them. Every
§10.1 rule runs first and still decides; the feed can only ever turn an accept
into a reject.

A token with no `sid` — a client-credentials token, an RPT, a token exchange —
is never matched against it. There is no session behind one, and hashing `jti`
instead would match nothing while looking like it worked.

The poll interval defaults to 30 seconds and is clamped to a 15-second floor;
the cached set is bounded at `MAX_ENTRIES`, and a document larger than the bound
is treated as unusable rather than truncated — a truncated set is a guard that
admits some revoked sessions and reports none.

`RevocationFeed` is thread-safe; share one instance across the guards that
should poll once between them rather than once each. It fetches over its own client, which
trusts the system roots, plus `custom_ca=` for a private CA, with TLS 1.3 as the floor; or pass
your own `client=`, whose TLS settings are then yours. Async guards: the one wait, on the first
fetch, blocks the event loop; call `feed.refresh()` at startup to avoid it.

### FastAPI dependency (§10) — `axiam-sdk[fastapi]`

```python
from fastapi import Depends, FastAPI
from axiam_sdk.fastapi import AxiamUser, JwksVerifier, require_authenticated_user

verifier = JwksVerifier(base_url, expected_audience="axiam:user")
# The tenant UUID: the guard compares it with the token's `tenant_id` claim. A slug never matches.
authenticated_user = require_authenticated_user(verifier, TENANT_ID)

app = FastAPI()


@app.get("/protected")
async def protected(user: AxiamUser = Depends(authenticated_user)):
    return {"user_id": user.user_id, "tenant_id": user.tenant_id, "roles": user.roles}
```

See [`examples/fastapi_dependency.py`](./examples/fastapi_dependency.py).

`require_authenticated_user` verifies through
`JwksVerifier.verify_access_token` (CONTRACT.md §10.1 rule 9) — the guard has
no way to obtain mTLS/DPoP transport evidence from a framework request in a
generic dependency, so it refuses **every** device- or DPoP-bound (`cnf`)
access token outright, not only unbound ones. A caller who needs to accept a
sender-constrained token in FastAPI verifies with
`JwksVerifier.verify_with_proofs`/`verify_sender_constrained` directly,
supplying the certificate/DPoP proof this dependency cannot.

### Django middleware (§10) — `axiam-sdk[django]`

```python
# settings.py
MIDDLEWARE = [..., "axiam_sdk.django.middleware.AxiamAuthMiddleware"]
AXIAM_JWKS_BASE_URL = "https://localhost:8443"
# Despite its name, the tenant **UUID**: it is compared with the token's `tenant_id` claim.
AXIAM_TENANT_SLUG = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

# Required: a string or a list (or AXIAM_ACCEPT_ANY_TENANT_AUDIENCE = True).
AXIAM_EXPECTED_AUDIENCE = "axiam:user"
# Optional settings.
AXIAM_EXPECTED_ISSUER = "https://localhost:8443"  # unset -> iss not checked
# AXIAM_ACCEPT_PERMISSION_TOKENS = True  # UMA resource servers only
AXIAM_CLOCK_SKEW_SECONDS = 60  # bounded by MAX_CLOCK_SKEW_SECONDS
```

```python
# views.py
def protected_view(request):
    user = request.axiam_user
    return JsonResponse({"user_id": user.user_id, "roles": user.roles})
```

See [`examples/django_middleware.py`](./examples/django_middleware.py).

`AxiamAuthMiddleware` verifies the same way, through
`JwksVerifier.verify_access_token` (CONTRACT.md §10.1 rule 9): it too has no
transport evidence to offer, so it refuses every `cnf`-bound access token
(device or DPoP) rather than accepting it unchecked.

### Declarative authorization helpers (§11)

Layered on top of the §10 authentication guards above, `require_access` /
`require_role` add a per-endpoint AXIAM authorization check without hand-
writing `check_access(...)` calls in every handler. They run strictly
*after* authentication (never a separate/duplicated token-verification
path) and check the *request's authenticated caller* (`subject_id`), never
the SDK client's own — typically service-account — identity. Error
mapping: unauthenticated -> 401; denied -> 403; an
unresolvable resource id -> 400; a transport failure while calling the
authz endpoint -> 503 (fail closed — never allow on a transport error). No
decision caching: every request is a fresh `check_access` round-trip.
`require_role` is a local, no-round-trip check against the verified
identity's roles — cheaper but coarser, and NOT a substitute for
`require_access`'s authoritative, resource-level check.

**`require_role` reads the token's `roles` claim and nothing else (contract 1.68;
N15).** The OAuth `scope` claim names what the *client* asked for, not what the
user holds, so it is never mapped onto roles; a token with **no `roles` claim**
(or one that is not an array of strings) is a **403** on every `require_role`.
AXIAM emits `roles` — the names of the user's global roles in the tenant — only
when the client requested, and is allowed, the **`roles` scope**, so *your
application must request that scope* (add `roles` to the `scope` you pass to
`oidc_begin`, and have an administrator add it to the client's registered
scopes) or every `require_role` is a 403. The claim is a snapshot taken when the
token is minted (stale for at most one access-token lifetime); `require_access`
evaluates live and stays the authoritative check. To check granted OAuth scopes
use **`require_scope`** (FastAPI `require_scope(verifier, tenant, *scopes)`,
Django `@require_scope(*scopes)`); the identity exposes `user.roles`,
`user.scopes` and `user.roles_claim_present` (an explicit `roles: []` is "no
roles"; no claim is "ask for the scope").

**Who asks.** A `require_access` check names the request's user as `subject_id`, and the server
admits that only from a signed-in **service account** holding `authz:check_as`. A client that never
signs in fails every check, and an OAuth2 client's own token is not admitted on the authorization
check. `login_client_credentials` returns its token without adopting it, so sign the service account
in with its certificate (`authenticate_device()`, [§6.1](#the-mtls-device-login-61-rules-6-10)). That
token has no refresh token: call it again before `expires_in` and let checks fail while it cannot be
renewed. [`examples/service_account.py`](./examples/service_account.py) does both.

**FastAPI** (`axiam-sdk[fastapi]`) — `require_access` takes the async
`AsyncAxiamClient`:

```python
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from axiam_sdk import AsyncAxiamClient
from axiam_sdk.fastapi import AxiamUser, JwksVerifier, require_access, require_role

verifier = JwksVerifier(base_url, expected_audience="axiam:user")
# The client that asks for decisions: a service account of its own, signed in with its
# certificate (see below).
authz_client = AsyncAxiamClient(
    base_url=base_url, tenant_slug="acme", client_cert=cert_pem, client_key=key_pem
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await authz_client.authenticate_device()  # raises: do not serve without it
    yield


app = FastAPI(lifespan=lifespan)

# TENANT_ID is the tenant UUID, never the slug.
require_doc_read = require_access(
    verifier, TENANT_ID, authz_client, "documents:read", resource_param="doc_id"
)


@app.get("/docs/{doc_id}")
async def get_doc(doc_id: str, user: AxiamUser = Depends(require_doc_read)):
    return {"message": f"user {user.user_id} may read document {doc_id}"}


require_admin_role = require_role(verifier, TENANT_ID, "admin")


@app.delete("/admin/cache")
async def reset_cache(user: AxiamUser = Depends(require_admin_role)):
    return {"message": f"cache reset by {user.user_id}"}
```

The resource id is resolved, in precedence order, from a literal
`resource_id=` (singleton resources), a `resource_param=` path parameter
name, or a `resolver=lambda request: ...` callback (body fields, headers,
composite lookups) — exactly one must be supplied.

**Django** (`axiam-sdk[django]`) — `require_access`/`require_role` are view
decorators reading `request.axiam_user` (set by `AxiamAuthMiddleware`) and
take the sync `AxiamClient`:

```python
from axiam_sdk import AxiamClient
from axiam_sdk.django.decorators import require_access, require_role

authz_client = AxiamClient(
    base_url="https://localhost:8443", tenant_slug="acme", client_cert=cert_pem, client_key=key_pem
)
authz_client.authenticate_device()  # before serving; sign in again before expires_in


@require_access(authz_client, "documents:read", resource_param="doc_id")
def get_document(request, doc_id):
    user = request.axiam_user
    return JsonResponse({"message": f"user {user.user_id} may read document {doc_id}"})


@require_role("admin")
def reset_cache_view(request):
    return JsonResponse({"message": f"cache reset by {request.axiam_user.user_id}"})
```

Both async and sync Django views are supported (`require_access`/
`require_role` detect the wrapped view's dispatch mode automatically).
`resource_param` defaults to `"pk"`, matching the view kwarg Django's own
URL path converters typically bind a captured resource identifier to.

See [`examples/fastapi_dependency.py`](./examples/fastapi_dependency.py) and
[`examples/django_middleware.py`](./examples/django_middleware.py).

## OIDC / SSO relying-party helpers (§12)

`AxiamClient`/`AsyncAxiamClient` expose the thirteen canonical §12 operations
directly (this SDK has no browser-bundle constraint, so — unlike the
TypeScript SDK's dedicated `OidcClient` — the methods live on the same
client used for everything else). They let a backend application offer
"Login with AXIAM" (authorization-code + PKCE against AXIAM's own OIDC
provider), authenticate itself as a service account (`client_credentials`),
introspect/revoke tokens, drive the server's upstream-IdP federation
endpoints, and — as of **contract 1.38** — render and drive the public
"Sign in with X" buttons:

| Operation | Purpose |
|-----------|---------|
| `oidc_discover()` | `GET /.well-known/openid-configuration` — cached per origin, ≥5-minute TTL, single-flight |
| `oidc_begin(...)` | Build the authorization URL + PKCE verifier/state/nonce — **pure local computation, no network I/O** |
| `oidc_exchange(...)` | `POST /oauth2/token` (`authorization_code`) — validates the returned ID token in full (§12.4) before returning |
| `oidc_refresh(...)` | `POST /oauth2/token` (`refresh_token`) — a **distinct** operation from `refresh()`, under the same §9 single-flight guard |
| `login_client_credentials(...)` | `POST /oauth2/token` (`client_credentials`) — service-account M2M login, no `id_token` |
| `login_with_provider_id_token(...)` | `POST /oauth2/token` (native sign-in, §37, contract 1.65) — see [Native sign-in](#native-sign-in-with-a-provider-id-token-37). Not one of the thirteen |
| `native_nonce()` | §37.4 — a fresh `(raw, hashed)` nonce pair; **pure local computation**, synchronous on both clients |
| `introspect(...)` | `POST /oauth2/introspect` (RFC 7662) — requires confidential-client credentials |
| `revoke(...)` | `POST /oauth2/revoke` (RFC 7009) — idempotent; any `200` (including for an unknown token) is success. A public client (no `client_secret`) sends `client_id` alone; `introspect` needs the secret |
| `sso_start(...)` | `POST /api/v1/auth/federation/oidc/start` — step 1 of upstream-IdP SSO |
| `sso_complete(...)` | `POST /api/v1/auth/federation/oidc/callback` — step 2; the session arrives via `Set-Cookie`, no token in the body |
| `sso_providers(...)` | `GET /api/v1/auth/federation/providers` — which "Sign in with X" buttons to render. Identifiers go in the **query string**, not a body. An **empty list is a success** — see below |
| `sso_start_oauth2(...)` | `POST /api/v1/auth/federation/oauth2/start` — step 1 through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`). PKCE is mandatory here and is generated and held **server-side**, so this SDK computes no verifier and sends no challenge |
| `sso_complete_oauth2(...)` | `POST /api/v1/auth/federation/oauth2/callback` — step 2 of the OAuth2 variant; same `Set-Cookie` session and same post-login sync as `sso_complete` |
| `sso_complete_handoff(...)` | `POST /api/v1/auth/federation/handoff` — redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver. Valid 60 s, redeemable **once**; a `401` is terminal and is **never retried** |

**A replayed refresh token now ends the session (contract 1.65, §9).** With the server's
default `oauth2.refresh_reuse_response = revoke_session`, presenting an already-rotated
refresh token to `oidc_refresh` is still `400 invalid_grant` and now also invalidates the
session and revokes every refresh token under it, the successor included. Treat
`invalid_grant` from `oidc_refresh` as "the session is over": the SDK never retries it with
the same token, and the caller must authorize again. The single-flight guard (one wire call
per burst, one outcome shared by every concurrent caller) is what keeps this SDK from causing
it — but it is per client instance, so refreshing the same token from two places (two
processes sharing a token store) is a defect.

Both `AxiamClient` (sync) and `AsyncAxiamClient` (async, `async def` twins
under the *same* names, SDK-Q08) expose all thirteen — including `oidc_begin`,
which performs no I/O but is still `async def` on the async client, per
CONTRACT.md §12.2's Python naming table.

### The four public login-provider operations, and their rules

**An empty provider list is a success** (§12.1 note 9). An unknown
organization, a known one with nothing configured, and a request naming no
workspace at all *all* answer `200` with an empty array. `sso_providers`
returns every one of them as an ordinary result and never raises: the endpoint
is deliberately shaped so it cannot be used to enumerate organization or tenant
slugs, and telling the three apart client-side would rebuild that oracle. For
the same reason `sso_providers` is the one federation operation that does
**not** refuse client-side when no workspace resolves — it sends the request.
You learn you named the workspace wrongly at the start operations, where every
failure is a uniform `401`.

**`protocol` selects which start operation to call** (§12.1 note 10) — never
`provider_kind`, which is branding:

| `provider.protocol` | call |
|---|---|
| `OidcConnect` (`PROTOCOL_OIDC_CONNECT`) | `sso_start` |
| `OAuth2` (`PROTOCOL_OAUTH2`) | `sso_start_oauth2` |
| `Saml` (`PROTOCOL_SAML`) | the SAML login endpoint — not a §12 vocabulary operation |

The server refuses a mismatch with `400` rather than accepting it silently, so
a client that assumes OIDC fails on every GitHub button. An `OAuth2` provider
also issues **no ID token**: the server authenticates by calling a configured
userinfo endpoint, so there is no signature, no `nonce` and no `aud`. A UI
rendering these buttons should make that distinction visible rather than
presenting the two as equivalent.

**`FederationProvider` is modelled faithfully** — `id`, `provider_kind`,
`display_name`, `protocol`, `has_bundled_mark`, `inherited`, and the optional
`button_icon` (a `data:` URL, `None` for most providers). Inheritance from the
organization is resolved **server-side** (§12.1 note 13): pass back the
workspace and the `id` `sso_providers` gave you, and compute nothing locally.
`inherited` is reported so an admin surface can show that a provider is not the
tenant's to edit.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On
the SAML and Apple flows the identity provider never validates the SPA
`redirect_uri`, so the server confines it to its own issuer origin plus
`AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal surfaces as **`NetworkError`** —
§2's `400` row, the taxonomy's configuration/programming-error member, as
distinct from the `AuthError` a `401` gets — and is not retried, because the
same origin will be refused again. Never build a `redirect_uri` out of anything
the identity provider supplied.

```python
from axiam_sdk import HANDOFF_QUERY_PARAM, PROTOCOL_OAUTH2, PROTOCOL_OIDC_CONNECT

providers = client.sso_providers(org_slug=org_slug).providers
# Empty is normal: render a password form, not an error.
for p in providers:
    if p.protocol == PROTOCOL_OIDC_CONNECT:
        start = client.sso_start(federation_config_id=p.id, redirect_uri=redirect_uri)
    elif p.protocol == PROTOCOL_OAUTH2:
        start = client.sso_start_oauth2(federation_config_id=p.id, redirect_uri=redirect_uri)

# SAML / Apple come back through a handoff code on your own callback route.
code = request.GET[HANDOFF_QUERY_PARAM]
session = client.sso_complete_handoff(code=code)  # once, never retried
```

**The caller owns the login state (§12.3 rule 1).** `oidc_begin` returns
`state`, `nonce`, and `code_verifier` and stores none of them anywhere — no
process-global cache, no implicit session. Persist all three yourself
(typically in your own HTTP session) between the login redirect and the
callback, and pass `nonce`/`code_verifier` back into `oidc_exchange`
explicitly. `MemoryOidcStateStore` (single-use `consume`, 10-minute TTL) is
available for framework integrations that need somewhere to park that
triple across the two HTTP requests of a redirect flow — it is optional and
per-instance, never process-global.

```python
from axiam_sdk import AxiamClient, OAuthProtocolError, AuthError

client = AxiamClient(
    base_url="https://localhost:8443",
    tenant_slug="acme",
    client_id="my-backend-app",
    client_secret="changeme",  # omit for a public client
)

configuration = client.oidc_discover()
request = client.oidc_begin(
    configuration=configuration,
    redirect_uri="https://app.example.com/oidc/callback",
    scope="openid profile email",
)
# ... persist request.state / request.nonce / request.code_verifier,
# redirect the browser to request.url, and receive the callback ...

try:
    tokens = client.oidc_exchange(
        code=callback_code,
        code_verifier=request.code_verifier,
        redirect_uri="https://app.example.com/oidc/callback",
        nonce=request.nonce,
        tenant_id="00000000-0000-0000-0000-000000000000",
    )
except OAuthProtocolError as exc:
    print(f"{exc.error}: {exc.error_description}")
except AuthError as exc:
    print(f"login failed ({exc.reason}): {exc}")
else:
    print(tokens.id_claims.sub if tokens.id_claims else "no id_token")
```

`OAuthProtocolError` is a language-idiomatic **sub-type of `AuthError`**
(CONTRACT.md §2/§12.3 rule 3) — existing `except AuthError:` code keeps
matching it unchanged. It carries `error`/`error_description` and
`str(exc) == "<error>: <error_description>"`. Every §12.4 ID-token
validation failure raises the plain `AuthError` with a stable
`reason` — one of `invalid_alg`, `unknown_kid`, `invalid_signature`,
`invalid_issuer`, `invalid_audience`, `token_expired`, `nonce_mismatch`, `id_token_missing` (a code exchange answered without an
`id_token`).

`access_token`, `refresh_token`, `id_token`, `client_secret`, and
`code_verifier` are all `pydantic.SecretStr` (§7/§12.5) — never printed or
serialized in the clear; read the raw value via `.get_secret_value()`.
`state`/`nonce` are plain strings (§12.3 rule 2 — not secrets).

**Framework glue.** `axiam_sdk.fastapi.oidc_login_router(client, redirect_uri=...)`
builds a two-route `APIRouter` (login redirect + callback); `axiam_sdk.django.oidc.oidc_login_views(client, redirect_uri=...)`
builds a `(login_view, callback_view)` pair sharing one state store. Both
delegate entirely to the operations above and to the existing session/cookie
machinery — see [`examples/oidc_login.py`](./examples/oidc_login.py).

**Browser binding and `return_to` (contract 1.68; C7, C6).** The login route sets a random
32-byte `__Host-axiam_oidc_bind` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`, 10 minutes) and
stores its SHA-256 on the state entry as `binding_digest`; the callback consumes the entry first and
then completes only for a request presenting a matching cookie — otherwise the same uniform `401`
as an unknown state, with **no token request** and **no success callback**. Every callback response
clears the cookie. On an `http://localhost` / `127.0.0.1` / `[::1]` `redirect_uri` the name is
`axiam_oidc_bind` without `Secure` (a browser stores no `Secure` cookie over plain HTTP); nowhere
else. Two sign-ins started at once in one browser: the later one wins, the earlier restarts. A
custom `OidcStateStore` **must persist and return `OidcStateEntry.binding_digest`** unchanged (an
entry without it is refused). Pass the request to your session code with `on_success_request`
(`(tokens, entry, request)`; `on_success` keeps its two-argument form). Only a **same-origin
relative `return_to`** (one leading `/`; no `//` or `/\` prefix; no backslash or control character)
is stored or followed — anything else falls back to `success_redirect` or the JSON summary; widen it
with an `allow_return_to=` predicate (consulted only for values the default rule refuses).
`MemoryOidcStateStore` is bounded (`max_entries`, 10 000, oldest evicted first).

**The cookie clear wins over propagation (deviation, by design).** Because every callback response
must clear the binding cookie (§12.8 rule 1 (d)) and an unexpected exception cannot carry the clearing
header, both glues answer every outcome themselves and *return* their error responses instead of raising them. A FastAPI
`@app.exception_handler(HTTPException)` therefore does **not** see the callback's refusals (the
uniform `401`, the `400`, the `503`), and an *unexpected* failure inside the callback (your
`on_success*` hook raises, the state store is down, a bug) is answered with a generic `500`
(`{"error": "server_error"}` / `{"detail": {...}}` in FastAPI) that clears the cookie, and logged by
exception type only, instead of reaching your exception handlers or Django's `handler500`. Count or
alert on failed sign-ins from the `axiam_sdk` logger or from your hooks.

**The `Location` is percent-encoded by the glue.** The redirect target (`success_redirect` or the
accepted `return_to`) is written as its percent-encoded, pure-ASCII form (existing `%XX` kept, any
other `%` becomes `%25`, CR/LF become `%0D%0A`); your hooks and `allow_return_to` see the raw value.

## OPAQUE (§23)

`login_opaque` authenticates the password without sending it. What crosses the
wire is a blinded group element and a MAC, neither useful without the account's
registration record **and** the tenant's OPRF seed.

```python
# Same LoginResult as login(), including the mfa_required case.
result = client.login_opaque("alice", "correct horse battery staple")
```

Unlike the SRP-6a this replaces, it returns without verifying a server proof
separately, and nothing is missing: RFC 9807's AKE authenticates the server
during the handshake, so opening `KE2` **is** the proof that it holds the
record. The old contract had to mandate an `M2` check in capitals because
skipping it kept only half the protocol; there is now nothing to skip.

Fall back to `login()` when the tenant does not offer OPAQUE. That case is a
`NetworkError`, deliberately **not** an `AuthError`, so it cannot be mistaken
for a bad password:

```python
try:
    result = client.login_opaque(user, password)
except NetworkError as exc:
    if "opaque_mode is disabled" not in str(exc):
        raise  # a KSF this build cannot perform — not a fallback case
    result = client.login(user, password)
```

`AuthError` from `login_opaque` is the whole of the authentication check, and
covers both halves of the mutual authentication: a wrong password, an account
that does not exist, an account with no registration record, and a server that
does not hold the record are indistinguishable by design. `KE3` is never sent
once the envelope fails to open (§23.4 rule 7).

### `mode`, and the one time falling back to `login()` is right

What follows a failed exchange is decided by the `mode` the `login/start`
response carries — the tenant's `opaque_mode` — and by nothing else. **The SDK
handles it for you**, on both clients:

| `mode` | after a failed `KE2` |
| --- | --- |
| `"optional"` | `login_opaque` retries over `POST /auth/login` with the same credentials and returns that call's outcome — its success, or its error |
| `"required"` | `AuthError`; nothing is retried |
| unrecognised, or **absent** (a server older than contract 1.29) | as `"required"` — fail closed |

`optional` is the mode a tenant lives in for as long as its migration takes.
Every account has no registration record the moment an operator enables OPAQUE,
and acquires one only when its password is next set, so under `optional` a
failed exchange is the ordinary case rather than an error. An SDK that treated
it as final would lock out every user of the tenant — which would make enabling
`optional` indistinguishable from enabling `required` with nobody enrolled.
Under `required` the retry would be refused anyway: `/auth/login` answers
`403 opaque_required` for every principal in the tenant, before examining any
credential, so trying would put a plaintext password on the wire for nothing.

`mode` is **not** downgrade protection, and nothing here should be read as
though it were: a hostile server that wanted the plaintext could answer `404`
and get the fallback whatever it puts in this field. `required` is what closes
that, server-side.

### Enrolment

The server cannot build a registration record — it never sees the plaintext —
so one has to be sent with any request that sets a password:

```python
enrollment = client.opaque_enrollment("new password")
# send enrollment["registration_record"] and enrollment["opaque_session"]
# as the request's `opaque` object
```

It is `async`/one round trip because OPAQUE's envelope is sealed under the
server's oblivious PRF: there is no offline computation that produces a valid
record. Note the absence of an `identity` argument. The SRP version required
the account's canonical username, and passing an email produced a verifier no
login could ever satisfy; a record binds to a credential identifier the server
chooses, so there is nothing here to get wrong — and a later rename cannot
invalidate a credential.

There is also no `group` or `kdf` argument. The key-stretching function comes
from the `*/start` response, every time: a credential enrolled under one cost
keeps working after a tenant raises its policy, so a client that used local
defaults would derive a different randomized password and fail against a good
record.

### Installing

The protocol itself is **not** in this SDK. CONTRACT.md §23.1 forbids an SDK
from implementing OPAQUE — it needs an oblivious PRF, `hash_to_curve`,
`expand_message_xmd`, an envelope construction and a three-message AKE, and
eleven independent implementations of that is eleven chances to be subtly and
silently wrong. What ships here is a `ctypes` binding to
`libaxiam_opaque_ffi`, the same implementation the AXIAM server links.

That library is a Rust `cdylib` published as a per-platform asset on the
[axiam release page](https://github.com/ilpanich/axiam/releases), not a PyPI
distribution — so there is no `axiam-sdk[opaque]` extra, and a name that
installed nothing while reading as though it installed the thing would be worse
than its absence. Point `AXIAM_OPAQUE_LIBRARY` at it, by **absolute** path:

```bash
export AXIAM_OPAQUE_LIBRARY=/opt/axiam/libaxiam_opaque_ffi.so
```

- A relative value is refused on every platform: it would resolve against the
  process working directory.
- **macOS and Windows:** the variable is required. The SDK never hands the
  platform loader a bare file name there, because dyld's leaf-name search may
  consult the working directory.
- **Linux:** without the variable, `libaxiam_opaque_ffi.so` is also found on the
  dynamic loader's own search path. That search does not include the working
  directory, with two caveats: an **empty or relative element in `LD_LIBRARY_PATH`**
  (`a::b`, a leading or trailing `:`, `lib`) is read against it, so the SDK
  **refuses** the bare name then — OPAQUE is unavailable, with an error naming both
  variables, until you fix `LD_LIBRARY_PATH` or set `AXIAM_OPAQUE_LIBRARY`; and a
  **relative `DT_RUNPATH` / `DT_RPATH`** in the host executable is outside the
  SDK's control.

Ask before you need it:

```python
if client.opaque_available():
    result = client.login_opaque(user, password)
else:
    result = client.login(user, password)
```

It reports rather than raising, so an application can choose the password path
up front instead of discovering the gap mid-exchange. When it is absent,
`login_opaque` raises a `NetworkError` naming the artifact and the environment
variable — never something that looks like a wrong password.

### Two things that will bite you

**It blocks, and on `AsyncAxiamClient` it blocks the event loop.** The KSF is
CPU-bound: Argon2id at 19 MiB by default, tens to hundreds of milliseconds. That
cost is what makes a stolen record expensive to attack even by someone holding
the OPRF seed. On a server handling other requests, wrap the call in
`asyncio.to_thread`.

**What it protects, and what it does not.** A TLS-terminating proxy, an
accidentally verbose request log, or a heap dump on the server cannot capture a
plaintext password, because the server never has one — and a stolen record
database is not offline-crackable on its own without the tenant's OPRF seed,
which is the pre-computation resistance SRP could not offer. It does **not**
protect against a compromised AXIAM server.

See [`examples/opaque_login.py`](./examples/opaque_login.py).

## WebAuthn and passkeys (§24)

A passkey ceremony is **two exchanges stacked**: one with an *authenticator*,
which needs a platform API, and one with *AXIAM*, which is four ordinary JSON
round trips. Python has no authenticator, so this SDK ships the second half.

That is not a consolation prize. A Python service completing a ceremony that ran
on an Android or iOS handset is the relying party exactly as a browser is — and
§24.6b rule 2 forbids the alternative outright: an SDK must not emulate an
authenticator in software, because a "credential" held in process memory is not
a second factor.

### The three-step shape

```python
from axiam_sdk import AxiamClient, webauthn_request_json

client = AxiamClient(base_url=..., tenant_slug="acme", org_slug="globex")

challenge = client.webauthn_discoverable_start()

# The JSON form every platform authenticator API takes (§24.6a) — the exact
# string Android's CreatePublicKeyCredentialRequest and a browser's
# parseCreationOptionsFromJSON() both want.
response_json = your_device_channel(webauthn_request_json(challenge))

session = client.webauthn_discoverable_finish(
    state_token=challenge.state_token,
    response=response_json,  # the platform's string, verbatim
)
```

The client is authenticated when that returns — §24.3 rule 1 is not a "MAY
adopt". `webauthn_register_start`/`_finish` and
`webauthn_authenticate_start`/`_finish` follow the same shape, for enrolling a
credential and for a passkey used as a second factor after `login()` answered
`mfa_required`.

Both `*_finish` operations take either a parsed mapping or the platform's own
JSON string. Requiring a caller to destructure one into a dict this SDK
immediately re-serializes is three chances to corrupt a signed buffer in service
of nothing.

### What the SDK will not do

**It never adjusts an option.** The server generates the challenge and chooses
`residentKey`, `userVerification`, the attestation conveyance, the exclusion list
and the timeout; this SDK carries all of it through unchanged and posts the
answer back unchanged. Not because those fields are hard — because they are not,
and relaxing `userVerification` to `"preferred"` because a test authenticator
kept prompting weakens a ceremony the server believes it configured. The server
cannot catch it: an assertion produced under weaker options is a valid assertion.

**It never parses `state_token`.** It is opaque, it is a `SecretStr`, and it goes
straight back to the matching `*_finish`.

### Classifying a device's failure

Every platform reports a ceremony failure as one opaque type whose only
machine-readable part is a name — so a handset can relay just that name, and a
Python service can turn it into the same five outcomes a browser would see:

```python
from axiam_sdk import WebauthnFailure, classify_webauthn_error, webauthn_error_message

failure = classify_webauthn_error(name_relayed_by_the_device)
if failure is WebauthnFailure.ALREADY_REGISTERED:
    ...  # the only outcome whose remedy is "use a different device"
show(webauthn_error_message(failure))
```

`CANCELLED` covers **both** an explicit refusal and a silent timeout. The
WebAuthn spec deliberately refuses to distinguish them, because telling a website
which one happened leaks whether an authenticator was present — so the copy does
not accuse anyone of cancelling, and the distinction must not be recovered by
timing the call.

### Two error rows that are not the generic mapping

- A **`403` on `webauthn_register_finish`** is the tenant's attestation policy
  refusing *this authenticator* — an AAGUID that is not allow-listed, a missing
  FIDO certification, a revoked status — not a permission problem with the user.
  The server's message is surfaced verbatim, because it is the only way the
  person holding the key learns a different one would work.
- A **`503` on `webauthn_register_start`** means attestation is required and the
  FIDO metadata service has no usable snapshot. A server configuration state,
  not a transient failure, and deliberately **not** retried.

Worked example: [`examples/webauthn_relying_party.py`](examples/webauthn_relying_party.py).

## Account lifecycle and MFA enrolment (§25)

§1 locks the *middle* of an account's life — `login`, `verify_mfa`, `refresh`,
`logout` all assume an account that already exists, is verified, and already has
its second factor. These nine operations are how it gets there.

```python
enrolment = client.mfa_enroll()
render_qr(enrolment.totp_uri.get_secret_value())
client.mfa_confirm(totp_code=code_typed_by_user)  # → True once it is live
```

`secret_base32` and `totp_uri` are both `SecretStr`, and the URI is the one that
matters: it *is* `otpauth://…?secret=…`, so it contains the secret it sits beside.
Wrapping only the secret would have wrapped nothing — the URI is the field that
actually reaches a log, because it is the field you hand to a QR renderer.

### `login()` has a third outcome

`LoginResult` gains `mfa_setup_required` and `setup_token`. The server has always
been able to answer `403 mfa_setup_required` for an account in a tenant that
requires MFA; it used to reach you as an `AuthzError`, saying you lacked
permission to log in when what the server said was recoverable.

```python
result = client.login(email, password)
if result.mfa_setup_required:
    enrolment = client.mfa_setup_enroll(setup_token=result.setup_token)
    render_qr(enrolment.totp_uri.get_secret_value())
    client.mfa_setup_confirm(setup_token=result.setup_token, totp_code=code)
```

Additive here rather than a new variant, because this model has always been one
type with flags rather than a discriminated union — so nothing that reads
`mfa_required` today has to change. A genuine authorization refusal is still an
`AuthzError`: the SDK matches on the body's discriminant, not on the `403` alone.

### Email verification and password reset

```python
client.verify_email(token=token_from_link, tenant_id=tenant_id)
client.resend_verification(email=email, tenant_id=tenant_id)  # anonymous caller
client.resend_own_verification()  # signed-in caller
client.request_password_reset(email=email)
```

**There are two resends, and picking the wrong one is silent.** Use the second
whenever you have a session.

`resend_verification` takes an address from an *unauthenticated* caller, so it
returns normally whatever happens — unknown address, already verified, over the
daily limit. That constancy is the point: anything else is an oracle for which
addresses have accounts.

`resend_own_verification` is for a caller signed in to the account it is asking
about. It takes **no address at all** (the server reads it off your own record,
and a parameter would let a session mail an arbitrary one) and it says what
happened:

```python
try:
    client.resend_own_verification()  # minted and enqueued
except ConflictError:
    ...  # already verified, or not eligible
except NetworkError:
    ...  # 429 — daily limit
```

A profile page that called the *first* one reports success while doing nothing,
which is the bug this pair exists to separate. This SDK does not fall back from
the second to the first on either failure — that would turn both back into a
normal return with an extra round-trip. And returning means *enqueued*: delivery
is asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

A completed login also reports whether the account is an **organization-level**
principal — one whose record lives in its organization's reserved tenant, so its
global grants apply in every tenant of that organization:

```python
result = client.login(email, password)
if result.organization_level:
    # Acts on any tenant of its organization via client.acting_tenant(...)
    # (§5.2 rule 1, below) — no re-login: it already is a principal of
    # every tenant there.
    ...
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a
principal of exactly one tenant, and switching for one of those produces a
`403` — so a UI that offers the switch to everyone has turned a distinction
the server made into a failure the user discovers. `False` against a server
older than contract 1.31, which is the safe reading of absent.

#### Acting on another tenant (§5.2 rule 1)

`X-Axiam-Tenant` is what actually switches the tenant an organization-level
principal acts on — **not** `X-Tenant-ID` (§5 rule 2), which every request
sends unconditionally and which the server does not read as a switch:

```python
client = AxiamClient(base_url="https://iam.example.com", tenant_slug="organization")
client.login("root@example.com", password)  # organization_level: True

acme = client.acting_tenant(acme_tenant_id)  # a new handle; `client` is unchanged
acme.resources.list()  # X-Axiam-Tenant: <acme_tenant_id>
client.resources.list()  # no X-Axiam-Tenant -- acts on the org's own scope

own_scope = acme.clear_acting_tenant()  # a new handle, again -- `acme` itself is unchanged
```

`acting_tenant()`/`clear_acting_tenant()` always return a **new** handle rather
than mutating the one they were called on (§5.2 rule 1) — the return value must
be kept, exactly as `acme` itself had to be above. `acme.clear_acting_tenant()`
on its own, with the result discarded, builds and immediately drops a handle
that acts on the org's own scope; `acme` keeps sending `X-Axiam-Tenant` for
`acme_tenant_id` regardless.

- **Construction-time form**, `AxiamClient(acting_tenant=...)`, is for a client
  built to always act on a known tenant — a provisioning script, say. Nothing
  is checked at construction (there is no login yet to check against), so a
  malformed value is still refused as a non-UUID, but the organization-level /
  `reachable_tenant_ids` gate below does not apply until a login result is
  held.
- **`client.acting_tenant(tenant_id)`** returns a *new handle* sharing the
  session (cookie jar, refresh guard, decision memo) with `client` — `client`
  itself is unchanged, so two handles can act on two tenants at once over one
  session. Once this client holds a login result that reported the
  principal's reach, it refuses **client-side, with no wire call**
  (`AuthzError`), unless `organization_level` is `True`, and refuses a
  tenant outside `reachable_tenant_ids` when the login reported one (§5.2.3
  rule 4). **What "holds a login result" covers**: `login`, `verify_mfa`,
  `login_opaque` and `mfa_setup_confirm` all report the principal's reach —
  so does completing a forced WebAuthn *setup* — because their responses
  all carry the same user object, through the same internal handler. A
  client that has only completed a WebAuthn *authentication*, an SSO
  sign-in, or the mTLS device login — or that holds an injected token or a
  service account from client credentials — has nothing to gate on: the
  header is sent regardless, and the server's `403` is the answer. (This
  differs from the Rust reference, which treats OPAQUE and the setup flows
  the same as those: their responses carry no less of a user object here,
  so gating on it is tighter than gating on nothing.)
- It is **REST-only**: the gRPC interceptor reads no acting-tenant metadata
  and acts on the token's tenant regardless of what this says.
- It never changes `X-Tenant-ID`, and never changes a `{tenant_id}` path
  segment on a management call (§27.4 rule 3) — pass that id explicitly to
  address a tenant other than the client's own.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every
deployment — so signing in as an organization-level principal needs no new
surface, only the ordinary constructor:

```python
client = AxiamClient(
    base_url="https://iam.example.com",
    tenant_slug="organization",
    org_slug="globex",
)
client.login("root@example.com", password)
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the
`X-Tenant-ID` header of every request after the login, so the client needs one
either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can
carry one, so `tenant_slug: ""` resolves nothing — and on
`/auth/opaque/login/start` it fails on the workspace *before* the tenant's
OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here" never
arrives and this SDK has no fallback to take. Sign-in then fails even against a
tenant with OPAQUE disabled. Construction refuses a blank `tenant_slug`,
whitespace included, so one never reaches the wire.

`request_password_reset` returns normally **whether or not the address exists**,
and this SDK exposes no way to tell them apart. Any signal distinguishing them —
including one inferred from timing — turns the endpoint into the account
enumeration oracle its uniform response exists to prevent.

Setting the new password takes one extra call on any tenant that might have
OPAQUE enabled, because the client has to build a registration record and cannot
know the parameters before it has a token to ask with:

```python
context = client.password_reset_context(token=token)
client.confirm_password_reset(
    token=token,
    new_password=new_password,
    tenant_id=tenant_id,
    opaque=client.opaque_enrollment(new_password) if context.opaque else None,
)
```

The context discloses no identity, and a `404` covers unknown, expired and
already-consumed without distinguishing them.

Worked example: [`examples/account_lifecycle.py`](examples/account_lifecycle.py).

## Linking a sign-in provider (§38)

Attach a Google, GitHub or other provider identity to the account of the person who is **signed
in**. The browser leg is the application's: the SDK never opens the URL, follows a redirect, or
makes PKCE or a nonce.

```python
providers = client.list_my_provider_links()  # .links, .providers
started = client.start_provider_link(
    federation_config_id=provider.id,
    redirect_uri="https://app.example/link/callback",  # passed verbatim
    current_password=password,  # SecretStr or str; never logged
)
# Send the browser to started.authorize_url; keep started.state.
# At redirect_uri, with the state and code the provider returned -- on the SAME client:
result = client.complete_provider_link(state=state, code=code)
print(result.link.external_account)  # show the person what was linked
client.unlink_provider(link_id=result.link.id, current_password=password)
```

- **Console sign-in only.** A token minted for an OAuth2 client (§12, §14, §33, §37) is refused
  `403`, and the SDK does not try another credential. An app signed in with §37 cannot link a second
  provider; send the person to the AXIAM console.
- **One client, one cookie jar.** `start_provider_link` sets the browser-binding cookie into the
  client's jar and `complete_provider_link` is refused `401` without it.
- **No retry, no fallback.** Each call is issued once; `already_linked=True` is a success, and a
  `409` is never turned into an unlink and re-link. Errors: `400`/`429` `NetworkError`, `401`
  `AuthError`, `403`/`409` `AuthzError`, `404` `NotFoundError`.
- The administrator's invitation is `client.users.invite_provider_link(user_id, body)`. The native
  ID-token link (§38 row 3) is a MAY for this SDK and is not provided.

### Confirming with a provider (contract 1.75)

An account without a password confirms a change with a new sign-in at a provider that is already
linked. `list_my_provider_links()` says which applies: `step_up` is `password`, `provider` or
`unavailable`, and each link says `can_step_up` (`None` from an older server: unknown).

```python
started = client.start_provider_link_step_up(link_id=link.id, redirect_uri=callback)
# Browser to started.authorize_url; back on your callback, on the SAME client:
done = client.complete_provider_link_step_up(state=state, code=code)
proof = LinkProof.step_up_token(done.step_up_token)  # or LinkProof.password(password)
client.unlink_provider_with_proof(link_id=other.id, proof=proof)
client.start_provider_link_with_proof(
    federation_config_id=provider.id, redirect_uri=callback, proof=proof
)
```

A token is good for one change. The SDK never starts a step-up by itself after a `403`: read
`error` (`step_up_required`, `step_up_unavailable`), `reason_code` and `server_message` on the
`AuthzError`. Whether an account without a password can set one by 'forgot password' depends on
its providers. Show the server's message, or use `first_password`; do not add advice of your own.

What a person can do next depends on the `reason_code`: `sign_in_too_old`, sign out at the provider
and try again; `sign_in_time_missing` or `provider_cannot_prove_sign_in`, another linked provider
or a password (set with an administrator's help); `managed_by_provider`, only an administrator.
A step-up return may carry `error` instead of `code` (`another_identity`, `sign_in_time_missing`,
`sign_in_too_old`, `provider_error` or the provider's own): an open set. A refused completion uses
up its `state`, and a step-up start for an account that has a password is answered `400`.

**Managed accounts.** `list_my_provider_links().managed` is `True` when a provider manages the
account: it changes none of its links itself, and the server says so with `403`
`managed_by_provider`. Show the server's message and offer no other way. The SDK refuses nothing
locally: an administrator's invitation still works.

### A sign-in refused because the account exists (contract 1.75, §38.3)

```python
try:
    client.sso_complete(state=state, code=code)
except AuthzError as err:
    if err.link_offer is None:
        raise
    offer = client.get_provider_link_offer(offer=err.link_offer)
    # Show offer.provider_name, offer.external_name AND offer.external_account, and ask.
    # Yes: an ordinary sign-in as offer.email on the same client, MFA included.
    result = client.login(offer.email, password)
    if result.mfa_required:
        client.verify_mfa(result.mfa_token, totp_code)
    client.accept_provider_link_offer(offer=err.link_offer)
    # No: client.decline_provider_link_offer(offer=err.link_offer)
```

- Use **one client** throughout: the offer is bound to its cookie jar. `logout()` empties the jar
  and with it the offer. After a `409` with `reason_code` `signed_in_to_another_account`, sign in
  with the other account on the same client without logging out.
- A `403` asks for a proof: pass `proof=`. A `401` with `reason_code` `link_offer_invalid` means
  the offer is gone; a `401` without it is about the password or token.
- An offer does not mean that the account has a password.
- The SDK signs nobody in and neither accepts nor declines by itself.
- If the provider returns the browser to your own callback page, read `axiam_link_offer` beside
  `error=account_exists`, and only after comparing `state`.

### A second factor for a change (contract 1.77)

An account with an authenticator app, a passkey or a security key proves it for every change of its
sign-in factors and provider links. Without the proof the call raises `SecondFactorRequired` (a
sub-type of `AuthzError`); the client stays signed in and nothing was spent. Ask the person, then
repeat the call with the proof **and** the first proof (password, or `step_up_token`):

```python
try:
    client.users.reset_mfa(my_user_id, password)
except SecondFactorRequired:
    client.users.reset_mfa(my_user_id, password, factor_proof=SecondFactorProof.totp(code))
```

For a passkey, run the §24.6 ceremony on `client.webauthn_step_up_start()` and pass
`SecondFactorProof.webauthn(state_token=challenge.state_token, response=answer)`.

An application that serves its own callback page at the address naming the provider passes
`callback_config_id=` (that id) and, when the return carried it, `iss=` to `sso_complete`,
`sso_complete_oauth2` or the link completions.

An account signed in through a directory keeps its password there: it sends `current_password`
like any other, and the server checks it at the directory.

## Pushed authorization requests (§26)

PAR (RFC 9126) moves the authorization request off the browser: the client POSTs
`scope`, `redirect_uri`, `state` and the PKCE challenge straight to AXIAM over an
authenticated back channel and puts an opaque `request_uri` in the redirect, so
what travels through the user agent is a random string that cannot be edited into
meaning something else.

Required for a FAPI 2.0 client — `profile: "fapi2"` refuses a registration that
does not set `require_par`.

```python
configuration = client.oidc_discover()
request = client.oidc_begin(configuration=configuration, redirect_uri=uri, scope="openid profile")

pushed = client.oidc_par(
    request=request,
    redirect_uri=uri,
    scope="openid profile",
    configuration=configuration,
    tenant_id=tenant_id,
)
redirect(pushed.authorization_url)

# …on the callback, unchanged by PAR:
tokens = client.oidc_exchange(
    code=code,
    redirect_uri=uri,
    nonce=pushed.nonce,
    code_verifier=pushed.code_verifier,
    tenant_id=tenant_id,
)
```

`oidc_begin` still does the computing — there is no second generator for `state`,
`nonce` and PKCE — and `pushed.code_verifier` is the one it produced, so there is
exactly one value to keep.

Three things that are easy to get wrong:

1. **The endpoint answers `201`, not `200`.** RFC 9126 §2.2 specifies Created, and
   a success predicate written `== 200` treats every successful push as a failure.
2. **The authorization URL carries exactly `client_id` and `request_uri`.** The
   server *refuses* a request mixing a `request_uri` with inline authorization
   parameters rather than merging them, and re-adding them "for compatibility"
   restores the parameter-confusion attack the refusal prevents.
3. **`request_uri` is single-use and short-lived.** There is nothing to retry with
   it; the safe recovery is a fresh push. `oidc_par` is correspondingly never
   retried on a `5xx` or a transport failure — it is a POST that creates state.

### Binding the code to a DPoP key — `dpop_jkt` (contract 1.42, RFC 9449 §10.1)

`oidc_par` takes an optional `dpop_jkt`: the RFC 7638 SHA-256 thumbprint of the
public key the eventual token request will prove possession of. Pushing it binds
the authorization code to that key before the browser ever sees a redirect, so
whoever intercepts the code cannot exchange it.

```python
from axiam_sdk._dpop import jwk_thumbprint_s256

pushed = client.oidc_par(
    request=request,
    redirect_uri=uri,
    scope="openid profile",
    dpop_jkt=jwk_thumbprint_s256(my_public_jwk),
    configuration=configuration,
    tenant_id=tenant_id,
)
```

It is caller-supplied rather than derived because this SDK holds no DPoP key of
its own: per CONTRACT.md §21.9 it **verifies** proofs (`verify_dpop_proof`,
`InMemoryJtiStore`) and does not mint them. Omit it and the parameter is left
out of the form entirely — an empty `dpop_jkt` is a thumbprint that matches no
key, which would bind the code to a key nobody holds.

There is deliberately **no** way to push a `request_uri`. RFC 9126 §2.1 makes it
the one authorization parameter a client MUST NOT push; AXIAM models it so it
can refuse it, and a client able to send one is a client able to chain one
pushed request into another.

Worked example: [`examples/par_login.py`](examples/par_login.py).

### Choosing the provider — `idp_hint` (contract 1.65, §12.1 / §26.2 rule 8)

`oidc_begin(..., idp_hint="corp-okta")` adds the ninth query parameter,
`axiam_idp_hint`, and sends the browser straight to that provider instead of the
chooser. The value is a provider UUID, a `provider_slug` or a branded kind name
(`google`, `github`, `facebook`, `apple`, `microsoft`). It is checked for emptiness
and length (256 bytes) only — `ValueError` otherwise, with no URL built — and is
never trimmed, case-folded or looked up: a hint the server cannot resolve is
ignored, exactly as if absent. It is emitted once (an `axiam_idp_hint` in
`extra_params` is dropped when `idp_hint` is set) and there is no `kc_idp_hint`.

Under PAR the hint belongs to the **push**: `oidc_par(..., idp_hint="corp-okta")`
carries it in the pushed body, and the redirect built from the `request_uri` stays
exactly `client_id` + `request_uri`.

```python
request = client.oidc_begin(configuration=cfg, redirect_uri=uri, idp_hint="google")
pushed = client.oidc_par(request=request, redirect_uri=uri, idp_hint="google")
```

## Device authorization grant (§14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a
headless commissioning tool. `device_authorize`, `device_poll` and the composed
`device_login`, on both `AxiamClient` and `AsyncAxiamClient`.

```python
def show(auth: DeviceAuthorization) -> None:
    # Called BEFORE the first poll. Display it however the device can —
    # screen, QR code, e-ink panel. The SDK never prints it for you.
    print(f"visit {auth.verification_uri} and enter {auth.user_code}")


tokens = client.device_login(show, scope="openid profile")
```

The polling rules are where implementations go wrong, so they are worth
stating:

- **`slow_down` raises the interval permanently.** An SDK that backs off for
  one round and returns to the original interval will be told to slow down
  again, forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no,
  versus nobody answered — the only information the device can act on.
- **Polling stops at `expires_in`**, even if the server has not yet said
  `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant
  the user has already approved.

`device_code` is a `SecretStr`; `user_code` deliberately is not — it exists to
be read aloud, and wrapping it would defeat the one thing it is for.

**Client authentication (contract 1.62, §14.1).** Both endpoints authenticate the
client the way it is registered. A **public** client — the usual device, which cannot
keep a secret — is built without a secret: `device_authorize` and every poll send
`client_id` and no credential, and the SDK never refuses to call either for want of one.
A client built with a `client_secret` sends it at `device_authorize` **and** at every
poll, in the form body (`client_secret`) — also when it is registered
`client_secret_basic`: this SDK never sends `Authorization: Basic` to an `/oauth2/*`
route (§12.1 rule 3). A client built with a §6.1 client certificate presents it on both
requests. The poll sends `client_id` every time. A `401` `{"error": "invalid_client"}` —
an unknown client, a failed or missing credential, a credential sent by a public client,
a client that no longer holds the grant — is an `OAuthProtocolError` with
`error == "invalid_client"`: terminal, sent once, never refreshed. A deployment upgraded
to 1.1.0 finds a confidential client that sends no credential refused at its devices'
next request.
This SDK has no `private_key_jwt` client assertion and generates no DPoP proofs
(§21.7.3: it verifies them), so it cannot drive a device client registered for either;
it surfaces the server's `invalid_client` as above.

**A `429` on a poll is waited out (contract 1.64, §14.2 rule 9).** Any `429` at
`/oauth2/token` -- the status decides, not the body -- is never terminal for `device_login`: the loop waits the `Retry-After`
as a minimum (capped at the `expires_in` deadline), counts it as one interval, does **not**
raise the interval for it, and polls again. A single `device_poll` call still raises the
`OAuthProtocolError` (`error == "rate_limit_exceeded"`, `retry_after_ms` set when the
header was sent), so a hand-rolled loop decides for itself. A `5xx` is a `NetworkError`
whatever its body (rule 6), and is **retried under §16 inside the poll**: a `device_poll`
that meets a `5xx` or a transport failure makes up to three requests in all (the
`Retry-After` of a `5xx` is a floor on each wait), never retries a `429`, and makes one
request with `retry_enabled=False`. `device_login` bounds all of it by the `expires_in`
deadline, measured on a clock from `device_authorize`'s return (rule 4): a retry whose wait
would reach it is not sent and the loop raises `expired_token`. The same bound holds for the
retries inside `ciba_await`'s polls (§34.2 P10). A bare `device_poll` has no deadline.

The async `device_login` **awaits** an async callback before polling, so a
device that needs to await a paint still satisfies §14.3 rule 2.

Per §14.3 rule 4, `device_login` **returns** the token set rather than adopting
it, matching this SDK's `login_client_credentials` posture. See
[`examples/device_login.py`](./examples/device_login.py).

## Token exchange (§15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one
before calling the next service.

```python
from axiam_sdk import ACCESS_TOKEN_TYPE

exchanged = client.token_exchange(
    subject_token=user_token,
    subject_token_type=ACCESS_TOKEN_TYPE,  # required (§15.1), no default
    scopes=["orders:read"],
    audience="orders-service",
)
```

Most of what this method does is refuse to be helpful, and each refusal is
deliberate:

- **No default `actor_token`.** Omitting it asks for *impersonation*; the SDK
  will not quietly substitute the client's own session token and turn that into
  a delegation.
- **An `actor_token` is the same client's `client_credentials` token** (§15.2
  rule 9). The server answers an actor token that was not issued to the
  exchanging client with `400 invalid_request` (`actor_token was not issued to
  the exchanging client`); the SDK surfaces that unchanged, sends one request
  and does not substitute a token of its own. Obtain it from the grant of the
  client that is exchanging:

  ```python
  actor = client.login_client_credentials()
  exchanged = client.token_exchange(
      subject_token=user_token,
      subject_token_type=ACCESS_TOKEN_TYPE,
      actor_token=actor.access_token,  # this client's own token, never another's
  )
  ```
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than
  silently narrowing precisely so the caller finds out here.
- **`client_ip` is your statement, not evidence** (§15.2 rule 11). It is the end user's address as
  your backend saw it, one IPv4 or IPv6 address with no port and no list; leave it `None` to send
  nothing. The server records it as `client_ip_unverified` and decides nothing from it. The SDK
  sends it as given, never fills it from a request header and does not log it. A server older than
  AXIAM 1.8.0 ignores it.
- **No refresh token, ever** — `ExchangedToken` has no such field, so there is
  nothing to synthesise. Re-run the exchange.
- **No adoption.** The issued token is handed onward in one call; adopting it
  would silently re-privilege every later call this client makes. A MUST NOT,
  where `login_client_credentials` adoption is a MAY.

See [`examples/token_exchange.py`](./examples/token_exchange.py).

### External-IdP subject tokens (§15.7)

The same method exchanges a token minted by a **trusted external IdP** — a
partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what the
resolved AXIAM user may actually do. There is no separate operation:

```python
from axiam_sdk._oidc import JWT_TOKEN_TYPE

exchanged = client.token_exchange(
    subject_token=partner_token,
    subject_token_type=JWT_TOKEN_TYPE,  # named, never guessed
    scopes=["read:orders"],
    audience="https://orders.internal",
)
```

- **`subject_token_type` is yours to state, and is required** (§15.1). The SDK
  never decodes the subject token to pick it, and never overrides what you
  named. There is no default — omitting it raises `TypeError` before any wire
  call, because a default would be the SDK choosing for you.
- **No actor token.** Delegation across a trust boundary is unsupported in v1;
  sending one is `invalid_request`, which the SDK will not work around by
  dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose description is
  `the subject token's issuer is not configured for token exchange` means *fix
  the AXIAM trust configuration*. Every other `invalid_grant` means *fix your
  token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the
  partner issuer; never strip it, and never read it as an authorization input.
  It also cannot be exchanged again — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

## Native sign-in with a provider ID token (§37)

A mobile or desktop app that uses Google, Apple or Facebook's *native* SDK ends up
holding an ID token the provider signed for that app. `login_with_provider_id_token`
presents it to AXIAM's token endpoint (grant
`urn:axiam:params:oauth:grant-type:provider-id-token`) and returns the ordinary
`OidcTokenSet`. It is **not** token exchange, and it works on `AxiamClient` and
`AsyncAxiamClient` under the same name.

```python
client = AxiamClient(
    base_url=..., tenant_slug=tenant_uuid, client_id="my-ios-app"
)  # public client: no secret

pair = client.native_nonce()  # local, no I/O
# 1. give the provider's native SDK pair.hashed as ITS nonce  (SHA-256(raw), lower-case hex)
# 2. it returns an ID token; pass the RAW nonce to AXIAM:
tokens = client.login_with_provider_id_token(
    "corp-google",  # the provider's UUID or provider_slug -- NOT the kind name
    provider_id_token,  # str or SecretStr
    pair.raw,  # SecretStr (or str); sent byte for byte
    scopes=["openid"],  # optional; none means no scopes and no ID token
)
```

What to know:

- `provider` is sent verbatim — a UUID or the operator's slug. A kind name such as
  `google` works only if the operator also chose it as the slug.
- `nonce` is the **raw** nonce; the SDK never hashes it, never reads the token's
  claim and never invents one. `native_nonce()` returns a `ProviderNonce` whose `raw`
  is a `SecretStr` and whose `hashed` is the plain hex string for the provider's SDK.
- No scope is added: pass `openid` if you want `id_claims`.
- Empty `provider`/`id_token`/`nonce` is a `ValueError`, and a client with no tenant
  UUID is an `AuthError`, both before any request.
- **Never retried**, by the SDK or by you with the same pair: the provider's token
  is single-use across the deployment. Every refusal of it is the one generic
  `OAuthProtocolError` `invalid_grant` — do not try to tell the causes apart; get a
  fresh provider token and a fresh nonce. `consent_required` has also spent the token.
  A transport failure after the request left is a `NetworkError` and is indeterminate.
- The provider ID token and the raw nonce are credentials: they are never logged,
  kept or put in an error. Hold the raw nonce only for the length of the attempt.
- The returned set is **returned, not adopted**, as for `login_client_credentials`
  and `device_login`.

## UMA 2.0 — Protection API and ticket grant (§20)

For the **resource-server** side of a User-Managed Access deployment: a service
that guards resources on someone else's behalf registers them, asks AXIAM what
a caller would need, and exchanges the resulting ticket for a Requesting Party
Token. All seven §20.1 operations are on both `AxiamClient` and
`AsyncAxiamClient`, under the same names.

### The Protection API

The five resource-set operations and `uma_request_ticket` carry a **PAT** — an
ordinary access token obtained through `login_client_credentials` with the
`uma_protection` scope, not a user token.

```python
from axiam_sdk import RequestedPermission, ResourceSet

# §20.2 rule 1 — a client-credentials token, not a user token: a minted ticket
# binds to the client_id that minted it, so a user token cannot stand in.
session = client.login_client_credentials(scope="uma_protection")
pat = session.access_token

resource = client.uma_register_resource(
    pat,
    ResourceSet(
        name="invoice-2026-04",
        type="urn:acme:invoice",
        resource_scopes=["read", "approve"],
    ),
)

client.uma_read_resource(pat, resource.id)
client.uma_update_resource(pat, resource.id, resource)
client.uma_list_resources(pat)  # -> list[str] of ids
client.uma_delete_resource(pat, resource.id)
```

### The ticket dance

```python
ticket = client.uma_request_ticket(
    pat,
    [
        RequestedPermission(resource_id=resource.id, resource_scopes=["read"]),
    ],
)

rpt = client.uma_exchange_ticket(ticket=ticket, claim_token=subject_token)
```

`claim_token` is a **required keyword argument**, though UMA 2.0 §3.3.1 marks
it optional. AXIAM implements neither incremental authorization nor
claims-gathering, so it is the only channel that names a requesting party —
and defaulting it to the resource server's own PAT would mint an RPT for the
resource server instead of for the user.

### Three things worth knowing

**`uma_exchange_ticket` never retries, and that is not an oversight.** It is
outside the §16 retry policy entirely — not on `5xx`, not on timeout, not on
any transport failure. A permission ticket is consumed *before* the request is
evaluated, so a failed exchange has already spent it; a retry cannot succeed,
and under concurrency it is exactly the double redemption to avoid. On failure,
request a **new** ticket. This is the one refusal in the contract that is not
re-sendable after fixing something.

**An undeclared scope is a `400`, not a denial.** `uma_request_ticket`
validates scope names against each resource's declared set, and this SDK
surfaces the distinction the server draws rather than flattening it — "you
asked for something that does not exist" and "you may not have it" are
different answers to different questions.

**Partial grants are refused whole.** If a ticket names three pairs and the
requesting party may have two, the answer is `access_denied` for the ticket,
and this SDK does not auto-narrow and re-ask. Whether two of three is useful
is a decision for the calling application, which knows what it is for.

### Emitting the challenge (§20.3)

`UmaChallenger` turns a denial from the §11 guards into a
`WWW-Authenticate: UMA` header carrying a fresh ticket for the pairs the caller
lacked, so a UMA-aware client learns where to obtain authority instead of only
being told no. Pass it as `uma_challenge=` to FastAPI's `require_access` or
Django's `@require_access`. Clients parse the header with `uma_parse_challenge`.

Worked examples: [`examples/uma_resource_server.py`](./examples/uma_resource_server.py)
and [`examples/uma_client.py`](./examples/uma_client.py) — the emit and consume
halves.

## Logout — RP-initiated and back-channel (§12.7)

`logout_url` builds the redirect; `verify_logout_token` validates a token the
OP **pushed** to your back-channel endpoint.

```python
url = client.logout_url(id_token=stored_id_token)

# …and at your registered backchannel_logout_uri:
verified = client.verify_logout_token(logout_token)
if verified.sid is not None:
    end_session(verified.sid)  # that session ONLY
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks
the person "Do you want to sign out?". They may stay signed in, so your
`post_logout_redirect_uri` is not certain to be called.

The verifier is where the security weight sits — the input arrives unsolicited
and instructs you to terminate a session. It checks the signature (same JWKS
path, same `kid`-required discipline as §12.4), `iss`, `aud`, that `events`
carries the back-channel-logout key (**the only thing separating a logout token
from an ID token**), that `nonce` is *absent* (its presence is how an ID token
gets replayed as one), that something is named, and freshness.

It returns `sid`/`sub`/`jti` rather than a bare `bool`: you have to know
*which* session to end. **Dedup on `jti` yourself** — delivery is at-least-once,
so a valid token legitimately arrives twice; the SDK has no durable store and
an in-memory guard would silently drop a real second logout after a restart.

See [`examples/logout.py`](./examples/logout.py).

## Management API (§27)

218 administrative operations across 30 namespaces, reached as
`client.<namespace>.<operation>` on both clients. Acquiring a handle performs no
I/O, so there is nothing to cache and nothing to close:

```python
from pydantic import SecretStr

from axiam_sdk import AxiamClient
from axiam_sdk.management import PageRequest, models

with AxiamClient(base_url="https://axiam.example", tenant_slug="acme") as client:
    client.login("admin@example.test", password)

    page = client.users.list(PageRequest(limit=50))
    print(page.total)  # the whole set, not this page
    everyone = client.users.list_all()  # walks to exhaustion
    found = client.users.list(PageRequest(limit=50, search="ada"))

    user = client.users.create(
        models.CreateUserRequest(
            username="alice", email="alice@example.test", password=SecretStr(pw)
        )
    )
    client.users.update(user.id, models.UpdateUserRequest(email="new@example.test"))
```

The same surface exists on `AsyncAxiamClient` with `await`.

### What the surface guarantees

| Rule | What it means here |
|------|--------------------|
| §27.2 | Namespaced, not flat. Nineteen namespaces have a `list` and nineteen a `get`; flattening 218 operations onto the client would bury the eight §1 methods most callers want. |
| §27.4 rule 1 | No session, no wire call — `login()` first, or an `AuthError` before anything is sent. |
| §27.4 rule 3 | `{org_id}` and `{tenant_id}` default from the client. `.in_org(...)` / `.for_tenant(...)` override them and return a *new* handle. |
| §27.4 rule 4 | `Page.total` is the whole set. `list_all()` walks it, and stops on an empty page even if `total` disagrees. Bare-array reads such as `scopes.list` are lists, not pages. `PageRequest.search` filters **server-side**, before `offset`/`limit`, and `list_all()` carries the term across the whole walk. |
| §27.11 | `Tenant.kind`, `MtlsTrustAnchorResponse.trusted_anchors` and `Certificate.bound_service_account_id` are optional, and each `None` means something specific — see below. Generated enums are open: an unrecognised value validates rather than failing the response. |
| §27.4 rule 5 | A sparse update body sends **only** the fields you set. A replacement body (`SetOrgSettings`, `SetMtlsTrustAnchor`, ...) will not construct half-filled. |
| §27.4 rule 7 | 404 → `NotFoundError` (an `AuthzError`), 409 → `ConflictError`, 400/422 → `ValidationError` with per-field detail (a `NetworkError`). |
| §27.4 rule 8 | Only `GET` is retried. No write is replayed, including the ones that look idempotent. |
| §27.5 | One-time secrets come back as `SecretStr` — redacted from every `repr`, log line and JSON rendering. `.get_secret_value()` is the only way out. |

**`search` is on the page request, and the server does the filtering.**

```python
page = client.users.list(PageRequest(limit=50, search="ada"))
found = client.users.list_all(PageRequest(limit=200, search="ada"))
```

It is matched case-insensitively against the identifying fields of whatever is
being listed — a name or username, plus the record id, so a UUID out of a log
line pastes in as-is. Three consequences worth knowing:

- **`total` counts matches, not rows**, because the filter is applied before
  `offset`/`limit`. That is what lets a pager built on it show a page count
  belonging to the result set it is paging. Filtering the page in Python after
  the fetch gives you neither.
- **`list_all()` carries the term across the whole walk**, so it returns the
  matches and not the matches followed by the unfiltered tail.
- **A blank term is no term.** `search=""` and `search="   "` send no `search`
  parameter at all, so a box that fires on every keystroke does not ask a
  different question once it has been cleared. The server also caps the term's
  length; this SDK does not copy that cap, because a client-side truncation the
  server would not have made is a silently different query.

**Three model fields arrived with contract 1.31 (§27.11), and each `None` means
something specific.** `Tenant.kind` is `None` on a row written before
organization scope existed — read it as `standard`.
`MtlsTrustAnchorResponse.trusted_anchors` is `None` when nothing was reloaded,
which is *not* zero: "the listener trusts no CAs" and "there was no listener to
ask" are different states, and only one is a problem.
`restart_required` can be `true` beside a number (another listener could not be reloaded), so do
not derive one from the other; `message` explains.
`Certificate.bound_service_account_id` is resolved by `certificates.list()` and
`None` on `get`; the SDK does not issue a second request to fill it in.

**Generated enums are open.** Each is `Literal[...] | str`, so a value this
SDK's copy of the spec does not list validates instead of raising. A bare
`Literal` is checked strictly by pydantic, which would turn the next `kind` or
`status` the server adds into a validation error on the *whole* response —
taking down every record on the page over one field of one of them.

Every `{..._id}` on this surface is a UUID, and a non-UUID argument is refused
locally rather than sent to produce a 404 that reads as "no such object".

### Declarative management (§27.6 / §27.7)

Describe the shape a tenant should have, then reconcile it. `plan` reads only;
`apply` stops at the first failure and reports every step, including the ones it
did not attempt — these are independent HTTP endpoints and nothing spans them,
so there is deliberately no `rollback`.

```python
from axiam_sdk.management.manifest import (
    GrantSpec,
    PermissionSpec,
    ResourceSpec,
    RoleSpec,
    ScopeSpec,
    define_manifest,
)

shape = define_manifest(
    resources=[
        ResourceSpec(
            key="docs",
            name="documents",
            resource_type="collection",
            scopes=(ScopeSpec(key="draft", name="draft", description="Unpublished"),),
        )
    ],
    permissions=[PermissionSpec(key="read", action="document:read", description="Read")],
    roles=[
        RoleSpec(
            key="editor",
            name="Editor",
            description="Edits",
            grants=(GrantSpec(permission="read", scopes=("draft",)),),
        )
    ],
)

plan = client.manifest.plan(shape)
if not plan.is_converged():
    report = client.manifest.apply(shape)
```

`define_manifest` validates at the point of declaration, so a dangling key, a
duplicate, or a cycle in the resource parents fails where the manifest is
*written* rather than on the first plan against a live tenant. The decorator form
(`@axiam_resource`, `@axiam_role`, `@axiam_grant`, `@axiam_service_account`, ...
assembled by `collect_manifest`) lowers to exactly the same value.

Certificates, CA certificates, PGP keys and SCIM tokens are deliberately absent
from the manifest: they mint one-time secrets, and "ensure a certificate exists"
either re-mints one on every run or silently accepts drift. `webhooks` stays
named by CONTRACT.md §27.6 but unspecified in contract 1.51 — this SDK declines
it; no consumer has asked for it.

#### `resources[].metadata`, resource-scoped bindings, and `service_accounts` (§27.6.1, contract 1.51)

```python
from axiam_sdk.management.manifest import (
    GroupSpec,
    ManagementManifest,
    ResourceSpec,
    RoleSpec,
    ScopedRoleBinding,
    ServiceAccountSpec,
)

shape = ManagementManifest(
    resources=[
        ResourceSpec(
            key="docs",
            name="documents",
            resource_type="collection",
            metadata={"owner": "platform-team"},  # sent on Create; on Update only when it drifts
        ),
    ],
    roles=[
        RoleSpec(key="editor", name="Editor", description="Edits documents"),
        RoleSpec(key="reviewer", name="Reviewer", description="Reviews documents"),
    ],
    groups=[
        GroupSpec(
            key="staff",
            name="Staff",
            description="Everyone",
            roles=(
                "editor",  # the plain shape -- tenant-wide, no inheritance question
                # One role may sit on several scopes. These two are ALL of "reviewer":
                ScopedRoleBinding(role="reviewer", resource="docs", inherit=False),
                ScopedRoleBinding(role="reviewer", resource="archive"),
            ),
        ),
    ],
    service_accounts=[
        ServiceAccountSpec(key="ci", name="ci-bot", description="CI pipeline", roles=("editor",)),
    ],
)

report = client.manifest.apply(shape)
secret = report.client_secret("ci")  # only set on THIS spec's Create outcome
if secret is not None:
    store_for_the_ci_pipeline(secret.get_secret_value())  # returned once -- the only time
```

- **`metadata` drift is JSON equality of the whole object**, never a
  key-by-key merge — an `Update` carries the whole stated object, and a
  `ResourceSpec` that never mentions `metadata` is silent about it, never a
  request to clear it.
- **A `RoleBinding`** (`GroupSpec.roles`, `UserSpec.roles`,
  `ServiceAccountSpec.roles`) **is a role key or a `ScopedRoleBinding`.**
- **One role on several scopes.** A binding is keyed on `(subject, role, resource)`, so one role
  may be bound to one subject at several resources and tenant-wide besides; the same scope twice
  is rejected before any request. For a subject and role the manifest names, the listed scopes are
  the **complete list**: `apply` removes a direct assignment of that role on any other scope, one
  made by hand included, so run `plan` first and read the `remove` entries. A role the subject's
  `roles` does not name is left alone. Moving a role is a `create` and a `remove`, the assign
  first: if it is refused nothing changed, and if the unassign fails both assignments remain and
  re-running removes the old one. A new scope carries the `tenant_scope` the subject's other
  assignments of the role share; when they differ, `plan` fails and that one assignment is made
  with `roles.assign_to_*`. A subject that does not hold the role yet gets no `tenant_scope`,
  which in an organization's scope reaches every tenant of it. **Several scopes, and moving a
  role, need AXIAM 1.8.0 or later**: an older one answers `409` to the new
  assignment, and nothing is unassigned. A `404` on an unassign means the assignment is already
  gone only when it is AXIAM's own (`error` is `not_found`): `apply` then counts it as removed.
  Any other `404`, a gateway's for example, fails the step. A direct `roles.unassign_from_*` call
  still raises `NotFoundError`.
  **A role the manifest declares `RoleSpec(is_global=True, ...)` also refuses
  a `ScopedRoleBinding(..., inherit=False)`** client-side, before any request:
  the server answers `400` to a non-inheriting binding of a global role, so
  this SDK checks it up front rather than failing mid-`apply`. Changing
  `inherit` on one scope is an unassign then an assign; if the assign fails, the
  previous binding is re-assigned and the step's outcome names both, as
  data, not only a message: `StepOutcome.restore_succeeded` (`True`/`False`,
  `None` for every other step) and `StepOutcome.restore_error` (the restore
  attempt's own error, set only when `restore_succeeded` is `False`).
  If the process ends between the two calls, the subject holds neither until the next `apply`; losing a role that carries a `deny` grant widens access meanwhile.
  `inherit` reaches the wire only as `False`; a *stated* `inherit=True` is
  accepted and planned exactly like an omitted one, and is never sent
  either.
- **A role's grants have drift** (contract 1.77, §27.6.1 item 5). A stated `effect` or scope list
  that differs from the held grant is one `update` of `role-grant`, applied as **revoke, then
  grant**; between the two calls the role holds neither. A refused revoke leaves the old grant in
  place. If the grant then fails, the step says so as data (`StepOutcome.holds_neither`), `apply`
  stops, and the next run plans a `create`. **Losing a `deny` widens access** until it is granted
  again. An omitted `effect` or `scopes` keeps the held value. `GrantSpec.scopes` cannot tell an
  empty list from an omitted one, so an empty list is treated as omitted: to widen a narrowed grant
  to the whole resource, revoke it (`roles.revoke_permission`) and apply again.
- **`network`** (contract 1.62, §27.6.2) is reconciled as the last section — policy, then
  segments, then profiles — by natural key (segment: site + kind + name, with the wire
  spelling `access` or `quarantine`; profile: its segment; policy: a singleton). `plan`
  judges every stated member on the value as the read returns it, so a stated
  `session_timeout_secs` above the tenant cap is an `Update` that `apply` sends once and the
  server refuses with `403`; `filter_ids` compares as a set. See
  [Contract 1.62](#contract-162--the-110-release-346) for the whole list.

  ```python
  from axiam_sdk.management.manifest import (
      ManagementManifest,
      NetworkPolicySpec,
      NetworkProfileSpec,
      NetworkSegmentSpec,
      NetworkSpec,
  )

  site = ManagementManifest(
      network=NetworkSpec(
          policy=NetworkPolicySpec(session_timeout_max_secs=7200),
          segments=(
              NetworkSegmentSpec(
                  key="staff",
                  site="default",
                  kind="access",
                  name="staff",
                  vlan_id=20,
                  rank=1,
                  filter_ids=("staff-in",),
              ),
          ),
          profiles=(
              NetworkProfileSpec(segment="staff", session_timeout_secs=3600, filter_id="staff-in"),
          ),
      )
  )
  report = client.manifest.apply(site)  # human caller: a service-account token meets 401
  if (failure := report.failure()) is not None:
      print(failure.reason_code, failure.message)  # branch on reason_code, never on the message
  ```
- **`service_accounts` is reconciled by `name`**, which the server does not
  enforce uniqueness on: `plan()` fails, before any write, when a stated
  name matches more than one existing account. A `Create`'s one-time
  `client_secret` is on `ApplyReport.client_secret(key)` — set even when a
  *later* step of the same `apply` fails — and `apply` never rotates one to
  reconcile: a second `apply` against an unchanged tenant is `NoChange`.

### Regenerating the surface

```bash
python scripts/gen_management.py           # rewrite the generated files
python scripts/gen_management.py --check    # what CI runs; fails on drift
```

The generator reads `management-registry.json` and `openapi.json` — both
vendored from `ilpanich/axiam` — and formats its output with `ruff format`, the
same tool the lint job checks with. Do not edit anything under
`src/axiam_sdk/management/ops/`, `src/axiam_sdk/management/models.py` or
`tests/test_management_surface_generated.py` by hand.

## Webhook signature verification (§13)

AXIAM signs every webhook delivery:

```
X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
```

`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the
server signs with the new and the previous secret until the grace window ends, so a version may
occur twice. `verify_webhook` compares in constant time, with a two-sided freshness window
(default 300s).

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `require_v2`: without it, somebody who captured a delivery can strip the new signature and
replay the body for up to five minutes under another delivery id.

```python
from axiam_sdk.webhook import WebhookVerifyError, verify_webhook


# Flask: request.get_data() is the RAW bytes off the wire. Do NOT verify
# against request.get_json() re-dumped — re-serializing changes key order/
# whitespace and breaks the MAC (CONTRACT.md §13.3 rule 1).
@app.post("/webhooks/axiam")
def axiam_webhook():
    try:
        event = verify_webhook(
            secret=WEBHOOK_SECRET,  # a pydantic.SecretStr or plain str
            signature_header=request.headers["X-Axiam-Signature"],
            body=request.get_data(),  # raw bytes, NOT re-serialized JSON
            delivery_id=request.headers.get("X-Axiam-Delivery"),
            event_type=request.headers.get("X-Axiam-Event"),
            require_v2=True,  # AXIAM 1.8.0 or later
        )
    except WebhookVerifyError:
        return "invalid signature", 400

    if event.signature_version != "v2":
        handle(event)  # no safe deduplication key
        return "", 200

    key = ("orders-webhook", event.delivery_id)
    # Claim the key atomically: set-if-absent with a short lease
    # (Redis: SET key running NX EX 30). A separate "seen?" check lets two
    # copies that arrive together both do the work.
    if not seen.set_if_absent(key, "running", ttl_seconds=30):
        if seen.get(key) == "done":
            return "", 200  # the work is done; do not repeat it
        return "in progress", 503  # the server tries again
    try:
        handle(event)
    except Exception:
        seen.delete(key)  # release, so that the retry can do the work
        raise
    seen.set(key, "done", ttl_seconds=24 * 3600)  # only after the work succeeded
    return "", 200
```

FastAPI is the same shape with `await request.body()` in place of
`request.get_data()` — both give you the exact raw bytes the server signed;
`await request.json()` does not, for the same re-serialization reason.

**Deduplication.** The SDK ships no store. The key is the webhook plus `delivery_id`, only from a
result verified with `v2`. A key that is **done** is answered `2xx` without doing the work again.
One that is **in progress** is answered `503`, so the server tries again. A **new** one is claimed
atomically with a short lease, then the work is done, then the key is marked done and kept at least
as long as the webhook retries and never under 24 hours; release it when the work fails. A `2xx`
for a delivery still in progress loses the event if that work fails. The server retries at most
`retry_policy.max_retries` times (5 by default, possibly 0), so the lease must be shorter than the
retry time that remains. Never key on the signature, `t` or the body. With a `v1` result there is
no safe key. Give each webhook its own secret.

**Event type after `v1`.** AXIAM's user-event bodies have no `event` member, so `event_type` is
`None` for them after a `v1` result. Do not read the `X-Axiam-Event` header instead: `v1` does not
sign it. Upgrade the server first.

The result also carries `event_type` (signed after `v2`; after `v1` the body's `event` member) and
`signature_version`. `verify_webhook` accepts a `tolerance` override (seconds, default 300) and a
`now` injection seam for tests. `WebhookVerifyError`'s message never includes the
expected/computed signature or the secret.

## gRPC stub generation (D-04)

`pip install`-ing this package does not require `buf`/`protoc` — the
generated gRPC stubs (`src/axiam_sdk/grpc/gen/`) are committed and shipped
in both the wheel and the sdist. Contributors regenerating them locally run:

```bash
bash scripts/gen_grpc.sh
```

CI regenerates the same way and fails the build on any drift
(`git diff --exit-code`) between the committed stubs and a fresh
regeneration from `proto/axiam/v1/`.

## TLS policy (§6)

`httpx` clients are constructed with `verify=True` hardcoded; the only
escape hatch is an explicit `custom_ca` parameter (a CA bundle file path, a CA
directory, inline PEM as `str` or `bytes`, or an `ssl.SSLContext` with `verify_mode=CERT_REQUIRED`,
`check_hostname=True` and `minimum_version=TLSv1_3`; any other value, such as an unverified context, is a
`ValueError`; a context cannot be combined with `client_cert`) — there is no boolean bypass anywhere in this SDK,
including the examples. CI enforces this with a dedicated grep gate.
The JWKS fetch behind local token verification honours `custom_ca` too
(`JwksVerifier(custom_ca=...)`; the Django middleware reads `AXIAM_CUSTOM_CA`).
Every TLS connection the SDK builds requires **TLS 1.3** (§6.3); see
[Contract 1.73](#contract-173--tls-13-minimum-63) for the details and the gRPC exception.

**`https` only (contract 1.77).** Every HTTP and gRPC address the SDK sends a request to must be
`https`; there is no option that accepts another `http` address. The one exception is loopback:
`localhost`, `127.0.0.0/8` and `[::1]`. A configured address is checked when the client, channel,
verifier, receiver or feed is built (`ValueError` naming the option); a discovered one before the
first request to it, so one refused endpoint fails only its own operations. A gRPC target may be
`host:port` (opened with TLS) or an `https://` URL.

**What a custom CA does to the system roots.** On REST, the JWKS and feed fetches and AMQP, it is
**added** to them. On the gRPC clients, `grpcio` takes one bundle, so there the given bundle is the
**only** trust. An `ssl.SSLContext` you pass is used exactly as built. A `httpx.Client` you pass to
`RevocationFeed(client=...)` carries its own TLS: you then answer for host name verification and
the TLS 1.3 floor.

### mTLS / client certificates (§6.1)

For IoT devices and service accounts that authenticate by **mutual TLS**, pass
a PEM client-certificate chain plus its PEM private key (each `str` or
`bytes`). The same identity is applied to both the REST and gRPC transports of
the client, and presenting it **never** relaxes server verification — strict
TLS (`§6`) stays fully on.

```python
from axiam_sdk import AxiamClient

with open("device-cert.pem", "rb") as f:
    client_cert = f.read()
with open("device-key.pem", "rb") as f:
    client_key = f.read()

client = AxiamClient(
    base_url="https://axiam.example.com",
    tenant_slug="acme",
    custom_ca="/etc/axiam/org-ca.pem",  # server trust (optional; system roots by default)
    client_cert=client_cert,  # PEM cert chain (str or bytes)
    client_key=client_key,  # PEM private key (str or bytes)
)
# AsyncAxiamClient(...) takes the identical client_cert=/client_key= parameters.
```

`client_cert` and `client_key` must be supplied together (only one is a
construction-time error), and a non-PEM value is rejected at construction. The
private key is secret material: it is loaded straight into the TLS stack and is
never logged, stored as a public attribute, or exposed via a getter (`§6.1`
rule 3 / `§7`). The gRPC authorization clients accept the same
`client_cert=`/`client_key=` parameters.

The key may be RSA, Ed25519 or — contract 1.71 — ECDSA P-384 or P-521, in PEM PKCS#8 as AXIAM
issues it. A gRPC channel cannot verify a **P-521 server** certificate; see
[Contract 1.71](#contract-171--ecdsa-p-384-and-p-521-keys-3415).

#### The mTLS device login (§6.1 rules 6–10, contract 1.51)

`authenticate_device()` is the operation the identity above is *for*:
`POST /api/v1/auth/device`, no body, no password, no cookie — the certificate
alone authenticates.

```python
device = AxiamClient(
    base_url="https://axiam.example.com",
    tenant_slug="acme",
    client_cert=client_cert,
    client_key=client_key,
)
token = device.authenticate_device()
print(f"expires in {token.expires_in}s")

device.can("telemetry:publish", f"device/{device_name}")  # adopted, like a login result
```

- **Reachable only on a client built with a certificate.** Without one, this
  raises `AuthError` before any wire call — going to the wire would only get
  a `401` the SDK already knows is coming.
- **Adopted as the credential**, replacing the cookie jar rather than living
  beside it: the server sets no cookie on this route and reads
  `axiam_access` before `Authorization`, so a cookie left from an earlier
  `login()` on the same client would otherwise silently win. Every request
  made after `authenticate_device()` carries `Authorization: Bearer <token>`
  plus an explicit empty `Cookie` header -- except a request to `/oauth2/*`, which
  never carries it (CONTRACT §6.1 rule 11, §12.1 rule 3, §14.6): those endpoints
  authenticate the client in the form body and read no `Authorization` header.
- **There is no refresh token** (D-6 of the dogfooding remediation plan). A
  later `401` on this credential is `AuthError`, with no refresh attempt —
  call `authenticate_device()` again, which costs one TLS handshake.
- **`logout()` discards a device token and sends nothing**: the token names no session at the
  server. The call succeeds.
- An application that holds a refresh token from CIBA or the device grant ends that grant with
  `revoke`; `logout()` does not.
- **Every refusal is a `401`** — unknown, untrusted, expired, revoked or
  unbound certificate, or a `Server`-type one — mapped to `AuthError` with
  the server's own message. A `429` (the route is rate-limited per client
  IP) is a `NetworkError`, not an authentication failure, and is not
  retried.
- The token is a service-account token (`aud: axiam:m2m`): it works with
  `check_access`/`batch_check` and the §27 management families a service
  account may use (§27.13 S-9) — not with `users`/`groups`/self-service
  routes.

Worked example:
[`examples/device_mtls_provisioning.py`](examples/device_mtls_provisioning.py)
(`run`).

#### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the
handshake, before it has seen a byte of HTTP, so "request one on
`/oauth2/token` but not on `/oauth2/authorize`" is not something a single
listener can do. A deployment that wants both runs two — and
`mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once the client above is built with `client_cert=`, every request it makes
presents that certificate, so the §12 helpers **prefer the alias** over the
top-level entry of the same name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidc_exchange`, `oidc_refresh`, `login_client_credentials`, `login_with_provider_id_token`, `device_poll`, `token_exchange` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `device_authorize` | `device_authorization_endpoint` |
| `oidc_par` | `pushed_authorization_request_endpoint` |
| `ciba_initiate` | `backchannel_authentication_endpoint` (contract 1.58) |

Three things this deliberately does **not** do:

- **An absent `mtls_endpoint_aliases` is not an error.** It means "this
  deployment terminates mutual TLS on the issuer's own host", so the
  conventional endpoints keep being used. A deployment running
  `client_auth = optional` on one listener serves both populations there and
  correctly publishes nothing. The same holds one level in: every field of
  `MtlsEndpointAliases` is optional, and an endpoint the object does not name
  falls back rather than failing the document.
- **No alias is ever synthesised.** Only the seven endpoints
  `MtlsEndpointAliases` models (CONTRACT.md §21.3.1) can be aliased — never
  `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`. The first two are front-channel and the third is public key
  material; sending a browser to an mTLS host raises a native
  certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4
  rule 3 still requires a token's `iss` to equal the document's `issuer` by
  exact string comparison, including for a token minted at an alias endpoint —
  the expected issuer is never derived from the host that was called.

A client built without `client_cert=` keeps using the top-level endpoints even
when the document publishes aliases: the alias exists for the handshake, and
there is no handshake to make.

##### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate raises `AuthError`
rather than reverting to the top-level endpoint. Falling back looks like the
safe answer and is the dangerous one: the caller asked to authenticate with a
certificate, the operator published something unusable, and sending the
certificate to the front-channel host authenticates nothing while appearing to
work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme
weaker than the top-level endpoint the alias replaces**. The second compares
like with like: an alias substitutes for exactly one endpoint, so `https` →
`http` is a downgrade, while `http` → `http` is a development deployment and is
accepted.

A client with no `client_cert=` never reads the member at all, not even to
validate it, so a deployment whose aliases are malformed cannot break the
clients that never use them.

## MCP resource-server helpers (§28)

The resource-server half of the Model Context Protocol authorization
handshake (RFC 9728 + RFC 6750). This is the **other side** of §12: AXIAM is
the authorization server and implements none of §28 — this section is for a
service *fronted by this SDK's own guard* (typically an MCP server) that
wants to publish an RFC 9728 protected-resource metadata document and emit an
RFC 6750 `WWW-Authenticate` challenge pointing at it, so an MCP client that
gets refused knows which authorization server to go discover.

Three operations, none of which perform network I/O (no retry, no
single-flight — they are pure local computation, like `oidc_begin` and
`uma_parse_challenge`), plus one guard option:

```python
from axiam_sdk import bearer_challenge, protected_resource_metadata

metadata = protected_resource_metadata(
    resource="https://mcp.example.com/mcp",
    authorization_servers=["https://axiam.example.com"],
    scopes_supported=["mcp:read", "mcp:tools"],
)
metadata.metadata_path  # '/.well-known/oauth-protected-resource/mcp'
metadata.metadata_url  # 'https://mcp.example.com/.well-known/oauth-protected-resource/mcp'

bearer_challenge(metadata.metadata_url, error="insufficient_scope", scope="mcp:tools")
# 'Bearer error="insufficient_scope", scope="mcp:tools", resource_metadata="https://.../mcp"'
```

**Validation refuses; it never repairs.** Every §28.2 rule — an absolute
`https` (or `http` on `127.0.0.1`/`[::1]`/`localhost`) `resource` with no
query and no fragment, at least one `authorization_servers` entry, scope
tokens restricted to RFC 6749's `NQCHAR`, `bearer_methods_supported` fixed to
`["header"]` — is checked at construction and raises `ValidationError`
(CONTRACT.md §2's taxonomy; §28 adds no new error type) rather than
normalising a bad value into a passing one.

### Turning it on: `resource_metadata_url`

Setting `resource_metadata_url` is what turns §28 on for a guard — with it
unset, every guard in this SDK behaves byte-for-byte as it did before §28
existed: no `WWW-Authenticate` header on any response, no status changed, no
body changed. It **requires** `expected_audience` to also be set (§10.1 row
6's existing option, under its existing name — §28 adds no second audience
option): a resource server that publishes "tokens for me carry this `aud`"
and does not check `aud` has published a claim it does not honour, and the
SDK refuses the configuration rather than merely discouraging it.

**FastAPI** — both settings live on `JwksVerifier`, the same object every
`require_*` factory already takes, so every guard built from one verifier
shares one §28 policy:

```python
from fastapi import Depends, FastAPI
from axiam_sdk import protected_resource_metadata
from axiam_sdk.fastapi import JwksVerifier, require_access, serve_protected_resource_metadata

metadata = protected_resource_metadata(
    resource="https://mcp.example.com/mcp",
    authorization_servers=["https://axiam.example.com"],
    scopes_supported=["mcp:read", "mcp:tools"],
)
verifier = JwksVerifier(
    base_url,
    expected_audience=metadata.document.resource,
    resource_metadata_url=metadata.metadata_url,
)

app = FastAPI()
serve_protected_resource_metadata(app, metadata, verifier)  # cross-checks the two above

require_tools = require_access(
    verifier, TENANT_ID, authz_client, "tools:call", resource_id="…", scope="mcp:tools"
)


@app.post("/mcp")
async def mcp(user=Depends(require_tools)): ...
```

Because this module is a **dependency-only** integration (D-09) with no
ASGI-middleware variant, `serve_protected_resource_metadata` registers a
route with no `Depends(...)` at all — it is unauthenticated by construction,
which is this port's answer to §28.3 rule 2's "exempt the metadata path from
the global guard": there is no global guard here to exempt it from.

**Django** — the same two settings live in `settings.py`, alongside the
ones `AxiamAuthMiddleware` already reads, and the middleware — which *does*
guard every request globally — exempts the derived metadata path itself:

```python
# settings.py
AXIAM_EXPECTED_AUDIENCE = "https://mcp.example.com/mcp"
AXIAM_RESOURCE_METADATA_URL = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

```python
# urls.py
from axiam_sdk import protected_resource_metadata
from axiam_sdk.django.mcp import serve_protected_resource_metadata

metadata = protected_resource_metadata(
    resource="https://mcp.example.com/mcp",
    authorization_servers=["https://axiam.example.com"],
    scopes_supported=["mcp:read", "mcp:tools"],
)

urlpatterns = [...]
serve_protected_resource_metadata(
    urlpatterns,
    metadata,
    expected_audience=settings.AXIAM_EXPECTED_AUDIENCE,
    resource_metadata_url=settings.AXIAM_RESOURCE_METADATA_URL,
)  # cross-checks the two settings above against `metadata`
```

Django's router is a plain `urlpatterns` list rather than an app/router
object to call `.get(path, handler)` on the way Express, Fastify and FastAPI
have — so `serve_protected_resource_metadata` takes that list as its `app`
and appends one entry to it, the closest structural analogue this framework
has. And because `urls.py` and `settings.py` are different modules, the
cross-check against `AxiamAuthMiddleware`'s own configuration is spelled out
as the two settings values rather than a shared verifier object — pass
`expected_audience=`/`resource_metadata_url=` to get it, or omit both to skip
it (exactly like omitting FastAPI's `verifier=` argument above).

### The challenge itself

Every 401 a §28-configured guard emits carries `WWW-Authenticate:
Bearer resource_metadata="…"` — no `error` parameter when the request carried
no credential at all (RFC 6750 §3's "no authentication information"), or
`error="invalid_token"` when one was presented and rejected. The challenge
never says *why*: expired, wrong tenant, wrong audience, bad signature, an
unsatisfiable `cnf`, a revoked `sid` are all `invalid_token`,
indistinguishably — every distinction a 401 draws for an unauthenticated
stranger is an oracle, so no `error_description` is ever added.

Exactly one class of 403 gains a header: a `require_access` (or
Django's `@require_access`) call that named a `scope=` argument, whose
decision came back `no_grant` — "nothing matched, ask for more" is exactly
what a challenge invites. `denied_by_rule` ("an administrator has already
decided"), a role-only `require_role` failure, a CSRF refusal and a decision
with no `scope` argument all carry no header — sending a client through the
discovery loop to arrive at the identical refusal would be worse than no
challenge. The JSON body **never changes**: `insufficient_scope` appears only
in the header, and the body stays the unchanged §11 `authorization_denied`
shape. Where a route also carries a §20.3 `uma_challenge`, the UMA challenge
wins and exactly one `WWW-Authenticate` value is emitted.

### gRPC and AMQP

§28.5 rule 8 leaves a gRPC form optional (attaching the same challenge string
as `www-authenticate` metadata on an `UNAUTHENTICATED` status) and forbids an
AMQP form outright (there is no client waiting on a response to
re-authorize with). Neither applies to this SDK: its `axiam_sdk.grpc` and
`axiam_sdk.amqp` modules are this SDK acting as a **client** of AXIAM's own
gRPC/AMQP surfaces — `CheckAccess`/`GetUserInfo` and the reactor bus — not a
resource-server guard protecting an integrator's own gRPC or AMQP service.
There is no §28-shaped guard on either transport for `bearer_challenge` to
attach to, so neither is wired up.

### The five required tests

Document shape and the §28.2 validation negatives; challenge quoting
(the four RFC 6750 test vectors, and that a refused value raises rather than
escaping into `\"`); a 401 with the challenge (no credential, and an expired
token) plus the metadata document answering unauthenticated; a 403 whose
`reason_code` is `no_grant` carrying `insufficient_scope` and every other
403 carrying nothing; and a token whose `aud` is not the resource refused
identically to any other `invalid_token`. The framework-independent two live
in `tests/test_mcp.py`; the three that need a guard are duplicated against
both frameworks in `tests/test_fastapi_mcp.py` and `tests/test_django_mcp.py`,
alongside each surface's own off-by-default regression.

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` received a
`registration_client_uri` and a `registration_access_token`, once. With them it
manages its own registration — and only at this client's configured AXIAM: a URI at
any other origin (scheme, host or port), or `http` unless the base URL is `http` on
a loopback host, is refused with a local `ValidationError` before a request is sent.

```python
from pydantic import SecretStr

token = SecretStr(stored_registration_access_token)
registration = client.read_client_registration(registration_client_uri, token)
registration.client_name = "Agent v2"
# A full replacement: start from the read (unknown members ride along in
# `registration.extra`). The token ROTATES -- persist the new one first.
updated = client.update_client_registration(registration_client_uri, token, registration)
store(updated.registration_access_token)  # SecretStr
client.delete_client_registration(registration_client_uri, updated.registration_access_token)
```

Neither write is retried: an update whose answer was lost has already rotated the
token. The token travels only as `Authorization: Bearer`, on a transport that carries
no SDK session (no cookie, access token, CSRF token or `X-Tenant-ID`) and follows no
redirect, and a `401` from these calls never triggers the §9 refresh. An answer with
an `error` member is an `OAuthProtocolError` at any status.

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four management namespaces, generated like the rest of §27, with the contract's
call-site rules in each method's docstring.

```python
from pydantic import SecretStr

from axiam_sdk.management import models, scim_target_input

# §30 -- moving the connection (url, start_tls, bind_dn, trust_anchors_pem) needs the
# secret again; the SDK keeps no copy. An explicit None is sent as null (clears it);
# a member you leave unset is not sent at all.
client.directory.update(
    models.UpdateDirectoryConfig(
        url="ldaps://dc2.corp.example",
        bind_secret=SecretStr(secret_from_vault),
        group_filter=None,
    )
)

# §29 -- a metadata import is a draft; nothing is stored until you create it.
draft = client.saml.parse_sp_metadata(
    models.ParseSamlSpMetadata.from_url("https://sp.example/metadata")
)
sp = client.saml.create_service_provider(draft.service_provider)

# §31 / §32 -- replace updates: read, convert, change, write. The write-only secret is
# left absent, which keeps the stored one. scim_target_input carries the updated_at it
# read as expected_updated_at: a target written since answers 409 (ConflictError) --
# reload and retry.
target = client.scim_targets.get(target_id)
body = scim_target_input(target)
body.enabled = False
client.scim_targets.update(target_id, body)

# §27.15 -- an explicit None clears a nullable federation member; unset leaves it.
client.federation.update_config(
    config_id, models.UpdateFederationConfigRequest(idp_metadata_signing_cert_pem=None)
)
```

**The directory's `external_id` attribute** (`user_attribute_map.external_id`) is what binds an
AXIAM account to its directory entry, so it must be one users cannot write on their own entry.
Keep the defaults, `entryUUID` / `objectGUID`.

`SamlIdpCredential`, `DirectoryConfig`, `ScimTargetResponse` and `SsfStream` have no
secret member, and a decoder that meets one drops it. Open enums and the open
`ScimTargetAuth` / `ScimTargetScope` unions decode a value this SDK does not know —
and `to_wire()` refuses to send one, with a local `ValidationError`.
`has_member("next_credential_id")` tells a `null` the server sent from a member it
did not send. `delete` on a SCIM target deprovisions nothing downstream; retiring the
active SAML credential with no successor stops SAML sign-on for the whole tenant.
Every write in these namespaces is issued exactly once.

## SSF receiver (§32.7)

For the relying party that *receives* AXIAM's CAEP and RISC events
(`AsyncSsfReceiver` is the same over `AsyncAxiamClient`):

```python
import hmac

from axiam_sdk.ssf import (
    SESSION_REVOKED,
    SetErr,
    SetFailureReason,
    SetVerificationError,
    SsfReceiver,
)

receiver = SsfReceiver(
    client,
    issuer="https://iam.example.com/t/<tenant>",  # the transmitter's issuer
    audience="https://rp.example.com",  # your stream's audience
    jwks_uri="https://iam.example.com/t/<tenant>/oauth2/jwks",  # or discovery_url=...
    access_token_provider=lambda: fetch_ssf_manage_token(),  # for poll
)

# Push: authenticate the transmitter FIRST, with the authorization_header you set on the
# stream -- before reading the body costs you a key fetch. Then verify, and answer 202 --
# or 400 {"err": ...}.
if not hmac.compare_digest(request.headers.get("Authorization", "").encode(), EXPECTED_HEADER):
    answer(401, {})
    return
try:
    event = receiver.verify_set(body.decode())
except SetVerificationError as refused:
    answer(400, {"err": refused.set_failure_reason.push_error_code()})
else:
    if event.event_type == SESSION_REVOKED:
        end_sessions(event.sub_id)
    answer(202)

# Poll: acknowledge what you processed on the next call; refuse the rest by setErrs,
# except a `replayed` one -- accepted earlier, so acknowledge it.
result = receiver.poll(stream_id, return_immediately=True)
processed = [handle(e) or e.jti for e in result.events]
replayed = [r.jti for r in result.refused if r.reason is SetFailureReason.REPLAYED]
receiver.poll(
    stream_id,
    ack=processed + replayed,
    set_errs={
        r.jti: SetErr.from_reason(r.reason)
        for r in result.refused
        if r.reason is not SetFailureReason.REPLAYED
    },
)  # result.unjudged: neither acknowledged nor refused -- offered again
```

The verification order, the reason codes (`SetVerificationError.set_failure_reason`,
also `.reason` on the `AuthError`) and the seven-day replay window are the
contract's; a window below seven days is refused at construction. A verified SET is
recorded, so one re-offered unacknowledged reads as `replayed`: acknowledge what you
processed. A JWKS fetch failure is a `NetworkError`, never a verdict on the SET. A
replay store says it cannot answer by **raising** (never by answering `False`, which
reads as `replayed`); `verify_set` then raises `NetworkError` with the store's
exception as its `__cause__`, and never accepts. `poll` never keeps a `jti` it does not
return: a failed fetch stops verification, and that SET and the ones after it come back
in `result.unjudged`; a store failure stops the store being asked, so that SET and every
later one that verifies come back in `result.unjudged` while a later one that fails
verification is refused as usual. The first failure is in `result.unjudged_error`;
unjudged SETs are unrecorded, for the transmitter to offer again, and the poll emits
the §19 `SsfUnjudged` telemetry event. The key cache is refetched after 300 s; a fetch
that fails blocks another for a minute, in which a SET raises `NetworkError` without a
fetch. The default `MemoryReplayStore` is one process's, bounded in time (the window)
but not in count; `AsyncSsfReceiver` also takes an `AsyncReplayStore`, whose
`check_and_record` is a coroutine.

**Cancellation** (contract 1.77). In `AsyncSsfReceiver`, SETs that need the same keys join one
fetch, and cancelling a caller neither stops it nor counts as a failed fetch. A cancelled `poll` that
had judged SETs raises `SsfPollCancelled` (an `asyncio.CancelledError`) whose `result` holds them:
process those events, their `jti`s are recorded.

**Clock and replay store.** A SET older than the replay window (seven days by default) or dated more
than 300 seconds ahead is refused as `invalid_request`, so a receiver needs a synchronized clock: one
that is more than 300 seconds slow refuses every new event. A `jti` is kept for the window plus 600
seconds. The default `MemoryReplayStore` forgets everything when the process restarts and is not
shared between instances, so a SET captured inside the window could be accepted once more. A receiver
that acts on `session-revoked` or `credential-change` should pass a persistent, shared
`replay_store=`.


## CIBA (§33)

Ask AXIAM to authenticate a user on another device, then collect the tokens.
Both clients carry the same four names.

```python
from axiam_sdk import CibaAccessDeniedError, CibaExpiredTokenError

initiated = client.ciba_initiate(
    scope="openid", login_hint="ada", binding_message="W4SCT", tenant_id=tenant_uuid
)  # never retried
try:
    tokens = client.ciba_await(initiated, tenant_id=tenant_uuid)
except CibaAccessDeniedError:
    ...  # the user refused
except CibaExpiredTokenError:
    ...  # nobody answered in time
```

**Ping mode:** initiate with `delivery="ping", client_notification_token=token`, and in
the handler of your notification endpoint call
`auth_req_id = client.ciba_handle_ping(request.headers, raw_body, token)` — no I/O,
synchronous on both clients — answer `204`, then `client.ciba_poll(auth_req_id,
tenant_id=...)` once (once more at `interval` if it answers `authorization_pending`),
and fall back to `ciba_await` after half of `expires_in` without a ping.

**Signed form:** a client registered with a request-signing algorithm passes
`signer=CibaRequestSigner("EdDSA", private_key_pem, kid="key-1")` (or `"PS256"`,
`"ES256"`); the form then carries only the client authentication and `request`.

A CIBA client always authenticates (its `client_secret`, or the §6.1 client
certificate for `tls_client_auth`); one built with neither is refused locally. A
successful `ciba_initiate` proves nothing about the user: AXIAM answers an unknown or
locked user exactly like a real one, and only `expired_token` says nobody answered.
`auth_req_id`, the notification token, the signing key and the `request` string are
never rendered.

## Development

```bash
pip install -e ".[dev,fastapi,django]"
pytest tests
mypy --strict src
ruff check .
ruff format --check .
```

Coverage (as CI runs it, reported to Coveralls):

```bash
pytest --cov=axiam_sdk --cov-report=lcov
```

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks — `check_access`, `can`, `batch_check`, on both the sync and
async clients — retry transient failures under the contract's normative table: **3 attempts**
(1 initial + 2 retries), 200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`),
and `Retry-After` honored as a **floor** -- up to one hour (`MAX_RETRY_AFTER_MS`); the 5 s cap
applies to the computed backoff only, so three `503`s that each say `Retry-After: 3600` hold a
`check_access` for about two hours. The device and CIBA loops bound every wait by the grant's
`expires_in`, and carry a `5xx`'s `Retry-After` into their next interval.

This SDK had no §16 policy before — only §9.3's refresh-then-retry-once, which is a different
mechanism. §11.2 rule 5 had been requiring one since it was written.

Only failures that could plausibly succeed on a second attempt are retried: transport errors,
`408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and surfaces after
exactly one attempt. Nothing that changes server state is ever retried.

```python
# Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
client = AxiamClient(base_url=..., tenant_slug="acme", retry_enabled=False)
```

There is deliberately no knob for the attempt cap, base delay or delay cap: §16.1 forbids
raising them, and eleven SDKs agreeing on one table is the point.

### Deterministic shutdown (§18)

`client.close()` (sync) and `await client.aclose()` (async) release local resources. Both are
idempotent, and any call afterwards raises `NetworkError` naming the cause rather than silently
reconnecting.

**Neither logs out.** They never reach the network. The server-side session deliberately
outlives the client object — that is what lets a process restart and resume — so a `close()`
that logged out would silently end every user's session on each deploy. Call `logout()` first
if ending the session is what you want.

**`logout()` ends the session at both ends.** The client holds nothing of it from the start of the
call, whatever the server answers. If the access cookie has expired, or is refused, and a refresh
cookie is held, the SDK refreshes once, privately, and logs out with the result. Only a `204` of
the logout is success. Every other answer raises, a refused refresh (`401`) included: it does not
prove that the session is over, and no logout is then sent. If a refresh was already running and
failed, the logout is still sent once with the access token held.

**After a failed `logout()` do not tell the person that they are signed out.** Say that the
sign-out could not be confirmed: the session may still be live at the server.

**One client, one session at a time.** A login, logout or `close()` overtakes everything sent
before it: late answers store no cookie or CSRF token, their requests are not repeated, waiting
retries are abandoned, `login_opaque` sends neither its second request nor the password of its
fallback, and `list_all` and manifest `plan`/`apply` stop before their next request. Those callers
get `AuthError`. Login, refresh and logout are bounded by one deadline (connect plus read timeout),
the response body included.

### Telemetry hooks (§19)

Wire metrics without this package depending on any metrics library:

```python
from axiam_sdk import AxiamClient, RequestEnd, Retry, TelemetryEvent


def sink(event: TelemetryEvent) -> None:
    if isinstance(event, RequestEnd):
        histogram.record(event.duration_ms, {"op": event.operation, "outcome": event.outcome})
    elif isinstance(event, Retry):
        counter.add(1, {"op": event.operation, "attempt": event.attempt})


client = AxiamClient(base_url=..., tenant_slug="acme", telemetry_hook=sink)
```

- **A hook that raises cannot fail the operation that fired it.** Telemetry is not permitted to
  fail an authorization check.
- **No event payload can carry a token.** The event dataclasses are frozen with a fixed field
  set — this surface exists to be shipped to a metrics backend.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.

One `RequestStart`/`RequestEnd` pair is emitted **per attempt**, so you can count real wire
calls. `SsfUnjudged` (contract 1.60) is emitted when an SSF `poll` returns leaving SETs
unjudged — the count and the category (`key_fetch` or `replay_store`), never a `jti`. See [`examples/telemetry_hook.py`](examples/telemetry_hook.py) for the OpenTelemetry
mapping.

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `check_access` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```python
client = AxiamClient(base_url=..., tenant_slug="acme", decision_memo_ttl_ms=5000)  # 0 = off
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added can
still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. If that is your workload, leave
> this off.

The TTL is clamped to 5000 ms rather than rejected. Allows and denies are memoized identically
— asymmetric caching would leak which outcome occurred through latency. Failures are never
memoized: caching a transport error as a deny would turn a blip into a TTL-long outage. The
memo is cleared on `login`, `verify_mfa`, `refresh` and `logout`, since entries are keyed by
subject rather than by session. It is thread-safe.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **Strict revocation over gRPC** refuses what REST refuses, with `UNAUTHENTICATED`: a user's token
  whose session is over or cannot be read (it fails closed), and a user's token that names no
  session, such as one of the device grant.
- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
