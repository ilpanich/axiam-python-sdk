# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The second factor** (contract 1.77, §5.2 rule 4, §24.1, §38.1 rule 20). `SecondFactorRequired`,
  a sub-type of `AuthzError`, is raised for `403` `step_up_required` / `second_factor`; the client
  stays signed in. `SecondFactorProof.totp(code)` or `.webauthn(state_token=, response=)` is the
  new optional `factor_proof=` of `mfa_confirm`, `webauthn_register_finish`,
  `users.delete_mfa_method`, `users.reset_mfa`, `start_provider_link` (both forms),
  `unlink_provider` (both forms) and `accept_provider_link_offer`; the first four also take
  `step_up_token=`. New operation `webauthn_step_up_start`. The generated
  `FactorProof.totp_code` and `state_token` are `SecretStr`.
- `parse_mailed_link(url)` reads a reset or confirmation link, token in the fragment or, from an
  older server, the query (§25.4 rule 4). `UserInfo.email_verified` (§1.1 rule 5).
- Contract 1.77 vendored: artifacts and the generated management layer (218 operations).
- `callback_config_id=` and `iss=` on `sso_complete`, `sso_complete_oauth2`,
  `complete_provider_link` and `complete_provider_link_step_up` (§12.1 rule 12e).

### Security

- **The session's organization and tenant id** (§27.4 rule 3, R-29). A management call that takes
  one of them from the session goes out only under that session's credentials, and raises
  `AuthError` locally if the session changed in between; `opaque_enrollment_for_self` does the same.
  The tenant id now ends with its session on every handle, as the organization id did.
- **Use after close** (§18.1 rule 4). Discovery, the token, UMA, introspection, revocation and
  SSO start calls on a closed client opened a new connection or ended in `httpx`'s own error. Every
  call that needs a transport now raises `NetworkError` and sends nothing.
- **Limits of a check** (contract 1.77, §11.2 rule 15). A batch of more than 100 checks, or an
  `action` or `scope` over 256 bytes, is refused before any request with `ValidationError`; the
  server refused it anyway.
- **A token that is not valid proves nothing** (contract 1.77, §10.3 rule 5).
  `TokenValidation.verify_possession` and `TokenIntrospection.verify_possession` now raise
  `AuthError` when `valid` / `active` is false; before, such an answer carried no `cnf` and was
  accepted. Check `valid` / `active` in any case.
- `IntrospectionResult` carries `cnf`, `aud` and `permissions` (§12.1), so a service that decides
  on introspection can apply the binding rule and check the audience.
- The session's headers (`X-Tenant-ID`, `X-Axiam-Tenant`, the bearer) go to the client's own
  scheme, host **and port** only; before, the host name alone was compared.
- A guard's `resource_metadata_url` exempts a path from authentication only when that path is
  `/.well-known/oauth-protected-resource` or below it. The URL is announced as before.
- The gRPC clients give each call a deadline of 30 s by default (`timeout=`; `None` sets none),
  and a batch answer with another number of results than checks is a `NetworkError`.
- `InMemoryJtiStore` sweeps expired entries at intervals instead of on every claim.

- **Breaking. `https` only** (contract 1.77, §6). A non-loopback `http` address is now refused,
  with no opt-out: the base URL, `jwks_url`, `jwks_uri`, `discovery_url` and the revocation feed at
  construction (`ValueError`), a gRPC `http://` target likewise, and each discovered endpoint before
  its first request (`AuthError`, or `NetworkError` for an SSF `jwks_uri`). `http` stays accepted
  for `localhost`, `127.0.0.0/8` and `[::1]`. A gRPC `https://` target is opened as its host and
  port, with TLS.

- **`ES384` beside `EdDSA`** (contract 1.77, §12.4). Access tokens, ID tokens, logout tokens and
  SSF SETs signed with a P-384 key now verify; each algorithm is accepted only with its own key
  type, and JWKS entries of other types are skipped. DPoP proofs may use `ES384` with a P-384 key,
  and a DPoP `jti` longer than 256 bytes is refused (§21.7.2).

- **The revocation feed is fetched in the background** (contract 1.77, §10.4). A guard no longer
  waits for a poll except the first, fetches never overlap, the held set ages out after the
  document's `ttl`, three failures in a row are logged once, `Retry-After`, `ETag` and
  `Cache-Control` are honoured, and a feed built without a client takes `custom_ca=` and keeps the
  TLS 1.3 floor. `RevocationFeed.close()` is new.
- **A cancelled SSF push or poll is no failed fetch** (contract 1.77, §32.7).
  `AsyncSsfReceiver` runs one key fetch that survives a cancelled caller, and a cancelled `poll`
  raises `SsfPollCancelled` carrying the events it had recorded.

- **Unsigned messages no longer stop the reactor** (contract 1.77, §22.3, §22.10). A body with a
  lone surrogate or deep nesting raised before the MAC check and left its delivery unsettled, so
  ten of them filled the prefetch window. Every delivery is now settled whatever it holds, a
  handler that hangs or ignores cancellation is abandoned after `timeout_ms`, and the MAC is
  checked over the received bytes (a genuine event holding a number such as `1e-7` now verifies).
  **Breaking.** An event of more than 1 MiB or 128 levels is refused. `verify_event` now also takes
  the delivery body as `bytes`; pass bytes.

- **The manifest sees drift of a role grant's `effect` and scopes** (contract 1.77, §27.6.1 item
  5). Before, `plan` reported `no-change` and `apply` sent nothing when a role already held the
  permission with another effect or a wider scope set. It now plans one `update` and applies it as
  revoke, then grant; a grant that fails after the revoke is reported in the new
  `StepOutcome.holds_neither`. Tenants with existing drift see real writes on the next `apply`.

- **An overtaken `login_opaque` sends nothing more** (contract 1.77, §9 rule 9). After a `logout`,
  a `close` or a newer sign-in adopted during `login/start`, neither `login/finish` nor the
  password of the `optional` fallback is sent; before, the request went out and only its answer was
  refused. `sso_complete`, `sso_complete_oauth2` and `sso_complete_handoff` on a closed client
  raise `NetworkError` and send nothing.

- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: `grpcio-tools`, which regenerates the gRPC stubs in the publish job, is installed
  from a hash-locked set (`ci/requirements-codegen.txt`).

## [1.9.0] - 2026-12-31

### Added

- Apply the model clauses of contract 1.76

### Changed

- **This SDK conforms to contract 1.76.** The new operations need AXIAM 1.9.0 or later.
- Re-vendored `CONTRACT.md` (1.76), `openapi.json`, `management-registry.json` and `proto/`
  (`reactor.proto` changes only in comments) and regenerated the management layer: 216 operations
  in 30 namespaces. New, needing AXIAM 1.9.0: the `email_templates` namespace (eight operations)
  and `privacy.get_oidc_consent_client`. New optional members:
  `ServiceAccountResponse.tokens_valid_after`, `AccountLockReport.address_history`,
  `link_deletion_grace_days` on the directory models, and `algorithm` on `MfaMethodResponse` and
  `ComplianceReportEntry`. The spec also gains the browser-only `POST /oauth2/authorize/logout`,
  which no SDK operation calls.
- `AccountLockReport`'s addresses, and those of `AddressChange`, are no longer in `repr` or `str`.
- A refused token (FastAPI and Django guards, `info`) and a failed JWKS fetch (`warning`) are
  logged, with the error type only.

- Put two field descriptions back in place

- Say that an export is bounded by the client's timeout

- Report a failed broker dial by its type only

- re-vendor CONTRACT.md

- Do not print the logout URL, it holds the ID token

- Say that AXIAM asks before it signs a person out

- Add the docstrings interrogate asks for

- Describe contract 1.76 in the README and CHANGELOG

- re-vendor contract 1.76 and regenerate the management surface

- Use a UUID tenant in the nonce retention test

- re-vendor openapi.json and management-registry.json

- Bump the ci-locks group in /ci with 4 updates

- Bump the minor-patch group with 4 updates

### Fixed

- `management.set_directory_config` carries `link_deletion_grace_days`, so a read-modify-write no
  longer resets it.
- `device_authorize` and the OPAQUE start steps raise `NetworkError` for an answer that is no
  JSON. Before, the `JSONDecodeError` came through, and its `doc` held the body.
- A transport failure of `password_reset_context` or `privacy.cancel_delete` is a `NetworkError`.
  Before, the `httpx` error came through, with the single-use token in its request URL.
  `cancel_delete` is no longer retried.
- `platform.health`, `platform.ready` and `privacy.cancel_delete` no longer raise `AuthError`
  without a session, so an account marked for deletion can be kept (CONTRACT §27.4 rule 1).
- **Upgrade note:** `aio_pika_dialer` refuses a broker URL with no readable host or port
  (`InsecureReactorUrlError`), instead of leaving the default to the library.
- A string path parameter of `""`, `"."` or `".."` is refused before any request: such a value
  could reach another route. A UMA resource set id is now percent-encoded.
- `service_accounts.rotate_secret` of the account whose token the client holds drops that token.
- `verify_webhook` accepts only ASCII digits in `timestamp_header` (the `X-Axiam-Timestamp`
  value), as it already did in the signature header's `t=`. A sign, an underscore, a line feed or
  digits of another script are refused.
- **The AMQP event consumer refuses a body of another tenant** (CONTRACT §8, contract 1.76). A
  correctly signed message whose `tenant_id` is not the configured one, compared as UUIDs, is
  nacked without requeue as `malformed`; the handler does not run and the nonce is not recorded.
  **Upgrade note:** `consume()` now raises `ValueError` for a `tenant_id` that is not a UUID (a
  tenant slug, for example) before it reads the queue.

- `AsyncManifestApi.apply` cancelled during a role rebind (`task.cancel()`, a timeout) no longer
  leaves the subject without the role (CONTRACT §27.6.1). The restore of the previous assignment
  runs whether or not the caller is cancelled, within the client's request deadline, and
  `CancelledError` is raised afterwards. That includes a cancellation while the unassign is in
  flight; the SDK waits for its answer, and restores nothing when the unassign was refused. A
  pair that ends without the binding is logged as one error. Closing the client or signing out
  ends the pair, so await `apply` first. The synchronous `apply` has no cancellation and is
  unchanged.

- **Upgrade note:** `privacy.download_export` and `tenants.export_audit` return the body as
  `bytes` instead of `None`. Before, the export was fetched and thrown away, and the personal
  download link was spent. `download_export` is no longer retried (CONTRACT.md §27.8).
- A broker URL the reactor's dialer could not parse was quoted in the error chain, password
  included; it now raises `InsecureReactorUrlError` with a fixed text.

- `manifest.plan` and `apply` of one client wait for each other. Before, two runs at once (a
  second thread, or a run the caller stopped waiting for) could read between another's unassign
  and assign and lose the binding's `tenant_scope` (CONTRACT.md §27.6.1).

- The gRPC clients' `custom_ca` takes inline PEM (`str` or `bytes`) as well as a path, like REST and
  AMQP. Before, PEM text was opened as a file and the `OSError` repeated all of it; no error
  repeats the value now.
- A cancelled `manifest.apply`: when the unassign's outcome stayed unknown, a `409` to the restore
  is no longer taken as proof that the binding stays; the pair is logged as lost (CONTRACT §27.6.1).

- Adopt nothing from the answer to an anonymous call

- Send health, ready and cancel_delete without a session

- Keep a single-use token in a URL out of errors; send cancel_delete once

- An unreadable answer is a NetworkError; refuse a broker URL without a host

- Take the run gate over from a closed loop; say how to quiet httpx

- Always release the run gate, and only let its own task back in

- Return the content of the two exports

- Never repeat a broker URL that cannot be parsed

- Raise NetworkError for an undecodable answer and repeat nothing of it

- Let plan and apply of one client wait for each other

- Log a failed code exchange with control characters escaped

- Take custom_ca as PEM text and never repeat it in an error

- A 409 proves nothing while the removal is unknown

- Keep provider text out of callback answers, 500 on misconfiguration

- Log a refused token and a failed key fetch

- Restore after a cancellation only when the removal may have happened

- Drop the held token of a service account whose secret is rotated

- A string path parameter is exactly one path segment

- Take only ASCII digits from the timestamp header

- Refuse a signed body that names another tenant

- Restore a rebind that is cancelled

### Changed: what a guard and the login callback answer (contract 1.76)

- **Upgrade note:** the OIDC login callback's `401` (FastAPI, Django) says the RFC 6749 `error`
  code, or `the sign-in failed`; no `error_description` and no exchange error. Both are logged on
  `axiam_sdk` at `INFO`.
- A FastAPI or Django guard whose verifier is misconfigured at a request answers `500`
  `{"error": "internal_error", "message": "the server is misconfigured"}` and logs the detail;
  before, it answered `401`.

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

### Changed: an answer that cannot be decoded (contract 1.76)

- **Upgrade note:** where a server answer did not fit its model, the SDK let pydantic's
  `ValidationError`, `json.JSONDecodeError`, `KeyError` or `TypeError` through; pydantic's quotes
  the input, which can be a secret or personal data. It now raises `NetworkError` with the
  operation and member names, no value and no cause. Code that caught those types for this
  catches `NetworkError`.
- The SDK's pydantic models hide input in their validation errors.
- The login callbacks of the Django and FastAPI glue log a failed exchange with control
  characters escaped.

## [1.8.0] - 2026-12-28

### Fixed: a key-exchange group Python cannot name reads `"unknown"` (CONTRACT §6.2 rule 5)

- **Upgrade note:** after a TLS connection, `negotiated_key_exchange_group()` on Python before 3.15
  now returns `"unknown"` instead of `None`. `None` means that there was no response yet.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access or refresh cookie, CSRF cookie or header, or an adopted bearer. The federation binding
  cookie is still sent.
- An MFA challenge or pending MFA setup answered after a logout, a close or a later sign-in now
  raises `AuthError`.

### Fixed: `login_opaque` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same
  `mfa_setup_required` result `login` returns, not an `AuthzError`. Check that field before
  treating a result as signed in, as for `login`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `roles.assign_to_user`, `assign_to_group` and `assign_to_service_account` with
  `tenant_scope=[]` now raise `ValidationError` and send nothing. Before, the field was left out,
  which assigns the role for every tenant it reaches. Pass `None` for that.

### Added: the rest of contract 1.75

- `token_exchange(..., client_ip=None)` on both clients: the end user's address as your backend saw
  it, sent as `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence.
- `client.oauth2_clients.revoke_registration_token` ends an initial access token that was not used
  (`ConflictError` for a used one), and `RegistrationTokenResponse.revoked_at`.
- `AccountLockReport.previous_status`. After an unlock, do not assume the account is `Active`.
- `manages_accounts` on federation configurations and `allowed_client_ids` and `single_use` in the
  token exchange block; a server up to 1.7.1 does not send them and they read as `False`, `[]`,
  `False`.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Changed

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Name the serialiser test for what it checks

- Name the server version as AXIAM 1.8.0 or later

- Say how a CIBA or device grant is ended

- Say what a change of inherit risks between its two calls

- The session test matrix, rows 1 to 18

- Hold the failing oidc_refresh until every caller has joined

- Pin that refresh works once the access cookie has expired

- Pin that an unusable sid or sub refuses a logout token

- Hold refresh calls open until every caller has joined

- Give the guards the tenant UUID and a signed-in decision client

- Pin that a failed acknowledgement keeps the AMQP nonce

- Fix the two UMA examples so that they run

### Fixed

- `OAuthProtocolError` has `reason_code` and `server_message` (both `None`), so code that reads them
  in `except AuthError:` no longer raises `AttributeError`.

- `logout` raises `NetworkError` for a connection, TLS or timeout failure, on both clients. It
  used to let the `httpx` exception or `TimeoutError` out. **Upgrade note:** code that caught
  `httpx` errors around `logout` has to catch `axiam_sdk.NetworkError`; the local session is
  cleared either way, as before.
- The packaged login handlers (`axiam_sdk.fastapi.oidc_login_router`,
  `axiam_sdk.django.oidc.oidc_login_views`) know their tenant or say so (CONTRACT §12.8 rule 5):
  the `tenant_id` option, else a `tenant_slug` that is a UUID, else what an earlier `login()`
  resolved. **Upgrade note:** with none of these the login route now answers `500`, naming the
  setting, where it used to redirect the user to sign in and fail at the callback; pass
  `tenant_id`.

- A manifest with two specs of one natural name made each `apply` remove what the other listed.
- An infinite tolerance switched the webhook, DPoP, AMQP and reactor freshness checks off.
- A huge or infinite `exp`, `nbf` or `iat` raised `OverflowError` (a 500 instead of a 401) on the
  token and DPoP paths, or passed the ID token's time checks. A UMA permission entry's `exp` may
  now be written `5.0`, `1e10` or with a fraction.
- An ID token with an empty `sub` was accepted, and one without `sub` raised an untyped error.
- A cancelled async caller of `refresh()` could leave the refresh guard locked, so that every later
  refresh hung until logout, and many waiters could starve the event loop's executor. A failed
  refresh now reaches every waiting caller instead of each sending its own.
- A guard with no expected audience admitted any access token of the tenant, whatever it was
  issued for.
- A UMA permission token (RPT) was accepted as a sign-in.
- A token with an empty `sub` was accepted by the verifier.
- A captured Security Event Token was accepted again once its replay window had passed (H-116).
- A JWKS key now decides the algorithm (access token, ID token, logout token, SET): only an
  `OKP`/`Ed25519` key with `alg` `EdDSA` or no `alg` member is used. A key with an empty or `null`
  `alg` was accepted as if it had none.

- `verify_logout_token` clamps `oidc_clock_skew_sec` to 0 to 60 seconds, as the ID-token path
  does. A larger value switched the maximum-age check off. When the option is unset, the skew on
  this path is now 60 seconds (it was 0).
- OPAQUE: a password containing a NUL character is now refused with `NetworkError` before the
  native library is called. It was silently truncated at the NUL.
- AMQP consumer: when a handler error requeues a delivery, its nonce is released, so the
  redelivery reaches the handler. It was discarded as a replay and the event was lost. A handler
  that keeps failing is now retried until the message leaves the freshness window; raise
  `ErrDrop` to drop it at once. A `NonceStore` subclass that keeps nonces elsewhere overrides
  the new `NonceStore.forget(nonce)`.
- An empty AMQP signing key was accepted by `consume` and the public sign and verify functions,
  and an empty webhook secret by `verify_webhook`.
- A NaN `tolerance`, `skew_seconds`, `leeway_seconds`, `oidc_clock_skew_sec` or DPoP proof `iat`
  switched its time check off.

- Report a group without a name as "unknown"

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Logout errors, the callback handlers' tenant, and contract 1.75 review points

- OAuthProtocolError has reason_code and server_message

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Only a 204 is success; a refused refresh is an error (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke with its client_id alone

- Refresh and repeat an account operation once after a 401

- Discard a device token at logout and send nothing

- Order sign-ins by start, commit answers to the session that asked

- Refuse a code exchange answered without an id_token

- Refuse two manifest entries for one resource

- Refuse a manifest resource that two server resources answer to

- Abandon a device or CIBA poll when the session changes

- Refuse gRPC access checks without a token

- Stop multi-request operations when the session changes

- Take responses into the session only they belong to

- Keep replay entries through the whole acceptance window

- Keep a session's requests to that session, and clear on every logout

- Refuse require_access for a user with no id without a call

- Refuse a security event token with a future nbf

- Refuse a metadata URL with several audiences

- Discard a refresh that a login, logout or close overtakes

- A cancelled caller no longer leaves the refresh guard locked

- Require a non-empty string subject in ID and logout tokens

- range-check signed time claims on every path

- Refuse infinite tolerances like NaN ones

- Refuse two manifest specs with one natural name (RS-1)

- Refuse empty keys and NaN tolerances, add NonceStore.forget (H-058)

- Bound a SET's age so a captured one cannot be replayed (H-116)

- Let the JWK decide the signature algorithm (CA-07)

- Require a stated audience and refuse RPTs in the guards (H-059)

- Do not drop a requeued event as a replay (H-058)

- Refuse a NUL in an OPAQUE password (H-054)

- Clamp the logout-token clock skew (H-049)

### Added: `MyProviderLinks.managed` (CONTRACT §38 rule 19, contract 1.75)

- `True` when a provider manages the account's links; `False` when the server does not send it.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value, so a bare `t` or `v2` counts; only spaces and
  tabs are removed around keys and values. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress and `2xx` for a
  done one.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `logout()` now raises when the refresh it needs is refused with `401` (before:
  it returned), and for any answer of the logout other than `204`. The client is cleared either way.
  After an error, do not tell the person that they are signed out.
- A refresh already running that fails, a `401` included, no longer ends the call: the logout is
  sent once with the access token held.

### Added: provider step-up, proof choice and link offers (contract 1.75, §38)

On both clients; released operations are unchanged.

- `start_provider_link_step_up`, `complete_provider_link_step_up` (`ProviderLinkStepUp`).
- `LinkProof.password` / `LinkProof.step_up_token`, with `start_provider_link_with_proof` and
  `unlink_provider_with_proof`.
- `get_provider_link_offer` (`ProviderLinkOffer`), `decline_provider_link_offer`,
  `accept_provider_link_offer`.
- `AuthzError.link_offer` on a `409` of `sso_complete`, `sso_complete_oauth2` and
  `sso_complete_handoff`.
- `AuthError` and `AuthzError` carry `error`, `reason_code` and `server_message` from a refused
  REST call.
- `MyProviderLinks.step_up` and `first_password`, `LinkedProvider.can_step_up`; all optional.

### Fixed: only AXIAM's own `404` counts as removed in a manifest `apply`

- `manifest.apply` (sync and async) took any `404` on an unassign for "already gone", a proxy's or
  an ingress's error page included, and reported the removal as done while the assignment was still
  in place. Only a JSON body whose `error` is `not_found` counts now; any other `404` fails the
  step. `NotFoundError` has a new `code` attribute with that body member (`None` without one).
- When an `Update`'s unassign found nothing and the assign then fails, the failure now says that
  the previous assignment was already gone and the subject holds no such binding.
- **Webhooks, after a `v1` result:** AXIAM's user-event bodies have no `event` member, so
  `event_type` is `None` for them. Do not read `X-Axiam-Event` instead; upgrade the server first.
  The README's deduplication example now claims the key atomically.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest.apply` (sync and async) counts that as removed, for a `Remove` and for the first half of
  an `Update`, and goes on; other errors are reported as before. A direct `roles.unassign_from_*`
  call still raises `NotFoundError`.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `verify_webhook` checks the `v2` signature, which covers the delivery id and the event type, when
  `delivery_id` and `event_type` are passed. With a `v2` present and both given, a wrong `v2` is
  refused whatever `v1` says.
- New keyword `require_v2` (off by default) and new `WebhookEvent.signature_version`. A header with
  only `v2` is accepted.
- **Behaviour changes:** header values are no longer echoed unverified. After `v1` (for example
  against a server older than AXIAM 1.8.0) `delivery_id` is `None` and `event_type` is the body's `event`
  member. `t` must be digits only.
- Deduplicate on webhook plus `delivery_id` from a `v2` result only, keep it at least 24 hours, mark
  it done after the work succeeded.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `require_v2` on.

### Fixed: account operations after the access token expired

- `mfa_enroll`, `webauthn_register_start`, `list_my_provider_links` and `resend_own_verification`
  refresh once and repeat once after a `401` (sync and async). They used to fail until another call
  had refreshed. Requests carrying a password or single-use proof, and the other provider-link
  operations, are still sent once.

### Fixed: logout with a device token

- `logout()` after `authenticate_device()` discards the token, sends nothing and succeeds: the token
  names no session at the server.

### Fixed: `revoke` for a public client

- `revoke` sends `client_id` alone when no `client_secret` is configured (it raised `AuthError`
  without a request). `introspect` still requires the secret.

### Fixed: sign-ins, late answers and the signed-in account

- **Sign-ins are ordered by their start** (contract §9): one that completes after a later-started one
  was adopted raises `AuthError`. A later sign-in that fails does not block an earlier one.
- **An answer is committed under the session whose cookies the request carried**, also when another
  thread or task signs in between the request being built and being sent.
- **The signed-in account's own tenant is forgotten at `logout()`** and at a sign-in that names none,
  so `opaque_enrollment_for_self` does not use an earlier account's.
- **A gRPC `UNAUTHENTICATED` for a call sent before the last refresh is repeated once without a
  second refresh.**

### Fixed: a code exchange without an `id_token` is refused

- **`oidc_exchange` raises `AuthError`, reason `id_token_missing`**, and returns none of the other
  tokens (§12.4). Upgrade note: a caller using the exchange for plain OAuth2 without an ID token must
  stop; `oidc_refresh` is unchanged.

### Fixed: two manifest entries for one resource

- **A manifest with two resource entries of one name under one parent is refused before any request**
  (§27.6 rule 2). Upgrade note: merge the entries.

### Fixed: manifest resources with a duplicate name under one parent

- **`manifest.plan` and `apply` refuse, before any write, when the server holds two resources with a
  declared name under the declared parent** (CONTRACT §27.6 rule 2); the first one listed used to be
  taken. Upgrade note: such a tenant must rename or delete a duplicate before its manifest plans.

### Fixed: device grant and CIBA polling

- **`device_login` and `ciba_await` are abandoned when a login, logout or `close()` happens**
  (CONTRACT §9 rule 10): no further request goes out and the call raises `AuthError`. A client that
  signs in or out while it polls for something unrelated should poll on a client of its own.

### Fixed: replay stores

- **AMQP and reactor nonces and DPoP `jti`s are kept one second longer**, so none is forgotten at
  the last instant its message is still accepted. A caller's `JtiStore` is handed the later time.
  A `NonceStore` you build yourself should use `2 * skew_seconds + 1`.

### Fixed: sessions (CONTRACT.md §9 rules 8 and 9)

- **A response takes effect only in the session it was sent under.** A late answer of an earlier
  session (login, account, management, WebAuthn, linking) stores no cookie and no CSRF token. A
  sign-in is adopted in one step, or not at all: an answer without a usable access cookie leaves
  the previous session whole, and a login still in flight at a `logout()` or `close()` raises
  `AuthError` and signs nobody in.
- **`logout()` clears first and then sends**, so it cannot end a session signed in meanwhile.
- **`logout()` ends the session at the server once the access cookie has expired** (or is
  answered `401`): one private refresh, then one logout. It waits for a refresh already in flight and uses its result.
- **Login, refresh and logout have a total deadline** (connect plus read timeout) that covers the
  response body, so a server that trickles bytes no longer holds them open.
- **`list_all` and manifest `plan`/`apply` stop** with `AuthError` before their next request when
  the session changes; a §16 retry waiting at that moment is abandoned, and device and CIBA
  polling stop once the client is closed.
- **The decision memo is cleared by a sign-in and by a successful refresh** (§17.1), not only at
  the start of a login.
- **An explicit `refresh()` always reaches the server** unless one is already in flight; an
  earlier result only serves a `401` whose request carried an older token.
- **`resolved_org_id()` returns `None` after `logout()` or `close()`** unless `org_id` was
  configured.
- **The gRPC `check_access` and `batch_check` raise `AuthError` without a wire call when
  `token_fn` returns nothing**, as the other three calls already did.
- **`mfa_enroll`, `mfa_confirm`, the provider-link calls and `resend_own_verification` are
  refused without a wire call after a logout.**

- **A request is not repeated under another session.** The gRPC clients' retry after
  `UNAUTHENTICATED` (with `refresh_fn=client.refresh`, or a function that calls it in the same
  context) and the §16 retries raise `AuthError` instead.
- **`logout()` clears the client whatever the server answers**, on a failure, a timeout or with
  the access cookie already gone.

### Upgrade notes

- **With `resource_metadata_url`, one audience.** A guard with that option and several distinct
  `expected_audience` values raises `ValidationError` at construction. Name only the document's
  `resource`.
- **A SET with a future `nbf` is refused** (beyond 300 s).
- **`require_access` with an empty user id refuses without a call.**

- **A refresh that a login, logout or `close()` overtakes is discarded** (CONTRACT §9 rule 8).
  Nothing of its response reaches the session or the cookie jar, the callers waiting on it get
  `AuthError`, and their requests are not sent again. A refresh asked for while a login or logout
  is in progress fails the same way, without a wire call. `logout()` and `close()` now empty the
  cookie jar themselves, and after `logout()` an authenticated call is `AuthError` without a wire
  call (it used to be sent without credentials).

- **Two manifest specs may not name one server object.** Two users with one `username`, or two
  groups, roles or service accounts with one `name`, under different keys now fail `plan` and
  `apply` before any request. Merge them into one spec.

- **Time claims are range-checked and the subject is required.** A token whose `exp`, `nbf` or
  `iat` is not a number from 0 to 253402300799, an ID token without a non-empty string `sub`, and
  a logout token whose `sub` or `sid` is empty or not a string are refused.

- **A route guard now needs an expected audience.** Without one, the FastAPI `require_*`
  factories, the Django middleware and `verify_access_token` / `verify_with_proofs` /
  `verify_sender_constrained` raise `ValidationError`. Set `expected_audience=` (Django:
  `AXIAM_EXPECTED_AUDIENCE`) to `"axiam:user"` for a resource server that serves people,
  `"axiam:m2m"` for one that serves machines, a list, or your own resource URI. To keep the old
  behaviour, set `accept_any_tenant_audience=True` (Django: `AXIAM_ACCEPT_ANY_TENANT_AUDIENCE`).
- **UMA permission tokens are refused by the guards.** A UMA resource server sets
  `accept_permission_tokens=True` (Django: `AXIAM_ACCEPT_PERMISSION_TOKENS`) and reads
  `user.permissions`.

- **The SSF receiver refuses old SETs.** A SET whose `iat` is older than the replay window, or
  more than 300 s ahead of the clock, is `invalid_request`: keep the host clock synchronized. A
  custom `ReplayStore` is now asked to keep a `jti` for the window plus 600 s.

- **`manifest.apply` removes assignments the manifest does not list.** For each subject and role
  a manifest names, the scopes it lists are now the complete list: a direct assignment of that
  role on any other scope, one made by hand included, is unassigned. Run `plan` first and read the
  `remove` entries. Moving a role, or giving one a second scope, needs AXIAM
  1.8.0 or later; against an older one `apply` stops at the `409` and unassigns nothing, so keep
  the previous SDK until the server is upgraded if you move roles with a manifest.

- **Empty secrets and non-finite tolerances are refused.** An empty AMQP signing key raises `ValueError`,
  an empty webhook secret `WebhookVerifyError`, a NaN or infinite `skew_seconds`
  `ValueError` (a NaN `oidc_clock_skew_sec` too). An infinite webhook tolerance, DPoP leeway,
  replay or reactor skew accepts nothing, and an infinite SSF replay window is refused.

### Added

- Manifests: one role on several scopes for one subject. New plan change `"remove"` and outcome
  status `"removed"` (`Change` and `Status` each gain a value: exhaustive matches need it). Moving
  a role is now a `create` then a `remove`, not an `update`.
- Key exchange: on Python 3.15+ with OpenSSL 3.5+, the REST, JWKS and AMQP connections also offer
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` after `X25519MLKEM768`. Older Pythons and gRPC are
  unchanged.
- `NonceStore.forget(nonce)`: releases the nonce of a delivery that is requeued.
- `SsfReceiver` / `AsyncSsfReceiver(wall_clock=)`, injectable for tests.
- `JwksVerifier(accept_any_tenant_audience=, accept_permission_tokens=)`, several values for
  `expected_audience`, `JwksVerifier.expected_audiences`, and `AxiamUser.permissions`.
  `expected_audience` (the property) is `None` when more than one value is configured.

- Vendor the final contract 1.75; client_ip and registration-token revocation

- MyProviderLinks.managed; document what a person can do next (contract 1.75)

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- One role on several scopes (RS-1)

- Offer the two further hybrid groups where Python can (PQ-1)

## [1.7.1] - 2026-12-22

### Changed

- Bump the ci-locks group in /ci with 2 updates

- Bump the minor-patch group with 2 updates

## [1.7.0] - 2026-12-21

### Added

- **Contract 1.74 — security audit 2026-12-16 remediation (§34.18, §38).** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored (206 operations in 29 namespaces).
  New `users` operations: `list_lock_reports`, `get_lock_report`, `resolve_lock_report` and
  `invite_provider_link`, with their models. New client operations on `AxiamClient` and
  `AsyncAxiamClient`: `list_my_provider_links`, `start_provider_link`, `complete_provider_link`
  and `unlink_provider` (§38 browser link; the native ID-token link is a MAY and is not provided),
  with `MyProviderLinks`, `LinkedProvider`, `LinkableProvider`, `ProviderLinkStart` and
  `FederationLinkResult`. Optional `current_password` (secret, sent only when given) on
  `mfa_confirm`, `webauthn_register_finish`, `users.delete_mfa_method` and `users.reset_mfa`;
  `UpdateUserRequest.current_password` and `OidcAuthorizeRequest.current_password` are now
  `SecretStr`. A request carrying `current_password` is not re-sent by the §9 guard after a `401`.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

### Changed

- **Source-breaking (contract 1.74 §27.16 (a)):** `users.list_roles` returns `UserRoleAssignment`
  (adds the required `source` and optional `group_id`/`group_name`; keeps every field of
  `RoleAssignment`, including `inherits`) instead of `RoleAssignment`.
- Contract 1.74 §27.16 (f): `OidcAuthorizeResponse` gains the required `state` and
  `OidcCallbackResponse` the required `external_account`; a response from an older server that
  lacks them fails to decode.

- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.
- **Contract 1.73 §6.3 — TLS 1.3 minimum (breaking).** Every TLS context the SDK builds sets
  `minimum_version = TLSv1_3`, per context and never process-globally: REST (including §6.1 mTLS),
  the JWKS/discovery fetch (now always an SDK-built context rather than `urllib`'s default) and the
  AMQP reactor dialer. A TLS 1.2-only server, terminator or broker now fails the handshake. An
  `ssl.SSLContext` passed as `custom_ca` must already carry the floor, or it is refused with
  `ValueError`. `grpcio` exposes no minimum-version setting, so the gRPC transport is recorded in
  the README as "floor enforced by the server" (§6.3 rule 4). `CONTRACT.md` re-vendored with §6.3
  and §34.17 (contract 1.73).

- Ignore grpcio and grpcio-tools 1.86.1

- Keep grpcio and grpcio-tools at 1.86.0 in the CI lock

- Share device-poll reaction and reporting-connection helpers

- Leave generated code out of duplication detection

- Bump the ci-locks group in /ci with 2 updates

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

### Fixed

- Type the require_safe-wrapped MCP metadata view for mypy --strict

- TLS 1.3 minimum (contract 1.73 §6.3) and SonarQube findings

- Cygwin and msys load the OPAQUE library by absolute path only (O-5, N26 follow-up)

- wave-7 review follow-ups (SB-31, N26)

- Load the OPAQUE library by absolute path (SB-31, N26/N27)

- Pin attestation verification to the release workflow and tag (SB-26 review, N11)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

### Security

- **The OPAQUE library is never handed to `ctypes.CDLL` by bare or relative name
  on macOS or Windows (SB-31, audit lead N26).** With `AXIAM_OPAQUE_LIBRARY` unset,
  the loader passed `libaxiam_opaque_ffi.dylib` (macOS) or `axiam_opaque_ffi.dll`
  (Windows) as a leaf name, leaving the platform loader's search — which on macOS
  may include the working directory — to pick the image that later receives the
  password. On macOS and Windows `AXIAM_OPAQUE_LIBRARY` is now required; without
  it OPAQUE reports unavailable. Linux keeps the loader's search, which reads the
  working directory only through an empty or relative `LD_LIBRARY_PATH` element
  (refused below) or a relative `DT_RUNPATH`/`DT_RPATH` in the host executable (the
  deployer's).
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform (on Windows,
  drive-qualified or UNC). A relative value was resolved against the working
  directory; it is now refused and OPAQUE reports unavailable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as
  the working directory, so the bare name could find a planted library. OPAQUE then
  reports unavailable, naming both variables.
- **Upgrade note (macOS, Windows):** a library found only through the loader's
  default search is no longer loaded; set `AXIAM_OPAQUE_LIBRARY` to its absolute path.

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

### Fixed

- Exclude `grpcio` (and `grpcio-tools`) 1.86.1: its BoringSSL no longer signs a TLS handshake
  with a P-521 client key, which broke the contract 1.71 §6.1 P-521 client identity on the gRPC
  transport. 1.86.0 and every earlier release in range are unaffected.

- Exclude grpcio 1.86.1, which cannot sign with a P-521 client key

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Update grpcio requirement from <1.86,>=1.78 to >=1.78,<1.87

- Update grpcio-tools requirement

## [1.5.1] - 2026-12-07

Contract 1.70 §6.2 (post-quantum key exchange).

### Added

- `AxiamClient.post_quantum_kex_available()` / `AsyncAxiamClient.post_quantum_kex_available()`
  return a `PostQuantumKexAvailability(rest, grpc, amqp)`: whether each transport offers
  `X25519MLKEM768` first in this runtime, derived from the TLS stack in use (an in-memory
  ClientHello for REST and AMQP, the installed `grpcio` for gRPC), with no network I/O.
- `negotiated_key_exchange_group()` on both clients: the key-exchange group of the latest REST
  response's connection, on Python 3.15+.
- Handshake tests against a local single-group TLS 1.3 server (`tests/pq_tls_server`, Go 1.24+,
  built at test time) for REST, gRPC and AMQP; CI's test job installs Go for them.

- Offer X25519MLKEM768 first and report it (contract 1.70 §6.2)

### Changed

- The REST transport's TLS context is now built by the SDK (httpx's own default, unchanged
  trust) rather than by httpx, so the SDK owns the context it reports on. SDK-built contexts
  (REST, a JWKS fetch with a custom CA, the reactor dialer) put `X25519MLKEM768` first on Python 3.15+ when a
  system configuration has not; OpenSSL 3.5 already does so by default. A caller's
  `ssl.SSLContext` is never modified.

- re-sync CONTRACT.md at 1.71 and claim contract 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

Contract 1.71 (§34.15, ECDSA P-384 and P-521 keys). `CONTRACT.md`, `openapi.json` and
`management-registry.json` re-vendored from `ilpanich/axiam`; `proto/` is unchanged and the §27
layer regenerates (`management/models.py`).

### Added

- `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`, accepted by `ca_certificates.generate`, the
  tenant signing-CA requests and `certificates.generate`. It decodes as an open enumeration on
  every certificate model and list (an unknown value is kept, and refused locally if sent back).
- ECDSA P-384 and P-521 mTLS client identities are tested on the REST and gRPC transports. The
  gRPC transport cannot verify a P-521 *server* certificate (`grpcio`'s BoringSSL does not offer
  `ecdsa_secp521r1_sha512`); see the README.

### Changed

- Cover contract 1.71 key algorithms and ECDSA mTLS identities

- re-vendor CONTRACT.md 1.71 (§34.15: ECDSA P-384 and P-521 keys)

### Fixed

- The management generator keeps a Markdown table in a schema description intact instead of
  reflowing its rows into one paragraph.

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Update httpx requirement from <0.29,>=0.27 to >=0.27,<0.30

## [1.4.0] - 2026-11-28

Contract 1.68 (security audit 2026-11-14, wave 3). `CONTRACT.md`, `openapi.json` and
`management-registry.json` re-vendored byte for byte from `ilpanich/axiam`; `proto/` is unchanged
and the §27 layer regenerates (`management/models.py`, 202 operations). **This is a minor release
that changes behaviour in four places (C7, C6, N15, N14); read the migration notes.**

### Fixed

- Give oidc_refresh its own guard and resolve the tenant once (#115)

- Key the oidc_refresh single-flight per refresh token (#115)

- Inline PEM and PEM bytes as custom_ca on the REST path (#114)

- Validate custom_ca and harden the JWKS origin check (#114)

- Review follow-ups for the JWKS custom CA (#114)

- Trust custom_ca and the mTLS identity on the JWKS fetch (#114)

- OI-33 review round 3 (axiam#883)

- OI-33 review round 2 (axiam#883)

- OI-33 review round 1 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-33, axiam#883)

- Pin strict UTF-8 decode, move alignment changelog entry into 1.4.0 (OI-11 alignment, round 1)

- Align with contract 1.69 §8 (OI-11 alignment, axiam#882, axiam#883)

- JWKS outage window, real message shapes in consumer tests, doc wording (OI wave B, round 2)

- JWKS unknown-kid cooldown, consumer layout check, logout reasons, glue scheme check (OI wave B, round 1)

- Verify received bytes, remove unsigned opt-out, discard event, glue cookie clear (OI-11, #110, axiam#880, axiam#881, axiam#882, axiam#883)

- Bound login glue, safe return_to, access-token rules, roles claim, authz requester (SA-21, C6/C7/N14/N15/N2)

### Security

- **`custom_ca` accepted an unverified `ssl.SSLContext` (#114).** `custom_ca` was documented as a
  path or an `ssl.SSLContext` but never checked, so `AxiamClient(custom_ca=ssl._create_unverified_context())`
  built REST clients with verification off, a bypass CONTRACT.md §6 forbids. One rule now applies at
  construction (`AxiamClient`, `AsyncAxiamClient`, `JwksVerifier`, the Django `AXIAM_CUSTOM_CA`
  setting): `custom_ca` is a string (bundle path, CA directory or inline PEM), PEM `bytes` or an `ssl.SSLContext` with
  `verify_mode == CERT_REQUIRED` and `check_hostname` on; anything else is a `ValueError` that does
  not echo the value. A context cannot be combined with `client_cert`/`client_key` (the identity
  would land on the caller's own context). Inline PEM as `custom_ca` also works on the REST path now
  (httpx used to take the string as a file name and fail the first request); a CA directory keeps
  working, and PEM `bytes` are accepted as CONTRACT.md §6's example passes them. A `custom_ca` path
  that does not exist or cannot be read now fails when the client is constructed, not at its first
  request.
- **C7 — login CSRF in the "Login with AXIAM" glue.** `oidc_login_views` (Django) and
  `oidc_login_router` (FastAPI) kept the in-flight login keyed by `state` alone, so a callback
  loaded in a browser *other* than the one that started the login completed it and called
  `on_success` with the other account's tokens. The login now sets a random `__Host-axiam_oidc_bind`
  cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`, 600 s; `axiam_oidc_bind` without `Secure` on an
  `http://localhost` / `127.0.0.1` / `[::1]` `redirect_uri`, nowhere else) and stores its SHA-256 on
  the state entry (`OidcStateEntry.binding_digest`). The callback consumes the entry first, then
  compares the cookie in constant time; a missing or different cookie, or an entry with no digest,
  is the uniform `401` — no token request, no success callback. Every callback response clears the
  cookie. (CONTRACT.md §12.8 rule 1.)
- **C6 — open redirect after login.** The glue followed `return_to` unvalidated, so
  `/login?return_to=https://evil.example` ended on an attacker's origin after a genuine sign-in.
  Only a same-origin relative path (one leading `/`; no `//` or `/\` prefix; no backslash or
  control character) is stored and, again, followed; anything else is dropped and the callback
  falls back to `success_redirect` or the JSON summary. (§12.8 rule 3.)
- **N14 — purpose tokens as access tokens.** `JwksVerifier.verify_access_token`,
  `verify_with_proofs` and `verify_sender_constrained` (and so every FastAPI and Django guard) now
  refuse a header `typ` other than `at+jwt` (rule 10), any token whose claims contain `purpose`
  (rule 11: MFA challenge, MFA setup, WebAuthn state — signed with the access-token key and carrying
  no `aud`), and, as before, a header with no `kid` (rule 12: PyJWT's key client never fell back to
  "the only key", so this is pinned by tests, not changed). A header with no `typ` still passes.
  The ID-token, logout-token and SSF paths are untouched. (§10.1 rules 10 – 12.)
- **N15 — `require_role` authorized on OAuth scopes.** The FastAPI dependency and the Django
  middleware built the identity's `roles` from the token's `scope` claim, so any user signed in
  through a client registered for a scope named like a role passed that role's guard, and a real
  role holder whose token lacked the scope was refused. `roles` is now the token's `roles` claim
  and nothing else, and `require_role` fails closed (403) when it is absent. (§11.2 rule 11.)
- The cookie double-submit comparison (`fastapi` `_assert_csrf_valid`, Django `_is_csrf_valid`) is
  now over encoded bytes: `hmac.compare_digest` on two `str` raised `TypeError` for a non-ASCII
  header or cookie, turning a 403 into a 500.
- `MemoryOidcStateStore` is bounded (`max_entries`, default 10 000, oldest evicted first): the login
  route is unauthenticated and every call saves an entry.
- **AMQP — contract 1.69 §8 alignment (axiam#882, axiam#883).** `CONTRACT.md` and
  `testdata/v2_reference_vectors.json` (which gains `wire_json`) re-vendored. The `AuthzResponse`
  requester now reports the discard reason in the contract's normative order: a response with a bad
  signature that also lacks or mistypes `tenant_id`, `nonce`, `correlation_id` or `allowed` is
  `malformed` (it was `signature`), and a body with trailing whitespace is `malformed`, not
  `unsigned`. A delivery that arrives after `close()` is nacked without requeue, not decoded, and
  logs no event. The strict JSON parser refuses any trailing whitespace after `}` and invalid UTF-8
  before parsing. New tests feed the vectors' `wire_json` through the consumer and assert the
  producer emits it byte for byte. There is no lenient (unsigned-accepting) mode in this SDK, and
  none was removed here.

### Added

- **`axiam_sdk.amqp.AuthzRequester` — an AMQP authorization requester (N2, D-9; §8 "Signed
  authorization responses").** Publishes a signed `AuthzRequest` (fresh unpredictable
  `correlation_id` and `nonce`) on `axiam.authz.request` with a private exclusive auto-delete
  broker-named `reply_to` queue, and completes a `check(...)` only with the server's signed answer
  to *that* request: HMAC-SHA256 under the tenant subkey over the **received** bytes with the
  trailing signature member cut out (never a re-serialization), the decision decoded from those same
  bytes, `tenant_id` the requester's own, `correlation_id` and `nonce` matching an outstanding
  request. Anything else is nacked without requeue, logged, never an allow. Unsigned responses are
  always discarded (there is no opt-out; see "Removed"). Also `AioPikaAuthzTransport`, `AuthzDecision`,
  `AuthzTransport`, `build_authz_request`. Tests pin all four §8 vectors.
- `require_scope` — `axiam_sdk.fastapi.require_scope(verifier, tenant, *scopes)` and
  `axiam_sdk.django.decorators.require_scope(*scopes)`: a local check of the token's granted `scope`.
- `AxiamUser.scopes` (granted scopes) and `AxiamUser.roles_claim_present` (FastAPI and Django).
- `on_success_request` and `allow_return_to` on `oidc_login_views` / `oidc_login_router`:
  `on_success_request(tokens, entry, request)` receives the request that completed the sign-in
  (`on_success` keeps its two-argument signature); `allow_return_to(value) -> bool` may widen the
  `return_to` rule (consulted only for values the default rule refuses; a predicate that raises
  accepts nothing).
- `OidcStateEntry.binding_digest` (optional) and `MemoryOidcStateStore(max_entries=...)`.

### Changed

- **JWKS fetch (OI-33 review round 1).** `JwksVerifier` no longer follows redirects when it fetches
  the JWKS: a `3xx` is a failed refresh (the URL is used as configured). The fetch is bounded by the
  SDK's own 10 s timeout and runs on a single detached thread, never under the cache's lock: a
  verification whose held set is usable returns at once while a refresh is in flight, and only a
  caller with no usable key (cold cache, past TTL + 300 s, unknown `kid`) waits for it. Every
  TTL-driven refresh, successful or not, respects the 60 s window, so an advertised `max-age=0`
  costs one fetch per window, not one per verification; a clock that stepped back ends the window.
- **No blocking on the event loop (OI-33 review round 2).** The FastAPI dependency
  (`run_in_threadpool`), the Django async middleware path (`sync_to_async(thread_sensitive=False)`)
  and the async client's `verify_logout_token` and ID-token validation (`asyncio.to_thread`) run the
  synchronous JWKS verifier in a worker thread: an unknown-`kid` token or a cold cache on a slow
  endpoint no longer freezes the loop. The JWKS body is read against one overall 10 s deadline and
  capped at 1 MiB (a dripping or endless endpoint can no longer hold a refresh); UUID members must
  be in canonical 8-4-4-4-12 form.
- **JWKS fetch deadline (OI-33 review round 3).** The 10 s overall deadline now starts with the
  request and a timer closes the socket at it, so a server dripping response headers is abandoned
  too; `device_poll` validates off the event loop like the other token paths; the client's
  per-`jwks_uri` verifier cache is race-free under threads.
- **Event consumer decode (OI-33 review round 1).** Required members must be present and strings
  (`null` is refused), the server's `Uuid` members must be UUIDs, `issued_at` must be a full RFC
  3339 `date-time` with an offset, `key_version` fits a `u8`, and `NaN`/`Infinity` are not JSON
  (also in `AuthzRequester`). The discard event's text renders `routing_key` and `tenant_id` with
  `%r`, so a control character cannot forge a log line.
- Vendored `CONTRACT.md` re-synced to 1.69 (typed event consumer, byte-order-mark refusal, bounded JWKS
  stale-if-error and the wire-form clarification; axiam#883).

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Bound the distinct-token test and drop the unused exclusive guard (#115)

- Build the refused unverified context without the gated helper (#114)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

### Removed

- The AMQP authz requester no longer offers an opt-out for unsigned responses
  (`allow_unsigned_responses` and `AuthzDecision.unsigned`, added earlier in this unreleased cycle and never
  released): no AXIAM server sends one to a reply queue, so the option could admit only a forged
  response (CONTRACT 1.69 §8, server #881). The requester requires a 1.68 server.

### Fixed (follow-up review, OI-11; contract 1.69)

- **Back-channel logout token `kid` (axiam#880).** `verify_logout_token` selects the key by `kid`
  (CONTRACT §12.7.3 rule 1, 1.69): a token with no `kid`, or an unknown one, raises `AuthError` with
  `reason == "unknown_kid"` (a bad signature `invalid_signature`, a wrong `alg` `invalid_alg`, an
  expired token `token_expired`). Tests use a server-shaped token (header exactly
  `alg`/`typ: logout+jwt`/`kid`) against a two-key JWKS, and pin that §10.1 rules 10 and 11 do not
  apply to the logout and ID-token paths.
- **The event consumer verifies the received bytes (axiam#882, D-5).** `verify_hmac` no longer
  re-serializes (`json.dumps` escaped every non-ASCII character, so a genuine message containing one
  failed). The HMAC is computed over the delivery body with its trailing `hmac_signature` member cut
  out, and `consume(...)` hands the handler the object parsed from those same bytes. A duplicate or
  case-variant key, trailing content or a signature that is not the last member is nacked without
  requeue. New `axiam_sdk.amqp._hmac.verify_and_decode`.
- **Discard event (axiam#883, PYT-R1-1).** Every discarded authorization response logs one warning
  with `timestamp`, `exchange`, `routing_key` (the reply queue), `tenant_id` (the requester's own)
  and `reason`; never a signature, nonce or body member.
- **PYT-R1-2.** An unexpected exception while handling one reply delivery (a lone-surrogate `nonce`
  used to raise `UnicodeEncodeError`) no longer ends the consumer loop and shuts the requester down
  silently: it is logged by type, the delivery nacked, the requester keeps serving; the end of the
  reply queue is logged once.
- **GLUE-R1-5.** The binding cookie is cleared when the success hook, the state store or any
  unexpected error fails: the callback answers a generic `500` instead of raising (PYT-R1-4: the
  cookie clear wins over propagation to the application's exception handlers; see the README).
- **`Location` encoding (TYP-R3-1, Decision 7).** Both glues write the percent-encoded form of the
  redirect target themselves (`encode_redirect_location`): a stray `%` became `%25`, a lone
  surrogate U+FFFD, instead of whatever the framework's redirect helper did.
- **PYT-R1-5.** `OidcStateEntry.binding_digest` is excluded from `repr()`.
- Tests: PYT-R1-3 (the "signature not trailing" case renamed, a real one added), PYT-R1-6 (request
  type and both hooks in order), GLUE-R1-4 (state spent by a refusal; pinned, not a defect).

- **Unknown-`kid` cooldown (review round 1).** The JWKS verifier no longer disables PyJWT's cache on
  a forced re-fetch: the `kid` is looked up by hand, an unknown one costs at most one re-fetch per
  60 s window (the cache is refilled, not dropped), on the access-, ID- and logout-token paths
  (§12.4 rule 2, §12.7.3 rule 1). Logout reason codes are never `None`. The event consumer also
  refuses a validly signed message that is not an `AuthzRequest` or `AuditEventMessage` layout.

- **Typed consume (axiam#883, D-9, OI-33).** `consume(...)` takes the ONE signed type it consumes,
  `message_type="authz_request"` or `"audit_event"`, and checks the canonical bytes against that
  type's layout only: the other type's genuine, validly signed message is refused as `malformed`
  before the HMAC and before anything is decoded (also with a signature digit changed), and never
  reaches the handler. It no longer matches either layout. A verified body that does not decode
  (a member of the wrong JSON type, an `issued_at` that is not RFC 3339, a `nonce` that is not a
  UUID) is `malformed`; the nonce is recorded only after the decode and every gate pass.
- **Event-consumer discard event (axiam#883, D-8, OI-33).** For every discard `consume(...)` logs
  exactly one warning on its logger with `timestamp`, `exchange`, `routing_key`, `tenant_id` and
  `reason` (`malformed`, `unsigned`, `signature`, `key_version`, `stale`, `replay`, first that
  applies in CONTRACT §8 rule 4's order), as `extra` members and in the message; never a signature,
  nonce, key or body member. **API change (within the unreleased changes): `consume(...)` gains the required
  keyword-only `tenant_id`** (the tenant whose subkey the key is; what the event reports, never a
  value read from a body) beside `message_type`. `exchange`/`routing_key` are the delivery's own
  (the queue name when the transport reports none).
- **Byte-order mark and no escape (D-10, OI-33).** The first byte of a body must be `{`: a UTF-8
  byte-order mark (or whitespace, or any prefix) is `malformed`, never stripped, in the event
  consumer and in `AuthzRequester` (which previously accepted a validly signed body with a leading
  space and reported a prefixed unsigned one as `signature`). The consume callback catches anything
  an unexpected body could raise (the exception's type is logged), so the delivery loop continues.
- **JWKS stale-if-error, bounded (D-10, OI-33; CONTRACT §12.4 rule 2).** The `JwksVerifier` cache is
  its own instead of PyJWT's: the age runs from the last successful fetch (a `200` with at least
  one key, or a `304` to the conditional `If-None-Match` request); the TTL is `lifespan` or the
  response's `Cache-Control: max-age`, 300 s by default and **at most 300 s** (`lifespan=` above
  300 is clamped and emits one `config_clamped` event through the new `telemetry_hook=`; an
  advertised `max-age` is clamped silently). A failed refresh (transport error, other status,
  non-JWKS body, an empty key set) keeps the held keys and never moves the age; they verify until
  exactly TTL + 300 s, then every token is refused until a fetch succeeds. An unknown-`kid` refresh
  that fails refuses that token only; every failed attempt counts toward the 60 s window. Before, a
  refresh failure past the TTL refused every token at once and an empty set was adopted. A `keys` array with no JWK object (`[{}]`, `[0]`), a non-`200` 2xx and a clock that moved backwards are handled as a failed refresh / refresh due; an `ETag` with control characters or over 256 bytes is never stored; a failed first fetch also opens the 60 s window. The discard event reports the broker's `exchange` and `routing_key` as given (`""` included); the queue name stands in only when the transport reports none. JWKS entries are parsed individually: a well-formed JWK this SDK cannot use counts and is skipped.

- **JWKS fetch ignored `custom_ca` and the mTLS identity (#114).** `JwksVerifier` fetched the key
  set over the system trust store only, so a private-CA deployment could log in and call the API
  but every local token verification failed closed. `JwksVerifier` now takes `custom_ca=` (bundle
  path, inline PEM or a strict context, as the REST client's `custom_ca`, CONTRACT.md §6; the only public TLS input);
  the client's OIDC verifiers trust the session's `custom_ca` and, when it presents a §6.1 client
  identity, send it only to a `jwks_uri` on the client's own origin; the Django middleware reads
  `settings.AXIAM_CUSTOM_CA`. Server and hostname
  verification stay on; a verifier given no CA still refuses a private-CA endpoint.
- **`oidc_refresh` joined a refresh of a different token (#115).** The §12 `oidc_refresh`
  single-flight (`AxiamClient` and `AsyncAxiamClient`) held one slot per client, so a call with
  refresh token B made while token A was refreshing (or inside A's publish-before-vacate window)
  joined A's burst and returned A's token set; B was never sent. The coalescers are now keyed by a
  SHA-256 digest of the resolved tenant UUID in lower-case hyphenated form (the argument or the client's default, so an explicit
  tenant equal to the default and an omitted one are one flight) plus the refresh token
  (CONTRACT.md §9, §12.3 rule 4); `scope` is not part of the key: callers of the same token
  still collapse into one wire call and keep rules 6a-6d per key, a different token gets its own
  wire call and its own result, a key's slot is removed once vacated, and the raw token is never a
  map key, logged or placed in an error. `refresh()` (the session's own token) is unchanged.
  `RefreshGuard.run_exclusive_sync`/`run_exclusive_async` (unreleased, never public API, and the
  async one parked an executor thread on an unbounded lock acquire) are removed.
  `oidc_refresh` no longer runs under the cookie-session refresh guard: the per-token coalescer is
  its own guard, so a different token never waits on another's flight (§9 rule 7) and no executor
  thread is parked on a lock. The async client could deadlock once more distinct tokens were
  refreshed at once than the default executor has threads; that is fixed. The tenant is resolved
  and canonicalised once and used for both the key and the wire `tenant_id`; a `tenant_id` with a
  trailing newline is now an `AuthError`.

### Migration notes

- **`require_role` (N15).** Add the **`roles` scope** to what you request (`oidc_begin(scope="openid
  roles")`, and have an administrator add `roles` to the OAuth2 client's registered scopes); without
  it every `require_role` is a 403. If you used `require_role("x")` as a stand-in for "the client was
  granted scope x", switch to `require_scope("x")`. Code reading `user.roles` now sees role names,
  not scopes; read `user.scopes` for the latter. `roles` is a snapshot taken when the token is
  minted (stale for at most one access-token lifetime); `require_access` remains the live check.
- **Login glue (C7).** Nothing to change if you pass no store or use `MemoryOidcStateStore`. **A
  custom `OidcStateStore` must persist `OidcStateEntry.binding_digest` and return it unchanged** (it
  is an optional dataclass field; a store that rebuilds entries from a fixed column list refuses
  every sign-in after the upgrade). Sign-ins in flight across the deploy fail once and restart. The
  callback must be reached by the same browser that hit the login route, over the scheme the cookie
  needs: `https:` for `__Host-axiam_oidc_bind`; a plain-HTTP non-loopback `redirect_uri` never works.
  Create your session in `on_success_request` (it receives the request) instead of reaching for
  ambient context.
- **`return_to` (C6).** A `return_to` that is not a same-origin relative path is dropped. If your
  application redirects to another of your origins after login, pass `allow_return_to=` an
  allowlist predicate.
- **Access-token guards (N14).** A token whose header says `typ: JWT` — an access token minted by a
  server older than 1.67 — is refused until its holder refreshes (at most one access-token lifetime,
  15 minutes by default). Test fixtures that mint access tokens should set `typ: at+jwt` (or no
  `typ`). A token carrying a `purpose` claim is never an access token.
- **AMQP `consume(...)`.** It now dispatches only the `AuthzRequest` and `AuditEventMessage` v2
  layouts (members in the CONTRACT §8 order); any other validly signed shape (a
  `CacheInvalidationMessage`, an `AuthzResponse`) is nacked without requeue.
- **AMQP `consume(...)` signature.** Pass `tenant_id=` and `message_type=` (`"authz_request"` or
  `"audit_event"`); run two consumers to read both types. A body with the other type's layout, or
  one that starts with anything but `{`, is nacked as `malformed` and logged (see Fixed).
- **`JwksVerifier(lifespan=...)`.** The default is now "the response's `max-age`, else 300 s" and
  the value is capped at 300 s (it was passed to PyJWT uncapped). The refreshed keys are no longer
  kept in `verifier._client.jwk_set_cache` (private; the cache is `JwksVerifier`'s own).
- **AMQP.** Nothing else changes for `consume(...)`. If you publish `AuthzRequest` yourself and read
  `axiam.authz.response`, move to `AuthzRequester`; the shared queue is where another tenant's
  answers, and any principal's forgeries, arrive.

## [1.3.1] - 2026-11-11

### Changed

- Maintenance release — no notable changes since v1.3.0.

## [1.3.0] - 2026-11-08

### Changed

- Pin grpcio-tools to exactly 1.78.0 for the stub drift-check

## [1.2.5] - 2026-11-07

Contract 1.66 (axiam 5f9d079; §34.10), on top of contract 1.65 (axiam 76d35d9, `openapi.json`
1.2.0). The release number is the maintainer's; the package version is unchanged here.

### Added

- **Contract 1.66 re-sync.** `CONTRACT.md`, `openapi.json` (spec digest
  `sha256:09419a6e…`) and `management-registry.json` re-vendored byte for byte; `proto/` is
  unchanged and the §27 layer regenerates identically (202 operations). **No API change**:
  the optional `reauthenticate` start input (§12.1 rule 12c) is not ported.
- A test confirming §12.1 rule 12b (#837): the `axiam_fed_bind` cookie an `sso_start`
  response sets is presented on the following `sso_complete` of the same client and absent
  from a second client's (`tests/test_oidc_sso.py`). No §4 change was needed.
- **Native sign-in with a provider ID token (CONTRACT.md §37).**
  `login_with_provider_id_token(provider, id_token, nonce, *, scopes=None, resource=None,
  tenant_id=None, configuration=None) -> OidcTokenSet` on both `AxiamClient` and
  `AsyncAxiamClient`: one `POST /oauth2/token` with
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`, for an app that holds
  the ID token Google, Apple or Facebook's native SDK produced. `provider` (UUID or slug) and
  the **raw** `nonce` are sent verbatim; `id_token` and `nonce` accept `str` or `SecretStr`;
  no `openid` is added; empty inputs are a `ValueError` and a slug-only client an `AuthError`,
  both before any request; the call is never retried, `invalid_grant` is surfaced as the
  server's generic `OAuthProtocolError` and not refined, and neither the provider token nor
  the raw nonce is logged, kept or put in an error. A returned ID token is validated under
  §12.4 with the raw nonce. Like `login_client_credentials` and `device_login`, the token
  set is returned, not adopted.
- **`native_nonce() -> ProviderNonce`** (§37.4): a synchronous, network-free pair on both
  clients - `raw` is 32 CSPRNG bytes in unpadded base64url wrapped in `SecretStr`, `hashed`
  is `SHA-256(raw)` as 64 lower-case hex characters. `ProviderNonce` is exported from the
  package root.
- **`idp_hint` on `oidc_begin` and `oidc_par`** (§12.1, §26.2 rule 8): emitted as the query
  parameter `axiam_idp_hint` (once) on the authorization URL, and carried in the **pushed
  body** under PAR, never in the `request_uri` redirect. Validated for emptiness and length
  (256 bytes) only, with `ValueError`; there is no `kc_idp_hint`.
- Tests: the thirteen §37.9 tests, the five `idp_hint` tests, and the §9 confirmation that
  a mocked `400 invalid_grant` on `oidc_refresh` is one wire call whose error every
  concurrent waiter receives, with the spent token never presented again.

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- Re-vendored `CONTRACT.md` (1.65), `openapi.json` (1.2.0) and `management-registry.json`
  byte for byte, and regenerated the §27 management surface: `default_idp` on
  `CreateOAuth2ClientRequest`, `OAuth2ClientResponse` (and the update form),
  `native_login` (`NativeLoginTrustRequest` / `NativeLoginTrustResponse`) on the federation
  config types, `TokenRequest.provider` / `id_token` / `nonce`,
  `PushedAuthorizationRequest.axiam_idp_hint`, and `refresh_reuse_response` on the settings
  bodies (`OAuth2Policy`, `SetOrgSettings`, `TenantSettingsOverride`). `settings.set_org` is a
  `replace` operation and the member is optional, so a `SetOrgSettings` built without it
  moves an organization on `refuse` back to `revoke_session`; this SDK has no composed
  read-before-write form for organization settings, so carry the member over from the
  `SecuritySettings` you read. The registry is unchanged at 202 operations in 29 namespaces.
- **Server behaviour to know about:** a replayed refresh token now ends the session
  server-side by default (`oauth2.refresh_reuse_response = revoke_session`): `invalid_grant`
  on `oidc_refresh` means the session is over. The SDK's single-flight guard already
  prevents it from causing this and it never retries that token; no SDK code changed.
- **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`,
  `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or
  later**: `FederationConfigResponse.native_login` is required from 1.2.0, and a response
  from an older server fails to decode (a pydantic `ValidationError`).
- **`oidc_par` pushes the begin URL's hint (D-N36, §26.2 rule 8).** With no `idp_hint`
  argument, the `axiam_idp_hint` that `oidc_begin(idp_hint=...)` put in the request's URL is
  pushed in the PAR body; the `oidc_par` argument wins when both are set.
- Re-vendored `CONTRACT.md` (1.65 as amended 2026-10-31, sha256 `95ee87ba...359529`).

- re-vendor openapi.json and the management registry (axiam 1.2.3)

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Source compatibility

- `FederationConfigResponse` gained the required member `native_login`; code that builds one
  (test fixtures, mocks) must supply it. Every other regenerated member is optional.

### Fixed

- **Route-level `429` on `/oauth2/token` (C165-01).** AXIAM's limiters answer
  `429 {"error":"rate_limit_exceeded"}` (optionally with `"retry_after":N`) and no
  `error_description`; the token mapper required one, so `login_with_provider_id_token`,
  `oidc_exchange`, `oidc_refresh` and `login_client_credentials` raised `NetworkError` and
  dropped `Retry-After`. They now raise `OAuthProtocolError(rate_limit_exceeded)` with
  `retry_after_ms` (any status whose body has an `error` member is read that way, §12.3 rule 3).
- **A `3xx` from an `/oauth2/*` POST is a `NetworkError` whatever its body (C165-25).** The
  shared `/oauth2/*` error mapper read the body before the status, so a redirect answer
  carrying `{"error": ...}` surfaced as `OAuthProtocolError`; it now checks the status first
  (§12.1 rule 3). No redirect was ever followed.

- Contract 1.65 review sweep 2 (C165-25)

- Contract 1.65 review findings (C165-01, -04, -08, -11)

## [1.1.3] - 2026-10-29

### Breaking changes

- **Python 3.10 is no longer supported; the floor is now 3.11.** `requires-python`
  moves from `>=3.10` to `>=3.11` and the `Programming Language :: Python :: 3.10`
  classifier is dropped. Python 3.10 reached end of life on 2026-10-31 and receives
  no further security fixes, and aio-pika 10 (the current AMQP line) no longer
  installs on it. On 3.10, `pip` keeps resolving to axiam-sdk 1.1.2, the last
  release that supports it. The SDK's own API is unchanged.

### Added

- **Python 3.15 is a supported and CI-built interpreter.** The classifier
  `Programming Language :: Python :: 3.15` is added, and the newest leg of the
  floor + newest gating matrix (D-18) moves from 3.14 to 3.15 (GA 2026-10-09).
  The matrix is now `['3.11', '3.15']`. `tests/test_language_version_policy.py`
  checks it against the classifiers.

### Changed

- **Dependency ranges widened to the current releases.** `grpcio` and the dev
  `grpcio-tools` go from `<1.85` to `<1.86` (1.85.0). `aio-pika` goes from
  `==9.6.*` to `>=9.6,<11`, so aio-pika 10.x is accepted and an application
  pinned to 9.6 still resolves. The gRPC stubs are unchanged and still generated
  by `grpcio-tools` 1.78 against the `>=1.78` runtime floor. The docs build moves
  from Sphinx `~=8.1` to `~=9.2`.
- The dev-only `tomli` backport is removed, since `tomllib` is in the stdlib from
  3.11. Ruff now targets `py311`, which rewrites `datetime.timezone.utc` to
  `datetime.UTC` and `asyncio.TimeoutError` to `TimeoutError`. Both are the same
  objects, so behaviour does not change. `UP042` (`(str, Enum)` -> `StrEnum`) is
  ignored on purpose, because it would change what the public `WebauthnFailure`
  and `SetFailureReason` members render as through `str()` and `format()`.

- Use inspect.iscoroutinefunction instead of the asyncio alias

- Accept grpcio 1.85, aio-pika 10 and Sphinx 9

- Raise the floor to 3.11 and cover Python 3.15

- Bump pypa/gh-action-pypi-publish from 1.14.2 to 1.14.3

- Bump actions/setup-python from 7.0.0 to 7.1.0

## [1.1.2] - 2026-10-23

Contract 1.64 (axiam `356a6da`, the platform PR #793 merge; `CONTRACT.md`
from `b3f8687`, the 1.64 text as amended twice on 2026-10-23, no version change): `CONTRACT.md`,
`openapi.json` and `management-registry.json` are re-vendored byte for byte (`proto/` is
unchanged). A **patch** release: **no source-breaking change** -- the one new public member
is the optional `OAuthProtocolError.retry_after_ms` (default `None`), and the polling loop
now waits where it used to raise, which no caller's types see. Had a type or signature
changed incompatibly, it would be recorded here and the minor bumped instead.

### Fixed

- **A `429` on a device-code poll is waited out, decided by the status** (CONTRACT §14.2 rule
  9, contract 1.64 as amended; C164-01, C164-04). `device_login` (sync and async) no longer
  raises on it: the loop waits the `Retry-After` as a minimum, capped at the `expires_in`
  deadline, counts the wait as one interval, does **not** raise the interval (only the `400
  slow_down` does) and polls again. This holds for the server's own body, `{"error":
  "rate_limit_exceeded"}` with no `error_description` (before this fix the SDK read it as a
  `NetworkError` and re-polled at the plain interval, ignoring `Retry-After`), for a bodiless
  `429`, and for a `429` whose body says `slow_down` or anything else. A single `device_poll`
  still raises, now always an `OAuthProtocolError` with `error == "rate_limit_exceeded"` and
  `retry_after_ms` set from the header. Behaviour change for a caller of `device_poll` that
  caught the old `NetworkError` on a `429`: catch `OAuthProtocolError` (an `AuthError`).
  Tested per §14.6 against a recorded sleep, with the server's own bodies.
- **A `5xx` on a device-code poll never ends the grant, whatever its body** (§14.2 rule 6;
  C164-03). AXIAM answers a token-endpoint fault `500 {"error": "server_error", ...}`; the SDK
  read the body first, raised a terminal `OAuthProtocolError` and lost an approved grant. The
  status is now read first and a `5xx` is the §2 `NetworkError` the loop retries.
- **The device poll is retried under §16 inside the attempt** (§14.2 rule 6, §16.1, §16.2;
  contract 1.64 amended again, C164-25): `device_poll` makes up to three requests on a `5xx`
  or a transport failure (a raw `httpx` transport error is now a `NetworkError`, which the
  loop treats as non-terminal), never on a `429` -- the wait for that is the loop's. With
  `retry_enabled=False` it makes one request per poll.
- **The replay after a `401` refresh carries the refreshed session** (§9.3, §3; C164-26,
  pre-existing): `_retry_after_refresh_sync`/`_async` copied the original request's `Cookie`
  header, which `httpx` keeps over the jar, so the replay sent the expired `axiam_access` and
  the old `axiam_csrf` beside the new `X-CSRF-Token` and a refresh that had succeeded still
  ended in `AuthError`. The header is no longer copied; the jar's fresh cookies are merged
  and a PAT/bearer replay keeps `Cookie: ""`. Affects `check_access`, `batch_check` and every
  management call that met an expired access token.
- **The in-poll §16 retry never goes past the grant's deadline** (§14.2 rule 4, §34.2 P10;
  C164-36). `retry_sync`/`retry_async` take an optional `deadline` (seconds left); a retry whose
  full wait -- jittered backoff floored at `Retry-After` -- would reach it is not taken and the
  failure is re-raised, so `device_login` (and `ciba_await`, which shares the runner) send nothing
  at or after `expires_in` and raise `expired_token`. The retry sleeps on the injected clock in
  `ciba_await`. A bare `device_poll`/`ciba_poll` keeps the unbounded §16 budget.
- **A `5xx`'s (and a retried `408`/`429`'s) `Retry-After` is honoured as a floor by every §16
  retry** (§16.1; C164-37, pre-existing): `NetworkError` now carries `retry_after_ms`
  (`None` when absent) and the runner reads it, clamped at one hour. Before, no `NetworkError`
  ever carried it, so `check_access` met a `503` + `Retry-After: 120` with a 0.07 s wait. This
  adds a public attribute to `NetworkError`; it is optional and defaults to `None`, so it is
  not a source break.
- Tests and text (C164-38, C164-41): the async transport-failure case, a transport case and a
  retry-off case through `device_login`; the README and the `device_poll`/`device_login`
  docstrings say the poll is §16-retried inside the attempt and bounded by the deadline; the
  contract-1.62 comment in `test_d5_conformance.py` now has a test behind it.
- **A `5xx`'s `Retry-After` survives a declined in-poll retry** (§16.1; C164-48): when the
  runner declines a retry because the floor reaches the deadline, `device_login` and
  `ciba_await` now take that `Retry-After` as the floor of their next wait (the grant ends at
  once if it reaches `expires_in`) instead of polling again at the plain interval -- `Retry-After:
  120` on a 30 s grant is one request, not one per interval. Tests: the async `ciba_await` clock
  case; the README states the one-hour `Retry-After` clamp.
- **`ciba_await` also waits a `429`'s `Retry-After`** (§33.7 rule 5; C164-54): the carry above
  covers any non-terminal failure that carries `retry_after_ms`, a `429 rate_limit_exceeded`
  included, which `ciba_await` previously ignored (it polled again at the interval). The carry
  is one-shot and never shortens the interval. The `ciba_await` and `device_login` docstrings say
  so. Test: `503`+`Retry-After: 1` x3, `429`+`Retry-After: 30`, pending, `200` waits
  `[5, 1, 1, 5, 30, 5]` on the injected clock.
- **The `device_login` deadline is a clock** (§14.2 rule 4; C164-05): `expires_in` runs from
  the moment `device_authorize` returns, so slow round trips, slow `5xx` answers and the
  `on_user_code` callback count against it and no poll is sent after it (the schedule keeps
  the sum-of-waits bound too, so a faked sleep still ends the grant).
- **An explicit PAT on `/uma2/*` travels without session state** (C163-14): the five
  `uma_*_resource` operations and `uma_request_ticket` send `Cookie: ""` and no
  `X-CSRF-Token` whenever the request carries a caller-passed `Authorization`, adopted
  credential or not. After a cookie `login()` they used to send the PAT **and** the session
  cookies; the server reads the cookie first, ran the call as the user and refused it `403`
  (CONTRACT §20.2 rule 1). `_Session._prepare_request` adds no CSRF header to a request whose
  `Cookie` is the explicit empty string.

### Changed

- The §14.6 (1.63) cookie/CSRF test now signs in through a mocked `login()` that sets
  `axiam_access`, `axiam_refresh`, `axiam_csrf` and returns `X-CSRF-Token`, runs the three
  `/oauth2/*` calls, then a management `POST` asserted to carry the cookie and the CSRF
  header (C163-08). The C162-07 §27.9 test covers both members, asserts `"future"` is never
  re-sent and that `apply` of an unchanged manifest writes nothing (C163-09). The
  `_apply_bearer_credential` docstring no longer says "the PAT alone" without the condition
  (C163-18).

### Notes

- C163-10 (the unknown open-enum value in the refusal message) is not in this issue: the
  Python refusal already names the member and the value.

## [1.1.1] - 2026-10-20

Contract 1.63 (axiam `d919ba0cc`, the plan branch `claude/release-1.1.1`): `CONTRACT.md`,
`openapi.json` and `management-registry.json` are re-vendored byte for byte (`proto/` is
unchanged). A **patch** release: **no source-breaking change** -- the 1.63 spec makes
`DeviceAuthorizationRequest.client_id` optional, but this SDK models no such request type
(`device_authorize` takes the client from its configuration), so nothing here changes
type. The spec digest is now `443c9d39...` (`info.version` 1.1.1).

### Fixed

- **A profile read with an open-enum value this SDK does not know is no longer re-sent by
  an `Update`** (C162-07; CONTRACT §27.6.2 item 4). When a manifest changes another member
  of a network profile and does not state the member the read returned as unknown
  (`termination_action` or `service_type`), `plan` and `apply` raise a `ValidationError`
  naming the member and the value, before any write. A manifest that states the member
  resolves it; a `Create` and a `NoChange` are never refused for it.
- **A stated `termination_action: None` is refused at `plan`** (C162-08), with zero wire
  calls: the member has a server default, so a manifest has no "none" for it and the
  profile could never converge (§27.6 rule 6).
- **An explicit PAT wins over an adopted credential on `/uma2/*`** (#100): the
  `uma_*` protection calls now authenticate as the PAT the caller passed, not as the device
  credential `authenticate_device()` adopted.
- **No session cookie and no `X-CSRF-Token` on `/oauth2/*`** (#100; CONTRACT §6.1 rule 11,
  §12.1 rule 3, §14.6, contract 1.63): a client holding a login session no longer sends its
  `axiam_*` cookies or CSRF header to the device-authorization, token, introspection,
  revocation, PAR or CIBA endpoints. Behavioural only; `X-Tenant-ID` is still sent.

### Notes

- Contract 1.63's optional AMQP audit-producer refusal of the reserved `tenants.` / `gdpr.`
  actions (§8) does not apply: this SDK ships no helper that builds or signs an `AuditEventMessage`
  (it has an AMQP consumer and a reactor runtime), so there is nothing to refuse before
  publishing.
- This SDK generates no DPoP proofs, so the 1.63 key-lifetime / `invalid_grant` rule for
  proof generators (§21.7.4) has nothing to bind here.

## [1.1.0] - 2026-10-16

Contract 1.62 (axiam `d25413506`, the plan branch `claude/release-1.1.0`), which carries
contract 1.61 with it: **1.0.1 was never tagged**, so the 1.61 entries below ship in this
release and this section is the one change log of both. `CONTRACT.md`, `openapi.json`,
`management-registry.json` and `proto/` are vendored byte for byte from that commit
(`proto/` is unchanged, so the gRPC stubs are too).

**Source-breaking changes in this SDK: none.** Contract 1.61's record is wire-additive and
source-breaking in the Rust, Java, Kotlin and PHP SDKs; contract 1.62's request `user_id`
loses its UUID type in Rust, Go, Java, Kotlin and C#. Neither applies here: this SDK's
request `user_id` has been a plain `str | None` since it was added. Two type-level widenings
are listed under *Breaking changes* below for code that matches exhaustively.

### Breaking changes

- **`PlannedAction.target` gains `network-policy`, `network-segment` and `network-profile`**
  (type-level only). A `match` on the `Target` literal that is exhaustive (with
  `assert_never`, or a type checker enforcing it) adds the three cases; no existing member
  moved or was removed. *Migration:* handle the new members or add a default arm.
- **A client built with a `client_secret` now sends it at `device_authorize` and at every
  poll** (contract 1.62, §14.1, replacing 1.60's "MUST NOT send `client_secret` on it"). A
  confidential client that holds the device grant and sends no credential is refused by a
  1.1.0 server with `401 invalid_client`, so this is the behaviour the upgrade needs, not one
  to opt out of. A client built with no secret (a public client) is unchanged.

### Added (contract 1.62)

- **The `network` management namespace** (§36, §34.6 item l): `client.network` and
  `client.management.network`, on both clients — twelve generated operations
  (`list_segments`, `create_segment`, `get_segment`, `replace_segment`, `delete_segment`,
  `list_profiles`, `create_profile`, `get_profile`, `replace_profile`, `delete_profile`,
  `get_policy`, `replace_policy`) and their models (`NetworkSegmentResponse`,
  `NetworkReplyProfile`, `NetworkReplyProfileInput`, `NetworkPolicyResponse`, the create and
  replace requests, and the open enums `NetworkSegmentKind`, `RadiusServiceType`,
  `RadiusTerminationAction`). **202 operations across 29 namespaces.** The decision route
  `POST /api/v1/network/decide` is excluded by name and has no method (§27.0, §36.11).
  `delete_segment` and `delete_profile` take the `version` as an `int`; the generator now
  types an integer query parameter as `int` and sends its decimal text.
- **`ConflictError.reason_code`** (§36.3 rule 2, §36.4): the `409` body's `reason_code`
  member, verbatim (the vocabulary is open), `None` when the server sent none. It is never
  read from the message.
- **`network` in the manifest** (§27.6.2, §34.6 items n, u, v, w): `ManagementManifest(network=
  NetworkSpec(policy=, segments=, profiles=))` with `NetworkSegmentSpec`, `NetworkProfileSpec`,
  `NetworkPolicySpec` and the `UNSET` sentinel for an unstated member. Natural keys: a
  segment by site + kind + name (`kind` is the wire spelling `access` | `quarantine`), a
  profile by its segment, the policy a singleton. Order: policy, segments, profiles, after
  everything else. `plan` issues `GET`s only (`get_policy`, `list_segments`, `list_profiles`,
  walked to exhaustion) and judges every stated member on the value as read — a stated
  `session_timeout_secs` above the cap is an `Update` whose `apply` the server refuses with
  `403`, reported as given with `apply` stopped and nothing retried or lowered; `filter_ids`
  compares as a set and is sent in the stated order; a repeated Filter-Id, a repeated natural
  key and a profile naming no segment are refused before any request. The replacement body is
  built from the read (unstated members carried, a stated `None` left out, the profile's
  dictionary carried), the profile's `segment_version` is the version of this `apply`'s own
  segment write, and a `409` is that action's failure with `StepOutcome.reason_code` and
  `ManifestFailure.reason_code`. `define_manifest` accepts `network=`. A manifest that states
  only `network` no longer reads the six tenant-shape listings.
- **`management.ssf_stream_edit(stream, changes)`** (§32.2, item e): the change-taking
  read-modify-write form for `ssf.update_stream`. It applies `changes` (a mapping of
  `SsfStreamInput` member names) to the read, sends `events_requested` and
  `expected_updated_at` as read (the server's own string; `[]` stays `[]`), and cuts
  `events_requested` to a lowered `events_allowed`. An `events_requested` named in `changes`
  is sent as given; an `expected_updated_at` of `None` drops the condition; an unknown member
  name is refused locally with no request. §32.8 test 7.
- **Tests**: `tests/management/test_network.py` (§36.8), `tests/management/test_network_manifest.py`
  (§27.9 "Manifest, `network`"), `tests/test_device_grant_client_auth.py` (§14.6),
  `tests/test_contract_162.py` (§27.11 rule 5) and §32.8 test 7 in `tests/management/test_ssf.py`.

### Changed (contract 1.62)

- **The device grant authenticates its client** (§14.1 rule 2, §14.2 rules 5 and 8, §14.6;
  §34.6 items m and t): `client_secret` in the form body at both endpoints — for a
  `client_secret_basic` registration too, since no `Authorization: Basic` is ever sent to an
  `/oauth2/*` route (§12.1 rule 3) —, the §6.1 certificate presented on both, no credential
  for a public client, `client_id` on every poll. A `401 invalid_client` from either is an
  `OAuthProtocolError`, sent once, never refreshed, terminal inside `device_login`. This SDK
  has no `private_key_jwt` assertion and generates no DPoP proof (§21.7.3), so those two forms
  are not applicable; the server's `invalid_client` is surfaced for a client that needs them.
- **`ssf_stream_input`'s documentation names the caller's duty** (§32.2): it cannot know that
  the caller will lower `events_allowed`, so the cut of `events_requested` is the caller's —
  or use `ssf_stream_edit`. **`update_stream`'s documentation states the three meanings of
  `events_requested`** (absent resets, `[]` is none, a list is stored as given and refused
  outside `events_allowed`) and the defaults of the omitted members (item h).
- The prose counts follow the registry: 202 operations, 29 namespaces, 26 paginated.
- **Contract 1.62 corrections re-vendored (axiam `d25413506`) and no session bearer on
  `/oauth2/*`** (§6.1 rule 11, §12.1 rule 3, §14.6; review finding C162-05): `CONTRACT.md`,
  `openapi.json` (version 1.1.0, digest `sha256:cf0fc71c...59a7`) and `management-registry.json`
  are byte for byte from `d25413506` (`proto/` unchanged). An adopted credential
  (`authenticate_device()`, a client-credentials adoption) is no longer sent as
  `Authorization: Bearer` to any `/oauth2/*` request -- `device_authorize`, `device_poll`, the
  token requests, `introspect`, `revoke` -- on the sync and the async client; the endpoints read
  none, and the client authenticates itself in the form body. Every other REST request still
  carries it, and a `registration_access_token` handed to one registration call is unchanged.
  Tests: `tests/test_no_session_bearer_on_oauth2.py`.
- **`openapi.json` and `management-registry.json` re-vendored from axiam `e8722b668`** (release PR
  #716, the atomicity-race fixes): the spec documents the `409` responses (and `403`/`404` on the
  account-deletion cancel) the server gained; digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`. `CONTRACT.md` and
  `proto/` are unchanged, the generated management surface is unchanged
  (`scripts/gen_management.py --check` is clean) and no source changed.

### Notes (contract 1.62)

- **Already held, now asserted** (items f, g, i): an assigned `None` on `user_id` and
  `expected_updated_at` is dropped by `to_wire()` and never sent as `null`; `SsfStream.updated_at`
  is the server's own string and every helper sends it; the request `user_id` is a plain
  string, so a malformed value reaches the server and its `400` surfaces as `ValidationError`.
- **No pruning**: the manifest layer prunes nothing in any namespace, so §27.6.2 item 6 does
  not apply and nothing is ever deleted by a manifest.
- The contract's `CibaPendingList` item (d) is "SDK work: no"; not modelled, as before.

### Added (contract 1.61)

- **`Certificate.user_id`** (§27.11 rule 5): optional and nullable on `Certificate` and
  `GeneratedCertificate` — a UUID, `null` and an absent member all decode, the last two as
  `None`, never synthesised from `metadata` — and an optional request member on
  `certificates.generate` and `certificates.sign_csr`, sent exactly as given and absent when
  unset. An assigned `None` is dropped by `to_wire()`, never sent as `null`.
- **`SsfStreamInput.expected_updated_at`** (§32.2, §32.3 rule 4): optional, sent exactly as
  the stream's `updated_at` was read and absent when unset (an assigned `None` is dropped, as
  it now is on `ScimTargetInput.expected_updated_at`). A `409` on the update is a
  `ConflictError` and is not retried.

### Changed (contract 1.61)

- **`ssf_stream_input` sends `expected_updated_at`** — the read's `updated_at` — so a
  read-modify-write of a stream written since (a receiver's pause or narrowing) answers
  `409` instead of putting the old value back; unset it for the previous last-writer-wins.
  It already carried `events_requested` as read; `[]` stays `[]` (§32.2: absent would reset
  the receiver's narrowing to every allowed event).

### Notes (contract 1.61)

- `CibaPendingList.total_pending` and `truncated` (§33.3 rule 16) are not modelled: the type
  belongs to a console route no operation returns and no SDK drives.

## [1.0.0] - 2026-10-10

`axiam-sdk` 1.0.0 is the first stable release of the Python SDK for AXIAM. From this
version the public API follows Semantic Versioning: a breaking change waits for the next
major version. It ships two clients with the same surface, `AxiamClient` (sync) and
`AsyncAxiamClient` (async), over three transports — REST (`httpx`), gRPC (`grpcio`:
`AuthzGrpcClient` / `AsyncAuthzGrpcClient` for authorization checks, `get_user_info`,
`validate_token` and `introspect_token`) and AMQP (the HMAC-verified event consumer and
the reactor). It conforms to **contract 1.60**: CONTRACT.md §1–§13 and §12.7, §14, §15,
§17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33 and
§34, with §32.7 and §33.2 signed. `CONTRACT.md`, `openapi.json` and
`management-registry.json` are vendored byte for byte from axiam `8df0e11`; `proto/` is
unchanged. The changes below are those since `v1.0.0-beta17`.

### Breaking changes

- **An open-enum value or open-union arm this SDK does not know is no longer sent**
  (§29.2, §31.2, §32.2). It still decodes, but `to_wire()` — and so every management
  write — now refuses it locally with `axiam_sdk.management.ValidationError`, before any
  request, instead of sending it back. *Migration:* a read-modify-write that may carry a
  value from a newer server sets the field to a value this SDK lists (or upgrades the
  SDK) before writing; catch `ValidationError` where you do not control the value.
- **The §19 `TelemetryEvent` union gains `SsfUnjudged`** (contract 1.60, §19.1). A hook
  that ignores events it does not know is unaffected. *Migration:* a hook that matches
  the union exhaustively (`match` with `assert_never`, or a type checker enforcing it)
  adds a case for `SsfUnjudged`.

### Added

- **Contract 1.60 models** (§27.15, §31), from the regenerated §27 surface:
  - `ScimTargetInput.expected_updated_at` — sent on `scim_targets.update` exactly as
    given, the string unchanged, and absent when unset. `scim_target_input()` fills it
    with the `updated_at` it read, so an update another administrator overtook is a
    `409` (`ConflictError`, never retried) rather than a silent overwrite.
  - `window_minutes` on `CreateNotificationRuleRequest`, `UpdateNotificationRuleRequest`
    and `NotificationRuleResponse` — passed through as given and never clamped (the
    server answers `400` outside 1 – 1440); omitted when unset (the server stores 15).
  - `allow_sha1_signatures` on `CreateFederationConfigRequest`,
    `UpdateFederationConfigRequest` and `FederationConfigResponse` — sent only when set;
    a response from a server before 1.0.0, which lacks it, decodes as `False`.
  - `idp_metadata_signing_cert_pem` on the same three models — an optional, nullable
    string, sent only when set.
- **RFC 7592 client configuration** (§28.12): `read_client_registration`,
  `update_client_registration` and `delete_client_registration` on both clients, and
  `ClientRegistration` (tolerant decode; unknown members kept in `extra` and sent back on
  update). An update sends no list member the read did not carry.
- **Management namespaces `directory` (§30), `saml` (§29), `ssf` (§32) and `scim_targets`
  (§31)** — 190 operations across 28 namespaces. The contract's call-site rules are in
  each operation's docstring; `saml.parse_sp_metadata` refuses both-or-neither locally
  (`ParseSamlSpMetadata.from_url` / `.from_xml`); `ManagementModel.has_member()` tells an
  explicit `null` from an absent member; `set_directory_config`,
  `saml_service_provider_input`, `scim_target_input` and `ssf_stream_input` turn a read
  into a write. An open union (`ScimTargetAuth`, `ScimTargetScope`) decodes an unknown
  arm as `ScimTargetAuthUnknown` / `ScimTargetScopeUnknown`, which keeps its `type` and
  nothing else, renders for a log line, and is never sent.
- **The SSF receiver helper** (§32.7), `axiam_sdk.ssf`: `SsfReceiver` /
  `AsyncSsfReceiver` with `verify_set` and `poll`; `SetVerificationError` and
  `SetFailureReason` (with `push_error_code()`); `SetErr`; `SsfPollResult` with
  `unjudged` / `unjudged_error`; a pluggable `ReplayStore`, its coroutine twin
  `AsyncReplayStore`, and `MemoryReplayStore` (bounded in time, not in count); and the
  CAEP / RISC / SSF event-type constants. `poll` never keeps a `jti` it does not return
  (§34.2 P1, second form): it returns what it judged and lists the SETs a failed key
  fetch or an unavailable replay store left unjudged, unrecorded, for the transmitter to
  offer again. A `replayed` SET on a later poll is acknowledged, not reported (P2).
- **CIBA** (§33): `ciba_initiate`, `ciba_poll`, `ciba_await` and `ciba_handle_ping` on both
  clients; the signed request form (`CibaRequestSigner`, PS256 / ES256 / EdDSA, the
  caller's key and algorithm); the terminal outcomes `CibaAccessDeniedError` and
  `CibaExpiredTokenError`; an injectable `CibaClock` / `AsyncCibaClock`. A `5xx` on
  `ciba_poll` is transient whatever its body: a `NetworkError`, retried within the call
  and waited out by `ciba_await` (§34.2 P8). The deadline is anchored at
  `CibaInitiateResponse.received_at` (P10).
- **`SsfUnjudged`, the §19.1 `ssf_unjudged` telemetry event** (contract 1.60): emitted
  when `poll` returns leaving SETs unjudged, with the count and the category
  (`key_fetch` or `replay_store`) — never a `jti` — so an outage the caller cannot see in
  an error is visible.
- `OidcConfiguration` decodes the four revocation and introspection discovery members of
  §21.5 (`revocation_endpoint_auth_methods_supported`,
  `introspection_endpoint_auth_methods_supported` and the two
  `…_auth_signing_alg_values_supported`) as optional: a server before 1.0.0 omits them.
  It also decodes the four CIBA members and the seventh `mtls_endpoint_aliases` member,
  `backchannel_authentication_endpoint`, which an mTLS CIBA call honours (§21.3.1).
- `error_from_oauth2_response` gains `description_optional`, used by the §28.12 and §33
  operations: an `/oauth2` error body without `error_description` is still an
  `OAuthProtocolError` there. The existing §12 operations keep their mapping.

- Refresh scope, the four discovery members, inactive introspection (contract 1.60)

- Contract 1.60 models - expected_updated_at, window_minutes, the federation SHA-1 switch and metadata certificate, null clears

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infrastructure (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **`federation.update_config`: an explicit `None` clears** (§27.15 note 8). For the ten
  nullable members of `UpdateFederationConfigRequest` — `metadata_url`,
  `idp_signing_cert_pem`, `idp_metadata_signing_cert_pem`, `provider_slug`, the three
  `OAuth2` endpoints, `apple_team_id`, `apple_key_id`, `button_icon` — a member set to
  `None` is sent as `null` and clears the stored value, and a member left unset is not
  sent and stays as stored. The SDK always sent what the caller set; a 1.0.0 server now
  honours the `null` (before 1.0.0 it read most of them as absent). The rule is on each
  field's docstring and at both `update_config` call sites.
- **The package is stable**: the trove classifier is `Development Status :: 5 -
  Production/Stable`, and the README states conformance at contract 1.60.
- `oidc_refresh` documents that its result's `scope` is the response's, which may be
  narrower than the grant's (§12.1, contract 1.60); `introspect_token` documents that an
  account that may no longer sign in introspects `active: False`, returned and never
  raised, while `validate_token` reads no account (§1.1.1 rule 7).
- Token exchange (§15.2 rule 9): the README, the `token_exchange` docstring and
  `examples/token_exchange.py` obtain the `actor_token` from the same client's
  `login_client_credentials()`; a `400 invalid_request` for an actor token issued to
  another client surfaces unchanged, in one request.
- README (§8): a broker confirm is not evidence that AXIAM saw a message, and a
  minimal-profile server reads no AMQP queue.
- Documentation: the generated replacement docstrings no longer say every field of the
  body is required (the type decides); `scim_targets.create` states §31.3 rule 2's
  credential-to-URL binding, as `update` does; `ManagementMethod` dates `PATCH` to
  contract 1.54; the README counts the seven `mtls_endpoint_aliases` members.

- Refuse a tag whose version pyproject.toml and __version__ do not declare

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- actor_token from the same client's grant, AMQP minimal profile, changelog (contract 1.60)

- re-vendor CONTRACT.md at contract 1.60

- Contract 1.59 conformance statement and changelog

- Date PATCH to contract 1.54, not 1.58 (R-41, F-P15)

- scim_targets.create documents the credential's URL binding (R-29, F-P7)

- Generated replacement docs follow the types; seven mTLS aliases (R-28, F-P6)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests and read-modify-write (CONTRACT §31)

- Saml namespace required tests and read-modify-write (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- **A clean install could not verify EdDSA tokens.** The package depended on plain
  `PyJWT`, so without a dev extra there was no `cryptography`, and access-, ID- and
  logout-token verification and DPoP proof verification failed at runtime ("Algorithm
  not supported"). It now depends on `PyJWT[crypto]` and declares `cryptography`
  directly; SSF SET verification and CIBA request signing need it too.

- A replay store that cannot answer raises NetworkError; a batch keeps judging; ssf_unjudged telemetry (contract 1.60)

- A failed cold-cache JWKS fill counts toward the once-a-minute limit (contract 1.60 A3, B1 verify)

- An unknown union arm keeps its discriminator and nothing else (contract 1.60 A5)

- A None write-only secret is omitted, never sent as null (R-25, F-P9)

- An unknown union arm renders for a log line (R-21, F-P5)

- Poll never keeps a jti it does not return; async replay store (R-1, F-P2; R-41, F-P14)

- A 5xx on ciba_poll is transient whatever its body (R-11, F-P1)

- Require PyJWT[crypto] at runtime

### Security

- **A replay store that cannot answer is no verdict** (§34.2 P3, P4, contract 1.60). The
  store says so by raising — it must never answer `False`, which would read as
  `replayed` and be acknowledged, losing an event. `verify_set` then raises
  `NetworkError` with the store's exception as its `__cause__` and no reason code (an
  SDK error the store raised passes through, a `SetVerificationError` is wrapped too), the
  `jti` is not recorded, and nothing is accepted. In a `poll` batch the store is asked
  nothing more after its first failure: the SETs recorded before it are returned, that SET
  and every later one that verifies are unjudged, and a later one that fails verification
  is refused as usual (P1).
- **The SSF key cache cannot be turned into a fetch per SET** (§34.2 P6). The cache
  expires after 300 s (the contract's bound is 10 minutes); a failed fill and a failed
  refresh of an expired cache each count toward the once-a-minute fetch limit, so while
  the JWKS or discovery endpoint is down a SET within the minute makes no fetch and raises
  `NetworkError`, unjudged by `poll`. A successful fill or refresh does not count, so an
  unknown `kid` right after it is refetched once.
- **Secrets stay out of renderings.** `bind_secret`, `credential`, `authorization_header`
  and the RFC 7592 registration access token and client secret are `SecretStr`; a
  write-only secret set to `None` means "keep" and is omitted, never sent as `null`
  (§34.2 P12.3); a decoder that meets a secret member on a response drops it; an unknown
  union arm retains no member but its discriminator, whatever it is called (P12.1). The
  registration access token is sent only as a bearer, on a session-free transport (no
  cookie jar, no redirects), to the client's own origin; writes are never retried.

## [1.0.0-beta17] - 2026-09-25

### Added

- Metadata, two-shape role bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Validate_token / introspect_token (CONTRACT §1.1.1, §10.3, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Acting tenant** (§5.2 rule 1). `AxiamClient(acting_tenant=...)` /
  `AsyncAxiamClient(acting_tenant=...)` at construction, and
  `client.acting_tenant(tenant_id)` / `client.clear_acting_tenant()` on an
  existing client — Python's own handle idiom rather than the reference's
  builder method, since a Python client is already a plain value that can be
  shallow-copied. `acting_tenant(...)` returns a *new* handle sharing the
  session (cookie jar, refresh guard, decision memo) with the client it was
  called on; the original is unchanged, so two handles can act on two
  tenants at once over one session. `X-Axiam-Tenant` is sent on `/api/v1`
  REST requests of such a handle **only when set** — a client that never
  asks for it sends exactly what it sent before. Once a login result has
  reported the principal's reach, the on-client form refuses client-side
  (`AuthzError`, no wire call) unless the principal is `organization_level`,
  and refuses a tenant outside `reachable_tenant_ids`. "Reported the
  principal's reach" covers `login`, `verify_mfa`, `login_opaque`,
  `mfa_setup_confirm` and a forced WebAuthn setup alike — their responses
  all carry the same user object, so all five gate. A client holding no
  such result (a service account, an injected token, a WebAuthn
  *authentication*, an SSO sign-in, or the mTLS device login) sends the
  header regardless and lets the server's `403` answer — this is tighter
  than the Rust reference, which resets to unknown on OPAQUE and the setup
  flows too. The §17 decision-memo key includes the acting tenant.
  REST-only: the gRPC interceptor reads no acting-tenant metadata.

- **`authenticate_device()`** on both clients, the mTLS device login (§6.1
  rules 6-10): `POST /api/v1/auth/device`, no body, returns
  `DeviceToken(access_token: SecretStr, token_type, expires_in)`. Reachable
  only on a client built with `client_cert=`/`client_key=` — otherwise
  `AuthError` before any wire call. The token is adopted as the client's
  credential (`Authorization: Bearer`, cookie jar cleared and an explicit
  empty `Cookie` header sent) rather than living beside the jar, because the
  server reads the `axiam_access` cookie before `Authorization` and a
  leftover session cookie would otherwise win. No refresh token exists by
  design (D-6): a `401` on this credential, at login or later, is
  `AuthError` with no refresh attempt; a `429` is `NetworkError`, not an
  authentication failure, and is not retried. New example:
  [`examples/device_mtls_provisioning.py`](examples/device_mtls_provisioning.py).

- **gRPC `validate_token()` / `introspect_token()`** (§1.1.1, §10.3) on
  `AuthzGrpcClient` and `AsyncAuthzGrpcClient`, on the same channel and
  interceptor `check_access`/`get_user_info` already use. Every response
  field is modelled, including `cnf` as `TokenCnf | None` — absent and empty
  stay distinct. `TokenValidation.verify_possession(...)` /
  `TokenIntrospection.verify_possession(...)` apply CONTRACT.md §10.1 rule 9
  against caller-supplied evidence, delegating to the same
  `axiam_sdk._jwks.verify_token_binding` the local `JwksVerifier` uses — a
  gRPC-validating guard and a JWKS-verifying one never disagree about
  whether a token is a bearer token. A no-token call raises `AuthError`
  client-side, exactly like `get_user_info`.

- **`JwksVerifier.verify_with_proofs(token, *, expected_tenant_id,
  certificate_thumbprint=, dpop_thumbprint=)`**, the full §10.1 set
  including rule-9 evidence in one call, replacing the
  `verify_access_token()` + separate `verify_token_binding()` pairing the
  now-fixed default entry point made unsafe (see Breaking).

- **Manifest additions** (§27.6.1, §27.5 rule 5):
  - `ResourceSpec.metadata: dict[str, Any] | None`, sent on Create; on
    Update only when stated and it differs from the server's value as a
    whole-object JSON comparison, never a key-by-key merge — unstated is
    silent, matching every other field.
  - `RoleBinding = str | ScopedRoleBinding` on `GroupSpec.roles`,
    `UserSpec.roles` and the new `ServiceAccountSpec.roles`.
    `ScopedRoleBinding(role=, resource=, inherit=True)` is the object shape;
    a bare role key is unchanged and still compiles every existing
    manifest. One role bound twice to one subject — plain and scoped
    included — is rejected by `plan()`/`apply()` before any request, and so
    is a global role bound with `inherit=False`. A changed binding is
    unassign-then-assign (the server has no update endpoint for it),
    carries the server's `tenant_scope` across unchanged, and re-assigns
    the previous binding when the new assign fails — the step's outcome
    names whether the restore itself also succeeded. `inherit` reaches the
    wire only as `False`, so an inheritable binding's request body stays
    byte-for-byte what it was before contract 1.51.
  - `ServiceAccountSpec(key, name, description=None, roles=())`. Reconciled
    by `name`, which the server does not enforce uniqueness on: `plan()`
    fails, before any write, when a stated name matches more than one
    existing account. A `Create` outcome carries the one-time
    `client_secret` (`ApplyReport.client_secret(manifest_key)`) — set even
    when a *later* step of the same `apply` fails, because each step's
    outcome is recorded as it completes. `apply()` never calls
    `rotate_secret` to reconcile; a second `apply` against an unchanged
    tenant is `NoChange`.
  - `axiam_service_account` decorator, wired into `define_manifest` and
    `collect_manifest`.
  - `webhooks` stays unspecified in contract 1.51 and is **declined** — see
    Declined below.

- **Contract 1.51 model changes** (§27.13), from the regenerated surface:
  `SubjectAltNameDns` / `SubjectAltNameIp` (`SubjectAltName` is their
  union); `inherit` on `RoleGroupAssignment`, `RoleUserAssignment` and
  `RoleServiceAccountAssignment`, defaulting to `True` when absent from the
  wire (a server older than 1.51 omits it, and an inheritable assignment is
  what every assignment meant before the field existed); `RoleAssignment`
  gained an `.inherits` property reading the same way.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- C-12 conformance review (contract 1.52) — README and CHANGELOG

- C-12 conformance regression suite (contract 1.52 N4.7, N4.4, N5.3, N5.1, N4.5, N4.2)

- The acting-tenant gate records OPAQUE and the setup flows, as the code does

- The global-role refusal and plain-over-scoped rebind

- Contract 1.51 in README/CHANGELOG (acting tenant, device login, gRPC token, rule 9, manifest)

- Update grpcio requirement from <1.84,>=1.78 to >=1.78,<1.85

- Update grpcio-tools requirement

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#90) already implement. The README's conformance line
  moves to 1.52.

Contract **1.51**, the dogfooding remediation
([`claude_dev/dogfooding-findings-fix-plan.md`](https://github.com/ilpanich/axiam/blob/main/claude_dev/dogfooding-findings-fix-plan.md)'s
C-3 task; CONTRACT.md §1.1.1, §5.2 rule 1, §6.1 rules 6-10, §10.1 rule 9,
§27.6.1, §27.13). `CONTRACT.md`, `openapi.json` and `management-registry.json`
are re-vendored byte-for-byte from `ilpanich/axiam@56fbe44`; `proto/` was
already identical. The §27 surface (162 operations, up from 160) and the
gRPC stubs (`token.proto` added to `scripts/gen_grpc.sh`) are regenerated
from them.

### Fixed

- Acting_tenant() decides reach on UUIDs, not letter case (CONTRACT 1.52 N5.6)

- Refuse a malformed 200 on authenticate_device()

- A device credential's 401 surfaces the server's message, not the refresh guard's

- Withhold X-Axiam-Tenant and the bearer credential off-origin

- One acting-tenant gate per session, not per handle

- Release an adopted device credential on the next session

- Accept a held device credential for management's session check

- Withhold the jar on the device-login POST itself

- Expose a failed rebind's restore outcome as structured data

- JwksVerifier.verify_access_token enforces §10.1 rule 9 (contract 1.51)

- **`acting_tenant()` decides reach on UUIDs, not on letter case (CONTRACT 1.52 N5.6, C-12).**
  `reachable_tenant_ids` was matched with a plain string `in`. The UUID check accepts either
  case, and the server writes lower case, so an upper-case spelling of a tenant the principal
  does reach was refused client-side. Both sides are now compared in one canonical case.
  Pinned by `test_reach_is_decided_on_uuids_not_on_letter_case` and its twin
  `test_reach_still_refuses_an_unreachable_tenant_in_any_case`, in `tests/test_acting_tenant.py`.

- **`scripts/gen_management.py` generated `SubjectAltName` — an externally
  tagged `oneOf` (`{"dns": ...}` vs `{"ip": ...}`, no shared discriminator
  field) — as an empty class with no fields**, because the generator's
  `discriminated()` detector only recognised internally-tagged unions (a
  shared enum-valued tag). It emitted `{}` on the wire, which the server
  refuses. A new `externally_tagged()` detector fixes the generation; the
  regenerated `SubjectAltNameDns | SubjectAltNameIp` union is the "Added"
  entry above.

- **The same generator would have produced a required `inherit` field**,
  which fails to decode a role-side assignment listing from a server older
  than contract 1.51 (which omits it). `DEFAULT_TRUE_FIELDS` makes the
  generator emit `= True` for it instead, matching §27.13's S-10 rule 3.

- **A failed manifest role rebind reported the restore outcome only inside
  a free-text failure message, never as data** (CONTRACT.md §27.6.1: "If
  the assign fails, the SDK MUST attempt to assign the previous binding
  again ... and report both outcomes"). Every other SDK exposes this as a
  structured field (TypeScript's `restoreSucceeded`, Java's
  `StepOutcome.restored`, C#'s `RestoreSucceeded`, Rust's
  `BindingUpdateFailed { restore, .. }`); a caller here had to parse
  `"restored"`/`"NOT restored"` out of the exception string to branch on
  it. `StepOutcome` gains `restore_succeeded: bool | None` and
  `restore_error: str | None`, added additively (default `None`, so
  existing construction is unaffected) and populated only on a
  `rebind-role` step whose new assign failed; every other step —
  including a rebind that succeeded outright — leaves both `None`. Covers
  the sync and async manifest engines alike.
  (`tests/management/test_manifest_additions.py`:
  `test_a_failed_rebind_reports_restore_succeeded_as_a_structured_field`,
  `test_a_failed_rebind_whose_restore_also_fails_reports_restore_error`,
  `test_a_failed_rebind_reports_restore_succeeded_as_a_structured_field_async`.)

- **`authenticate_device()`'s own `POST /api/v1/auth/device` carried a
  prior session's `axiam_access` cookie.** The call builds its request
  straight from the shared httpx client (`_session.sync_client`/
  `_session.async_client`), whose cookie jar attaches any cookie left by
  an earlier `login()` on the same client at `build_request` time;
  `_apply_bearer_credential`'s belt-and-suspenders empty `Cookie` header
  only fires once a bearer token is already held, which is never true on
  the very call that is about to mint one. The server reads `axiam_access`
  before `Authorization` (CONTRACT.md §6.1), so a device login attempted
  right after a `login()` on the same client could silently authenticate
  as that earlier session's principal instead of the device's. The Rust
  reference (and the TypeScript, Java, Go, Kotlin, Swift, C and C++ SDKs)
  withhold the jar on this call with an explicit empty `Cookie`; this SDK
  now does the same, on both the sync and async client. A refused device
  login (401/429/transport error) already left the prior session's jar,
  gate and decision memo untouched — that was verified, not changed.
  (`tests/test_device_auth.py`:
  `test_the_device_login_post_itself_carries_no_stale_cookie`[`_async`],
  `test_a_refused_device_login_leaves_the_prior_session_untouched`[`_async`].)

C-12 conformance review, contract 1.52 (draft, `N1`-`N6`; the review found this
SDK's own C-12 findings, plus two `N4` violations no SDK's findings list named
— see "Not found by the review" below):

- **CONTRACT 1.52 N4.7 — a held device credential could not reach the
  management API.** `management/_request.py`'s `_require_session` (§27.4
  rule 1) checked only the `axiam_access` cookie, so every management call
  made after `authenticate_device()` — which never sets that cookie — was
  refused client-side with "no active session", even though §27.4 rule 1
  accepts a bearer credential and every other REST call already worked
  under one. It now accepts either. (`tests/test_c12_conformance.py`:
  `test_management_call_reaches_the_wire_with_the_device_bearer`[`_async`].)

- **CONTRACT 1.52 N4.4 — an adopted device credential was never released.**
  `_Session.clear_bearer_credential` existed but had no caller: a `login()`
  (or `verify_mfa`/OPAQUE/a WebAuthn authentication/an SSO completion —
  every path through `_absorb_session_cookies`) performed after
  `authenticate_device()` established a fresh cookie session, but the
  device bearer token stayed adopted underneath it, and
  `_apply_bearer_credential` prefers a held bearer token — so every
  request kept authenticating as the device, silently, never as the new
  session. `logout()` had the same gap. Both now clear it.
  `_session_id_for_logout` also read only the cookie jar, so `logout()`
  itself could not even be called under a device-only credential — CONTRACT
  1.52 N4 rule 3 lists `logout` among the requests the device credential is
  the credential of; it now reads a held bearer token too, matching N4.7.
  (`tests/test_c12_conformance.py`:
  `test_a_login_after_a_device_login_sends_the_logins_cookie_and_no_bearer`[`_async`],
  `test_logout_clears_a_held_device_credential`[`_async`],
  `test_a_second_device_login_replaces_the_first` — the I4 twin, pinning
  the case `adopt_bearer_credential` already got right.)

- **CONTRACT 1.52 N5.3 — the acting-tenant gate was per handle, not per
  session.** `_AxiamClientBase.__init__` stored `_principal_scope` as a
  plain instance attribute; `acting_tenant()`/`clear_acting_tenant()`
  `copy.copy` a new handle sharing the session, but a *plain* attribute is
  copied by value at that instant and diverges afterward — a login
  performed through one handle never updated what a sibling handle (or the
  original) gated `acting_tenant()` on, contradicting §5.2 rule 1's "one
  gate per session" (and the client's own — inaccurate, until now —
  `_acting_tenant` field comment, which already described the scope as
  shared). `_principal_scope` is now a property forwarding to
  `_Session.principal_scope`, so every existing `self._principal_scope =
  ...` call site writes through to the session every handle shares.
  (`tests/test_c12_conformance.py`:
  `test_the_acting_tenant_gate_is_shared_across_every_handle_over_one_session`[`_async`],
  `test_the_acting_tenant_gate_is_not_shared_across_two_independent_clients`
  — the I4 twin, pinning that the fix is session-scoped, not global.)

- **CONTRACT 1.52 N5.1 — `X-Axiam-Tenant` and the bearer credential had no
  same-origin guard.** `_apply_acting_tenant`/`_apply_bearer_credential`
  attached their header unconditionally; `_Session._prepare_request`
  already withholds `X-Tenant-ID`/the CSRF echo off-origin, but these two
  — added after that guard existed — did not, so a request built against a
  host other than the client's own base URL (a discovered `/oauth2`
  endpoint on another host, or a followed redirect) still carried the
  tenant identifier and, worse, the bearer credential. Both now carry the
  same guard. (`tests/test_c12_conformance.py`:
  `test_acting_tenant_and_bearer_credential_do_not_reach_an_off_origin_host`[`_async`].)

Not found by the review, found and fixed while checking this SDK against
every `N1`-`N6` rule per the wave instructions:

- **CONTRACT 1.52 N4 rule 5 — a 401 on the device credential entered the §9
  refresh guard.** The choke point (`_Session._send_sync`/`_send_async`)
  has no 401-interceptor by design (F-14); 401-triggers-refresh is opt-in
  at each of the four call sites (`check_access`/`can`/`batch_check`, and
  `send_management`/`send_management_async`), and none of them excluded a
  held device credential. The refresh guard's own `refresh()` does refuse
  before any wire call (no `axiam_access` cookie to refresh), so no actual
  refresh request was sent — but that refusal's `AuthError("no access
  token to refresh — call login() first")` then propagated as the visible
  failure, masking the server's own 401 body/message entirely. All four
  call sites now skip the refresh-guard branch when a bearer credential is
  held, leaving the server's response to reach the caller's own status
  check. (`tests/test_c12_conformance.py`:
  `test_a_401_under_the_device_credential_surfaces_the_servers_message`.)

- **CONTRACT 1.52 N4 rule 2 — a malformed `200` on `authenticate_device()`
  was adopted.** `_handle_device_auth_response` read `wire["access_token"]`
  straight into the adopted credential with no check; an absent key raised
  an unhandled `KeyError` (before any state changed, but with the wrong
  exception type), and an empty string was adopted outright — every
  subsequent request would then silently carry `Authorization: Bearer `.
  A missing/empty `access_token` on a `200` is now refused client-side
  (`NetworkError`), with no credential adopted, matching rule 2's "a
  refused or malformed device login changes no client state".
  (`tests/test_c12_conformance.py`:
  `test_a_malformed_200_on_device_login_is_refused_and_adopts_no_credential`.)

### Breaking

- **`JwksVerifier.verify_access_token` — and so every guard built on it
  (`AxiamUser`, the §11 dependency/middleware, and the §28 MCP guard) —
  accepted a sender-constrained token as an ordinary bearer token, against
  CONTRACT.md §10.1 rule 9.** This is the SDK's documented default
  verification entry point, and it had no transport evidence to check a
  `cnf` claim against, so it should have refused any token carrying one; it
  admitted them instead. Checked specifically because C-3 named this as the
  first thing to verify, before any new feature: every `authenticate_device()`
  token now carries `cnf.x5t#S256` (mTLS device certificates are new in this
  same release), so the gap was no longer theoretical — a device token would
  have passed the default guard with no proof of possession. `verify_access_token`
  now refuses any token carrying `cnf` (`AuthError`); `verify_with_proofs`
  (Added, above) and `verify_sender_constrained` (unchanged, and itself
  fixed in the same commit — it called the now-refusing
  `verify_access_token` internally and would otherwise have rejected every
  bound token, including a correctly-proven one) are the accept-with-evidence
  paths. An unbound token is unaffected either way.
  `tests/test_local_verification_set.py`'s
  `test_verify_access_token_does_not_apply_rule_9` — which pinned the
  defect — is inverted to
  `test_verify_access_token_applies_rule_9_with_no_evidence`, asserting the
  refusal.

- `GroupSpec.roles`, `UserSpec.roles` and `ServiceAccountSpec.roles` are
  `tuple[RoleBinding, ...]`, not `tuple[str, ...]`. A bare role key still
  compiles and compares equal to a plain binding; code that iterates the
  tuple assuming every element is a `str` has to change.

- `ManagementManifest` gains `service_accounts`, and `ResourceSpec` gains
  `metadata`. Both are dataclasses with defaults, so positional
  construction is unaffected; a caller that lists every field by keyword
  against `__dataclass_fields__` would see the new ones.

### Declined

- **§27.6 `webhooks` is not a manifest resource in this release.** The
  contract names it under §27.6 alongside the other management namespaces
  but leaves its shape unspecified for the manifest surface in 1.51 (no
  natural key, no drift semantics defined) — the same reading the Rust
  reference SDK gave it. Adding a `WebhookSpec` ahead of the contract would
  mean guessing at semantics no other SDK agrees on. Revisit when the
  contract defines it.

pytest tests: 1653 passed on `origin/main` before this work began; 1746
passed at the end (0 failed). Coverage (`pytest --cov=axiam_sdk
--cov-report=lcov`, the same invocation `.github/workflows/coverage.yml`
runs): 98.57% on `origin/main`, 98.61% on this branch — both clear the
`fail_under = 98` floor in `pyproject.toml`.

A follow-up conformance read of this port turned up the two defects fixed
above (the structured rebind-restore fields and the device-login cookie
leak): 1746 passed at the start of that pass; 1754 at the end (0 failed,
+8: the red-before tests plus their I4 twins, sync and async). Coverage:
98.57%, still clear of the `fail_under = 98` floor.

## [1.0.0-beta16] - 2026-09-19

### Added

- MCP resource-server helpers (CONTRACT.md §28, contract 1.48)

- **MCP resource-server helpers** (CONTRACT.md §28, RFC 9728 + RFC 6750,
  contract 1.48) — the resource-server half of the Model Context Protocol
  authorization handshake, on both the FastAPI dependency and the Django
  middleware/decorators. AXIAM is the authorization server and implements
  none of §28; this section is for a service — typically an MCP server —
  fronted by this SDK's own guard.

  Three operations, all pure local computation (no network I/O, so §16's
  retry policy and §9's single-flight refresh do not apply): top-level
  `protected_resource_metadata(...)` and `bearer_challenge(...)` build the
  RFC 9728 document and the RFC 6750 `WWW-Authenticate` value respectively;
  `serve_protected_resource_metadata(...)` registers the unauthenticated
  route that serves the document and is framework-specific —
  `axiam_sdk.fastapi.serve_protected_resource_metadata(app, metadata,
  verifier=None)` and `axiam_sdk.django.mcp.serve_protected_resource_metadata
  (urlpatterns, metadata, expected_audience=None, resource_metadata_url=None)`.

  **Opt-in and additive.** A new `resource_metadata_url` option — on
  `JwksVerifier` for FastAPI, `settings.AXIAM_RESOURCE_METADATA_URL` for
  Django — is what turns §28 on. Left unset, every guard in this SDK is
  byte-for-byte what it was before §28 existed: no `WWW-Authenticate` header
  on any response, no status changed, no body changed. Setting it *requires*
  `expected_audience` (`JwksVerifier`'s existing §10.1 row 6 option /
  `settings.AXIAM_EXPECTED_AUDIENCE`) to also be set — the SDK refuses the
  configuration at construction, naming both options, rather than publishing
  a resource identifier it does not check `aud` against.

  Every 401 a §28-configured guard emits carries the challenge: no `error`
  parameter when the request carried no credential at all, `error=
  "invalid_token"` when one was presented and rejected — expired, wrong
  tenant, wrong audience, bad signature, an unsatisfiable `cnf`, a revoked
  `sid` are all `invalid_token`, indistinguishably, and the guard never adds
  an `error_description` to that automatic challenge. Exactly one class of
  403 gains a header: a `require_access`/`@require_access` call that named a
  `scope=` argument whose decision came back `reason_code="no_grant"`; every
  other 403 (`denied_by_rule`, an absent/unrecognised `reason_code`, a
  scope-less denial, a `require_role` failure, a CSRF refusal) carries none.
  The JSON body never changes — `insufficient_scope` appears only in the
  header, the body stays the unchanged §11 `authorization_denied` shape.
  Where a route also carries a §20.3 `uma_challenge`, the UMA challenge wins
  and exactly one `WWW-Authenticate` value is ever emitted.

  `protected_resource_metadata`/`bearer_challenge` validate and refuse
  (`ValidationError`, CONTRACT.md §2's existing taxonomy — §28 adds no new
  error type); neither ever normalises, trims or escapes a bad value to make
  it pass.

  **Divergences from the TypeScript reference (T9b), both structural rather
  than behavioural, and both documented in code:** FastAPI is a
  dependency-only integration with no ASGI-middleware variant, so
  `serve_protected_resource_metadata` registers a route carrying no
  `Depends(...)` at all rather than exempting one path from a global guard
  that does not exist on this surface. Django has no central
  application/router object the way Express, Fastify and FastAPI do — URL
  routing is a plain `urlpatterns` list — so that list stands in for `app`,
  and because `urls.py` and `settings.py` are separate modules,
  `serve_protected_resource_metadata`'s §28.5 rule 3 cross-check takes the
  two raw setting values rather than a shared verifier/session object.

  This SDK ships no resource-server-side gRPC or AMQP guard — `axiam_sdk.grpc`
  and `axiam_sdk.amqp` are this SDK acting as AXIAM's *client* over those
  transports, not a guard protecting an integrator's own service — so §28.5
  rule 8's optional gRPC `www-authenticate` metadata form and its AMQP
  prohibition both find no guard to attach to or forbid anything on; neither
  is wired up.

  Tests: the five §28.9 required tests, on §28.9's own fixture — the two
  framework-independent ones (document shape + validation negatives,
  challenge quoting + refusals) in `tests/test_mcp.py`; the three that need a
  live guard (401 with the challenge, 403 `insufficient_scope`, a wrong-`aud`
  token refused) duplicated against both frameworks in
  `tests/test_fastapi_mcp.py` and `tests/test_django_mcp.py`, alongside each
  surface's own off-by-default regression asserting the header's absence
  rather than merely the status.

  `CONTRACT.md`/`openapi.json` re-synced to contract 1.48 from
  `ilpanich/axiam`'s `claude_dev/mcp-authorization-server-plan.md` branch
  (`claude/t21-2a-public-clients`), ahead of that repository's `main` until
  Phase 21 lands. The §27 management surface (`src/axiam_sdk/management/`,
  `tests/test_management_surface_generated.py`) is regenerated from the
  newer `openapi.json` in the same change — `scripts/gen_management.py
  --check` fails otherwise — picking up, additively, T21.2's public-client
  `token_endpoint_auth_method: none` (and the now-optional
  `OAuth2ClientCreatedResponse.client_secret`), T21.3's `allowed_resources`
  RFC 8707 audience allow-list, and T21.4's `ManagedBy` client-provenance
  discriminator; no existing management operation, request or response
  shape changes. **Superseded in part by F-28-01 below**: re-syncing from a
  phase branch is what contract 1.49 now forbids, and both artefacts are
  re-synced once, from `main`, after Phase 21 lands.

### Changed

- Re-sync CONTRACT.md 1.50 and management-registry.json from axiam main @ da94e1d04

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Conformance statement at contract 1.48; record F-28-01 (T21.9 T9d)

- **Breaking — `CreateRegistrationTokenResponse.initial_access_token` is now a
  `SecretStr` (contract 1.50, CONTRACT.md §27.5).** The field was a plain `str`;
  it is the one-time RFC 7591 §1.2 initial access token, so it belonged in the
  §27.5 sensitive table from the day `oauth2_clients.create_registration_token`
  shipped and was omitted. As a plain `str` it appeared in every `repr()`, log
  line and `model_dump_json()` of the response — the leak §7 rule 1 and §27.5
  exist to prevent. The §27.5 table now lists **fifteen** operations, not
  fourteen.

  **Migration.** Reading the token now takes the explicit reveal, as it already
  does for the other fourteen fields:

  ```diff
  - token = created.initial_access_token
  + token = created.initial_access_token.get_secret_value()
  ```

  No plain-`str` accessor is kept alongside it: the plain accessor is precisely
  the leak. The wire shape is unchanged — `openapi.json` and `proto/` do not
  move, only this SDK's type does.

  The vendored artefacts are re-synced from **`ilpanich/axiam` `main` @
  `da94e1d04`**:

  | Artefact | Blob |
  |---|---|
  | `CONTRACT.md` (1.50) | `28c163e32d25` |
  | `openapi.json` | `b75e30eaa359` (unchanged) |
  | `management-registry.json` | `aab87fd79910` |

  `proto/` already matched and is unchanged; the gRPC stubs regenerate
  byte-identically. The §27 surface is regenerated in the same commit
  (`python scripts/gen_management.py`); the operation count stays at **162**
  across 24 namespaces and the only generated movement is this one field's
  type, on both the sync and async handles. The README's conformance statement
  now names contract 1.50. Upstream: ilpanich/axiam#480.

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes,
  §28.11 row R-3, T21.9 T9d). The README named §28 but still claimed
  *contract 1.38*, while the vendored `CONTRACT.md` was already at 1.48. The
  contract's own rule is that the statement follows the code; it now reads
  *contract 1.48*.

- **F-28-01 — the vendored contract artefacts are re-synced from a merged
  `main` (contract 1.49).** This repository's copies had been re-synced above
  from a **phase branch**, which kept moving afterwards (CONTRACT.md §28.11 row
  R-1). They are now re-synced once, from **`ilpanich/axiam` `main` @
  `e4c62180e`**, as contract 1.49 requires:

  | Artefact | Blob |
  |---|---|
  | `CONTRACT.md` (1.49) | `2493348c3285` |
  | `openapi.json` | `b75e30eaa359` |
  | `management-registry.json` | `4619f441aac0` |

  `proto/` already matched and is unchanged; the gRPC stubs regenerate
  byte-identically. The §27 management surface is regenerated in the same
  commit (`python scripts/gen_management.py`), moving from **160 to 162
  operations** across the same 24 namespaces:

  - `client.oauth2_clients.create_registration_token(body)` and
    `client.oauth2_clients.list_registration_tokens()`, sync and async —
    `POST` / `GET /api/v1/oauth2-clients/registration-tokens`, the RFC 7591
    initial access tokens (T21.4). The create is not retried (§27.4 rule 8),
    like every write here. New models `CreateRegistrationTokenRequest`,
    `CreateRegistrationTokenResponse` and `RegistrationTokenResponse`.
  - New model `CimdPolicy` (T21.5 client ID metadata documents), carried as an
    optional `cimd` field on `OidcPolicy`, `SetOrgSettings` and
    `TenantSettingsOverride`.

  T21.2–T21.4's `none` auth method, optional `client_secret`,
  `allowed_resources` and `ManagedBy` were already picked up by the
  phase-branch regeneration above and do not move.
  `tests/test_management_surface_generated.py` is regenerated with it. No
  hand-written operation changes signature or behaviour. The README's
  conformance statement now names contract 1.49.

## [1.0.0-beta15] - 2026-09-15

### Added

- Sign-csr certificates, passkey-first-factor setup (contract 1.45) (#81)

- **`certificates.sign_csr` — an end-entity certificate from a caller-supplied
  CSR** (CONTRACT.md §27, contract 1.45). `client.certificates.sign_csr(models.SignCertificateCsrRequest(...))`
  on both clients, `POST /api/v1/certificates/sign-csr`, generated straight
  from the re-vendored registry — the operation count moves **159 → 160**
  across the same 24 namespaces.

  The response is the existing `Certificate`, **not** `GeneratedCertificate`:
  there is no key to return, the caller supplied the CSR and kept its own
  private half, and AXIAM never sees it. `SignCertificateCsrRequest` carries
  no `subject`/`key_algorithm` either — both are read out of the CSR
  server-side, the only place they can be stated without the row and the
  certificate disagreeing. A model round-trip test in
  `tests/management/test_semantics.py` pins that `Certificate` has no
  `private_key_pem` field at all, so §27.5's sensitive-fields table staying
  silent about this operation is a property of the type, not an oversight.

- **`webauthn_setup_register_start` / `webauthn_setup_register_finish` — a
  passkey or security key as the first factor at forced MFA enrolment**
  (CONTRACT.md §24.1, §25.2 rule 2, contract 1.45). The WebAuthn twin of
  `mfa_setup_enroll` / `mfa_setup_confirm`, on both clients:
  `POST /api/v1/auth/webauthn/setup/register/start` and `.../finish`, taking
  the `setup_token` a `login()` `mfa_setup_required` outcome carries. A
  tenant that enforces MFA no longer means every newly-created user has to
  own a TOTP app to get past their first sign-in.

  Both calls take **no session** — the setup token is the only credential and
  it travels in the body — and neither attaches this client's own session
  credential, even when one is already configured: they go through a new
  credential-free request path (`_Session._credential_free_request` /
  `_send_sync_credential_free` / `_send_async_credential_free`) that never
  touches `Client.build_request()`'s cookie-jar merge, rather than the shared
  `_send_sync`/`_send_async` choke point every other call uses.
  `webauthn_setup_register_finish` adopts credentials **exactly** as
  `mfa_setup_confirm` does on a `200` — the same success path, so cookies are
  absorbed, the §17 decision memo is cleared, and the org/tenant claims are
  cached identically — and, on a `403`, surfaces the tenant's
  attestation-policy message verbatim instead of a fixed string (§24.4 rule
  1), because it is the only way the person holding the key learns that a
  different one would work. A `503` from `start` is not retried, the same
  posture `webauthn_register_start` already has.

  Tests in `tests/test_webauthn.py` (sync and async) cover the happy path,
  the `401`/`400`/`403`/`503` statuses, that neither call requires or sends a
  session credential — asserted on the transport, with a fully-configured
  session seeded first, so the assertion is meaningful rather than
  vacuously true — and that `setup_register_finish`'s adoption is
  indistinguishable from `mfa_setup_confirm`'s: the memo is cleared, the
  access cookie is present, and the CSRF token this response set is captured
  and echoed on the very next state-changing request.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Re-vendored `CONTRACT.md` (1.44 → 1.45), `openapi.json` and
  `management-registry.json` from `ilpanich/axiam@3d5b279`. `proto/axiam/v1/`
  did not change upstream and was re-verified as already identical rather
  than re-copied. The README's §27 operation count moves to **160** in both
  places it is stated.

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `RevocationFeed`, handed to a verifier as
  `JwksVerifier(..., revocation_feed=...)`.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you pass one. It never fetches on the request path
  after the first call — `verify_access_token` reads a cached set. And it never
  fails closed: an unreachable feed, a non-`200`, an unparseable body or an
  unknown `alg` all behave exactly as no feed at all, and specifically not as
  an empty list, which would assert that nothing has been revoked. A token with
  no `sid` is never matched against it, and there is no fallback to `jti`.
  `RevocationFeed` is thread-safe, so one instance can serve several guards.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and §16.1
  already honoured `Retry-After` as a floor. Both halves are asserted through
  the public surface with a wire count, because a retry policy nobody
  exercises that way is the failure §16.7 exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry now raises instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias
  for an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one.

  A client built without `client_cert=` never reads the member at all, so a
  deployment whose aliases are malformed cannot break the clients that never
  use them.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Accept an optional dpop_jkt on oidc_par (RFC 9449 §10.1)

- Model the two RFC 8414 §2 discovery members added in 1.42

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **RFC 8414 §2 discovery metadata (SDK contract 1.42, CONTRACT.md §21.5).**
  `OidcConfiguration` gains `code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`. AXIAM publishes `["S256"]`
  and `["PS256", "ES256", "EdDSA"]`; both members were absent until the first
  OpenID Foundation conformance run reported them NOT FOUND.

  Both are modelled **optional** even though `openapi.json` marks them
  required, which §21.5 is explicit about: RFC 8414 defines no default for
  either, so absence does not mean "S256" — it means a conforming client cannot
  establish that PKCE is available at all. A required field here would reject
  both a pre-1.42 AXIAM document and every non-AXIAM OP that omits it, which is
  why every neighbouring member of this model is optional too. The SDK does not
  consult either member: §12 always sends `code_challenge_method=S256` and has
  no `plain` fallback to negotiate away.

- **`dpop_jkt` on `oidc_par` (RFC 9449 §10.1, CONTRACT.md §26.1).** Both
  `AxiamClient.oidc_par` and `AsyncAxiamClient.oidc_par` take an optional
  `dpop_jkt`, sent in the `POST /oauth2/par` form **only when supplied** —
  absent and empty are different requests, and an empty thumbprint would bind
  the authorization code to a key nobody holds. Pass the RFC 7638 SHA-256
  thumbprint of the key the token request will prove possession of;
  `axiam_sdk._dpop.jwk_thumbprint_s256` computes one from a JWK. Caller-supplied
  rather than derived: this SDK verifies DPoP proofs, it does not mint them.

  `request_uri`, which `PushedAuthorizationRequest` also gained server-side in
  1.42, is deliberately **not** exposed. RFC 9126 §2.1 makes it the one
  authorization parameter a client MUST NOT push; the server models it so it can
  refuse it, and a client able to send one is a client able to chain one pushed
  request into another.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  field (the new `MtlsEndpointAliases` model, exported from `axiam_sdk`), and
  the §12 helpers now prefer an alias over the top-level entry of the same name
  on any call made over mutual TLS — that is, from a client constructed with
  `client_cert=`/`client_key=`. Affected: `oidc_exchange`, `oidc_refresh`,
  `login_client_credentials`, `device_poll` and `token_exchange` (all
  `token_endpoint`), plus `introspect`, `revoke`, `device_authorize` and
  `oidc_par`. Sync and async clients alike.

  Absence of the field means "this deployment terminates mutual TLS on the
  issuer's own host", never "mTLS is unsupported": a client without it keeps
  using the conventional endpoints instead of failing. Every field of
  `MtlsEndpointAliases` is itself optional, so an endpoint a partial object
  does not name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

### Changed

- Record the 1.40 -> 1.42 re-sync in CHANGELOG and README

- Pin that a tenant-scoped discovery endpoint is not doubled

- Re-vendor CONTRACT/openapi/registry at 1.42 and regenerate §27

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract **1.42**, spanning two revisions (the
  previous vendor was 1.40). The registry grows from 155 to **158 operations
  across 24 namespaces**: `privacy.list_consents`,
  `privacy.grant_scope_consent` and `privacy.withdraw_scope_consent`
  (`GET/POST/DELETE /api/v1/account/consents[/oidc-scopes[/{client_id}]]`).
  The §27 surface is regenerated, not hand-edited.

  Also regenerated into the §27 models: `ClientAuthMethod` gains
  `client_secret_basic`; `CreateOAuth2ClientRequest`,
  `UpdateOAuth2ClientRequest` and `OAuth2ClientResponse` gain
  `authn_request_params` and `browser_sso`; `SecuritySettings` gains `oidc`;
  `SetOrgSettings` and `TenantSettingsOverride` gain `default_locale` and
  `sensitive_scopes_enabled`; `User` and `UpdateUser` gain `address`,
  `phone_number` and `phone_number_verified_at`; and the `Address`,
  `AuthnRequestParamsMode`, `ConsentView`, `GrantScopeConsent`, `OidcPolicy`
  and `UserInfoPostForm` schemas are new.

  `proto/` is byte-identical upstream, so the gRPC stubs are untouched.

- The earlier 1.40 re-vendor entry below is unchanged and still accurate for
  that revision; this one supersedes its version and operation count.

  Additive and server-side: no deployment publishes `mtls_endpoint_aliases`
  until an operator sets `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`, so every existing
  consumer keeps working unchanged against every existing deployment. No public
  API was removed or renamed.

### Unchanged (reviewed against the 1.42 server behaviour)

Recorded because "we looked and nothing was needed" is the answer, and a later
reader should not have to re-derive it.

- **ID tokens no longer carry `tenant_id`, `org_id` or `email`** (OIDC Core
  §5.4). `IdTokenClaims` types none of the three and keeps unrecognised claims
  via `extra = "allow"` (§12.1), so nothing in this SDK reads them off an ID
  token and nothing silently empties. The identifiers still arrive in the
  access-token claims and from gRPC `GetUserInfo`.

- **Refresh-token rotation now supersedes rather than revokes, with a 60 s
  grace.** §9 rule 6 single-flight exists to stop the SDK making a *second*
  wire call with an already-rotated token; a server-side tolerance does not
  make replaying one correct, and no test here asserts the server's rejection.

- **`/oauth2/authorize` is content-negotiated on `Accept`.** This SDK never
  calls that endpoint server-side — it builds the URL and hands it to a browser
  — so there is no request to add a header to and no error body to parse.

- **`error_description` is now rendered as RFC 6749 §5.2 NQSCHAR.** Every
  error-mapping assertion here runs against this repo's own mocks, and
  dispatch is on the `error` field, never on the prose (§12.3 rule 3).

- **DPoP `htu` canonicalisation.** `canonical_htu` is untouched: §21.7.2 check 6
  is unchanged in 1.42 and requires `htu` to be compared with query and
  fragment removed and *no further normalisation* — a normalising comparison is
  where two unequal URIs become equal. The server's own comparison rule is not
  this verifier's.

- **DPoP single-use proofs at resource endpoints.** §21.7.2 check 8 already
  required an SDK-side `jti` single-use check within the freshness window, and
  `InMemoryJtiStore` already implements it.

- **`client_secret_basic` is now advertised.** §5 rule 3 still forbids sending
  an `Authorization: Basic` header to `/oauth2/*`; the enum member is a
  registration value a management caller may set, not a change to this client's
  own `client_secret_post` default.

- **The `claims` request parameter is now honoured.** No SDK surface sends one,
  and it is deliberately not added to `oidc_par`.

- **Discovery now publishes `?tenant_id=` inside the advertised endpoint URLs.**
  This SDK replaces rather than appends (`httpx.URL.copy_merge_params`, whose
  `QueryParams.merge` overwrites the key), so it never doubled the parameter.
  Two regression tests now pin that, including one that a tenant-scoped
  `token_endpoint` keeps its unrelated query parameters (RFC 6749 §3.1/§3.2).

## [1.0.0-beta12] - 2026-09-06

### Changed

- Maintenance release — no notable changes since v1.0.0-beta11.

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 scripts/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- The four public "Sign in with X" operations (CONTRACT §12.1, 1.38)

- **Contract 1.38: the four public "Sign in with X" operations.** `sso_providers`,
  `sso_start_oauth2`, `sso_complete_oauth2` and `sso_complete_handoff`, under the
  exact CONTRACT.md §12.2 Python names, on **both** `AxiamClient` and
  `AsyncAxiamClient` — the same snake_case names on each, as `async def` twins on
  the async client (SDK-Q08 still prohibits `async_*` prefixes). New public models
  `FederationProvider` and `FederationProviderList`, named by the §12.1 SDK-type
  table. Upstream: ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so
  each is stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `sso_providers` returns each as an
    ordinary result and raises nothing: the endpoint is shaped so it cannot
    enumerate organization or tenant slugs, and distinguishing the three
    client-side would rebuild that oracle. It is therefore also the one
    federation operation whose body builder raises **no** `AuthError` when no
    workspace resolves — a client-side refusal would be that same two-valued
    answer by another route.
  - **`protocol` selects the start operation** (§12.1 note 10), never
    `provider_kind`: `OidcConnect` → `sso_start`, `OAuth2` → `sso_start_oauth2`,
    `Saml` → the SAML login endpoint, which is not a §12 vocabulary operation.
    `FederationProvider.protocol` is the wire string, with `PROTOCOL_OIDC_CONNECT`
    / `PROTOCOL_OAUTH2` / `PROTOCOL_SAML` exported to compare against; an enum the
    SDK enforced would turn a value added server-side into a validation failure
    for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here
    computes a verifier or sends a challenge, and a test asserts the absence
    rather than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a,
    new at 1.38): the deployment rejecting a `redirect_uri` whose origin is
    neither its own issuer nor listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It
    surfaces as `NetworkError` — §2's `400` row, the taxonomy's
    configuration/programming-error member, distinct from the `AuthError` a `401`
    gets — and is not retried.

  `HANDOFF_QUERY_PARAM` (`axiam_handoff`) and `HANDOFF_CODE_TTL_SECONDS` (60) are
  exported for callers driving the browser hop. A handoff `401` is terminal:
  `sso_complete_handoff` makes exactly one wire call, so it cannot become a retry
  by accident.

- `tests/test_oidc_login_providers.py` — 27 tests. The wire-shape half reads the
  vendored `openapi.json` and asserts method, path, media type, the success schema
  names, that the `sso_providers` identifiers are declared `in: query`, and that
  neither OAuth2 start schema carries PKCE material; the SDK half asserts what
  actually reaches the wire matches. The rule half covers note 9 (all three
  empty-list cases, plus that a workspace-less request is still *sent*), note 10
  (all three dispatch branches, with a `Saml` fixture whose `provider_kind` is
  `google` so a kind-based dispatch fails), note 12 (terminal `401`, exactly one
  request) and rule 12a (a `400` from either start operation is `NetworkError` and
  unretried; a `401` from the same endpoint stays `AuthError`). Every operation is
  exercised on both clients.

### Changed

- State contract 1.38 conformance and document the thirteen §12 operations

- Regenerate the §27 surface from the re-vendored artifacts

- Wire shape and the four load-bearing rules for the 1.38 operations

- Re-vendor CONTRACT.md 1.38, openapi.json and management-registry.json

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/` and `opaque-test-vectors.json` did not change upstream and
  were re-verified as already identical rather than re-copied.
  `management-registry.json` moves only its `spec_digest`: `operation_count`
  stays at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`python scripts/gen_management.py`), as
  §27.8 requires whenever the vendored artifacts move. `openapi.json` gains ten
  fields on the federation-config schemas (`allow_tenant_inheritance`,
  `allowed_issuer_tenants`, the two Apple identifiers, the OAuth2 endpoint trio,
  `provider_kind`/`provider_slug`, `button_icon`, `scopes`/`effective_scopes`,
  `has_bundled_mark`, `mints_client_secret`, `pkce_required`), so
  `src/axiam_sdk/management/models.py` and the generated surface test move with
  it. The operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's
  thirteen operations, and its §12 section documents the four new ones, the
  protocol-dispatch table, the faithful `FederationProvider` shape, and the
  rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `_session.py`'s request decorator,
  unconditionally for every same-origin request; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35, carrying 1.34 — service-account RBAC, principal tenant, tenant scope

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been
  fanned out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds
  155 operations across 24 namespaces — 1.35 changed only its `spec_digest` —
  so the eight §27 operations below arrived with 1.34 and are new here
  regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight
  generated operations across `roles`, `groups` and `service_accounts`.
  `unassign_from_service_account` takes the same optional `resource_id` query
  parameter as the user and group unassign calls: omitting it removes the
  *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains `principal_tenant_id`,
  `principal_tenant_slug`, `org_id` and (from §5.2.3) `reachable_tenant_ids`.
  Absent means equal — a server older than 1.34 omits them and cannot switch
  the acting tenant either, so `principal_tenant_id` falls back to the acting
  tenant the server reported. Read `org_id` from the session instead of
  resolving a slug through `GET /api/v1/organizations`, which is
  `super-admin`-only.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenant_scope`
  appears on the three assignment request bodies and on the assignment objects
  the read paths return. Omitted means unrestricted, which is what every
  assignment written before the field existed already meant.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the
  tenant the *account* lives in, not whichever tenant the client is currently
  pointed at, and a record sealed against the acting tenant is refused with
  "the OPAQUE session was issued for a different tenant".

  `opaque_enrollment` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour, which is
  correct for creating *another* account; the new
  `opaque_enrollment_for_self` seals against `principal_tenant_id` and is what
  a self-service password change must call. Both `AxiamClient` and
  `AsyncAxiamClient` carry it — fixing only one would have left the bug live
  on the other.

  The two collapse to the same request for every ordinary principal, so this
  only bit an organization-level account that had switched tenant — which is
  why it survived every test written against an ordinary one.

- **An empty `tenant_scope` is no longer put on the wire.** The server refuses
  `[]` with `400`: an assignment reaching no tenant is a grant that does not
  exist rather than a restriction. `exclude_unset` did not cover it, because
  the natural way to build the field is to collect into a list and pass it,
  which yields `[]` and *is* set. `ManagementModel.to_wire` now drops it, via a
  one-field allowlist — elsewhere `[]` means "clear this list", and dropping it
  there would make "remove every entry" inexpressible.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but
the AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin
UI, and the `openapi.json` vendored alongside that contract. The server never
reads `X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly
acts on the principal's own tenant instead. The discrepancy has been reported
upstream; this SDK's existing `X-Tenant-ID` sends are left as they are, being
out of scope for a contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Re-vendor contract 1.33, attest published dists, pin actions by digest

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary constructor:

  ```python
  AxiamClient(base_url=..., tenant_slug="organization", org_slug="globex")
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Refuse a whitespace-only tenant_slug, not just an empty one

- **A whitespace-only `tenant_slug` is now refused at construction** (CONTRACT.md
  §5, §5.2.1 rule 2). `not tenant_slug` caught `""` but not `"   "`, which is
  exactly as much of a tenant and reaches the wire the same way.

  It matters because nothing can carry a blank slug: the server resolves
  nothing, and on `/auth/opaque/login/start` it fails on the workspace *before*
  the tenant's OPAQUE mode is read — so the `404` of §23.4 rule 10 never
  arrives, this SDK has no fallback to take, and sign-in fails even against a
  tenant with OPAQUE **disabled**, answered as "invalid credentials".

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- Implement CONTRACT §27 — the management API

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`search` on all twenty paginated management operations** (§27.4 rule 4).
    A third field on `PageRequest`, not a third argument on twenty generated
    `list` methods:

    ```python
    client.users.list(PageRequest(limit=50, search="ada"))
    client.users.list_all(PageRequest(limit=200, search="ada"))
    ```

    Putting it on the page request is what makes `list_all` carry the term
    across the whole walk. A walk that filtered its first request and not the
    rest returns the matches followed by the unfiltered tail, which from the
    caller's side looks like a server bug.

    The server applies it **before** `offset`/`limit`, so `Page.total` counts
    matches rather than rows. A blank or whitespace-only term is treated as
    unset and sends no `search` parameter, so a box that fires on every
    keystroke does not ask a different question once it is cleared. The server's
    length cap is deliberately **not** copied here: a client-side truncation the
    server would not have made is a silently different query.

  - **`resend_own_verification()`** on both clients (§25.1, §25.7) —
    `POST /api/v1/users/me/resend-verification`, for a caller signed in to the
    account it is asking about. It takes no address, and reports what happened:
    returns for enqueued, `ConflictError` for already-verified-or-ineligible,
    `NetworkError` for the daily limit.

    `resend_verification` still exists and still returns normally whatever
    happens, because it takes an address from an anonymous caller and a truthful
    answer there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult.organization_level`** (§5.2) — whether the account holds
    grants that apply in every tenant of its organization. Check it before
    offering a tenant switch: an ordinary tenant principal changing
    `X-Tenant-ID` gets a `403`. `False` against a server older than contract
    1.31, which is the safe reading of absent.

  - **`Tenant.kind` and `TenantKind`** (§27.11) — ordinary tenant or the
    organization's own scope. `None` on a row written before that scope existed.
    Read-only: it is not on `CreateTenantRequest` or `UpdateTenantRequest`.

  - **`MtlsTrustAnchorResponse.trusted_anchors`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `None` is **not** zero: it
    means there was no listener to ask, which is the case
    `restart_required=True` already reports.

  - **`Certificate.bound_service_account_id`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `certificates.list()` and `None` on `certificates.get()`. The SDK does not
    issue a second request to fill it in there.

- **CONTRACT.md §27 — the management API.** 146 administrative operations
  across 24 namespaces, on both `AxiamClient` and `AsyncAxiamClient`, reached as
  `client.<namespace>.<operation>` (and equivalently through
  `client.management`). The namespace handles and their models are generated
  from the vendored `management-registry.json` and `openapi.json` by
  `scripts/gen_management.py`; a new CI job runs that generator with `--check`,
  so a registry that moves without a regeneration fails the build rather than
  shipping a client that disagrees with the contract.

  The semantics the section fixes are implemented rather than approximated:
  acquiring a handle performs no I/O; `{org_id}`/`{tenant_id}` default from the
  client and are overridable per handle with `.in_org(...)` / `.for_tenant(...)`;
  `Page.total` is the whole set and `list_all()` walks it; a sparse update body
  sends only the fields that were set; 404/409/400/422 map to `NotFoundError`,
  `ConflictError` and `ValidationError` (subclasses of the §2 types, so existing
  `except` clauses keep working); only `GET` is retried; and one-time secrets
  come back as `SecretStr`.

- **Declarative management (§27.6/§27.7).** `client.manifest.plan(...)` reports
  what reconciling a `ManagementManifest` would do without writing anything, and
  `.apply(...)` runs it, stopping at the first failure and reporting every step
  including the ones it did not attempt. Two declarative spellings, both
  validated where the manifest is written: `define_manifest(...)` and the
  `@axiam_resource` / `@axiam_role` / `@axiam_grant` / … class decorators
  assembled by `collect_manifest(...)`.

- **`AxiamClient.resolved_tenant_id()`** — the public twin of the existing
  `resolved_org_id()`. §27 routes where `{tenant_id}` names the object rather
  than the context (the signing CAs under `ca_certificates`, and the `tenants`
  namespace) take that UUID as an ordinary argument, so callers need to read the
  one the session already decoded instead of re-deriving it.

- **Examples**: `management_basics.py`, `management_manifest.py`, and
  `device_mtls_provisioning.py` — an end-to-end IoT flow that mints a device
  certificate from the tenant's signing CA, binds it to a service account, and
  then authenticates as that device over §6.1 mutual TLS.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#70)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#68)

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated management enums are open.** Each is now `Literal[...] | str`, so
  a value this SDK's copy of the spec does not list validates instead of raising
  (§27.11 rule 1). A bare `Literal` is checked strictly by pydantic, which would
  turn the next `kind` or `status` the server adds into a validation error on
  the *whole* response — taking down every record on the page over one field of
  one of them, including the records the caller was after. The listed members
  stay in the annotation because they are what a reader needs; what the widening
  removes is the claim that nothing else can occur.

- Coverage floor raised from 97% to 98% (measured 98.59%).

### Fixed

- Use datetime.timezone.utc, not the 3.11-only datetime.UTC alias

- **`scripts/gen_management.py` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so the registry carried a page
  with no element type and the added field reached no model. The generator now
  takes the base name through the `allOf` and folds the projection's added
  fields onto the base model as optional. (The registry-side half of this is
  AXIAM PR #386.)

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- Update furo requirement from ~=2024.8 to ~=2025.12

- Update protobuf requirement from <7,>=6.31.1 to >=6.31.1,<8

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Support Python 3.14 and pin the floor+newest version policy (#62)

- **Python 3.14 is now a supported and CI-built interpreter.** The trove
  classifiers gain `Programming Language :: Python :: 3.14`, so PyPI and the
  README badge both report it, and the gating CI matrix now runs the full test
  suite on it.

- **`tests/test_language_version_policy.py`** — a conformance test for the
  support policy itself. `requires-python`, the trove classifiers and the CI
  `python-version` matrix are three independent declarations of the same fact
  and nothing previously compared them, so they could drift in either
  direction: a classifier claiming an interpreter nothing built on, or a green
  CI leg for a version `pip` would refuse to install on. The test fails the
  build when they disagree.

- **`examples/version_compatibility.py`** — a runnable preflight that reports
  the running interpreter against the SDK's declared range, read out of
  installed package metadata rather than hardcoded. Intended as a
  container-image or startup check.

- **A "Supported Python versions" section in the README**, stating the two
  distinct claims explicitly: the SDK is *built* against its floor and *runs
  on* everything through the newest release, with a CI leg proving each.

### Changed

- **The gating CI matrix is now floor + newest (3.10, 3.14) rather than every
  release in between (3.10, 3.11, 3.12, 3.13)** — D-18. Those two legs are the
  ones that catch breakage: the floor rejects syntax and stdlib APIs the
  declared minimum does not have, and the newest catches removals and
  deprecations that have become errors. A version sitting between two green
  legs is interpolation. 3.11-3.13 remain supported and classified; 3.12
  additionally runs the whole suite under the Coverage and docs workflows.

  `requires-python` is unchanged at `>=3.10`, so no consumer loses an install
  they had before.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour `mode` after a failed exchange (§23.4 rule 7)

- **`login/start` now carries `mode`, and it decides what follows a failed
  exchange — CONTRACT.md §23.4 rule 7.** The response to
  `POST /api/v1/auth/opaque/login/start` gains an optional `mode` field holding
  the tenant's `opaque_mode` (`optional` or `required`; never `disabled`, which
  still answers `404`). Read into the new `OpaqueLoginStart` response type,
  which tolerates its absence.

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)

- Re-vendor CONTRACT.md 1.29 and openapi.json 1.0.0-alpha40

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **`login_opaque` falls back to `login()` under `opaque_mode: optional`**
  (§23.4 rule 7), on both `AxiamClient` and `AsyncAxiamClient`. When the
  envelope does not open — a wrong password, an unknown identity, an account
  with no registration record, or a hostile endpoint, indistinguishable by
  design — `KE3` is still never sent, and what happens next now depends only on
  `mode`:

  - `optional` — the same credentials are retried over `POST /auth/login`
    before anything is reported, and that call's outcome is the caller's:
    its success on success, its error on failure. Every account has no
    registration record the moment an operator enables OPAQUE and acquires one
    only when its password is next set, so treating the failed exchange as
    final locked out every user of a tenant mid-migration — the state
    `optional` exists to serve.
  - `required`, an unrecognised value, or **no `mode` at all** (a server older
    than contract 1.29) — `AuthError`, and nothing is retried. Under `required`
    the retry would be refused anyway (`403 opaque_required`, for every
    principal, before any credential is examined), so trying would put a
    plaintext password on the wire for nothing.

  **Not a behaviour change under `required`**, which is what this SDK did for
  every mode until now, and no new error type: an OPAQUE credential failure is
  still `AuthError`. `mode` is **not** downgrade protection and the SDK does not
  document it as one — a hostile server that wanted the plaintext could answer
  `404` and get the fallback whatever it puts in the field.

- **README: the OPAQUE section no longer says "do not retry over `login()`"**
  unconditionally, which contract 1.29 makes wrong for `optional`. It now
  tabulates the three `mode` cases and says the SDK handles the retry itself.

- Re-vendor `CONTRACT.md` at **1.29** and `openapi.json` at
  **1.0.0-alpha40**, byte-identical to the server repository's `sdks/`. §23.4
  rule 7 is the only normative change; `OpaqueLoginStartResponse` gains the
  matching optional `mode` property.

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Format the §20 samples as ruff formats them
- Document the §20 surface this SDK has shipped since alpha25
- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Claim §20, which this SDK has shipped since alpha25
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Added

- Add WebAuthn (§24), account lifecycle (§25) and PAR (§26)

- **WebAuthn and passkeys — CONTRACT.md §24.** Six relying-party operations on
  both `AxiamClient` and `AsyncAxiamClient`: `webauthn_register_start`/`_finish`,
  `webauthn_authenticate_start`/`_finish`,
  `webauthn_discoverable_start`/`_finish`. Python has no authenticator, so
  §24.6b's linked-API helper is deliberately absent — §24.6b rule 2 forbids
  emulating one in software.

- **The §24.6a JSON bridge.** `webauthn_request_json()` produces the exact
  string a platform authenticator API takes, and every `*_finish` accepts the
  platform's response JSON string directly — so a service driving an Android or
  iOS client passes both directions through untouched. Plus
  `classify_webauthn_error()` / `webauthn_error_message()`, which give a
  server-side caller the same five outcomes a browser sees.

- **Account lifecycle and MFA enrolment — CONTRACT.md §25.** Nine operations:
  `mfa_enroll`/`mfa_confirm`, `mfa_setup_enroll`/`mfa_setup_confirm`,
  `verify_email`, `resend_verification`, `request_password_reset`,
  `confirm_password_reset`, `password_reset_context`.

- **Pushed authorization requests — CONTRACT.md §26 (RFC 9126).** `oidc_par` on
  both clients, plus `pushed_authorization_request_endpoint` on
  `OidcConfiguration`.

- Examples: `webauthn_relying_party.py`, `account_lifecycle.py`, `par_login.py`.

### Changed

- Cover the async §24/§25 twins and reformat the README

- Re-vendor CONTRACT.md at 1.28

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Document §20 in the README body.** The statement claimed UMA 2.0 from the
  previous release, and the README still described none of it — all seven
  §20.1 operations, the §20.3 challenger and two runnable examples shipped
  with no prose pointing at them. Adds the Protection API, the ticket dance,
  and the three behaviours that cost the most to discover the hard way: the
  ticket exchange never retries (a ticket is spent before the request is
  evaluated), an undeclared scope is a `400` rather than a denial, and a
  partial grant is refused whole with no auto-narrowing.

- **Conformance statement now names §20.** The UMA 2.0 Protection API and ticket
  grant landed at 1.0.0-alpha25 — all seven §20.1 canonical operations on both
  `AxiamClient` and `AsyncAxiamClient`, plus the §20.3 `UmaChallenger`, covered by
  `tests/test_uma.py` and `tests/test_uma_challenge_guard.py` — but the statement
  was never widened to say so. The README body still documents no §20 surface;
  that gap is separate and is not closed here.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- **`LoginResult` gains `mfa_setup_required` and `setup_token`** (§25.2 rule 1).
  A tenant that requires MFA answers `403 mfa_setup_required` with a setup token
  for an account that has none; that used to arrive as an `AuthzError`, telling
  the caller they lacked permission to log in when what the server said was
  recoverable and came with the means to recover.

  **Not breaking in Python.** This model has always been one type with flags
  rather than a discriminated union, so nothing that reads `mfa_required` has to
  change — unlike the SDKs whose login result is a union, where the same
  contract rule adds a variant. A genuine authorization refusal still raises
  `AuthzError`: the branch is matched on the body's discriminant, not the status.

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Apply ruff format to docs/conf.py
- Create .readthedocs.yaml

### Fixed

- Add the Sphinx build Read the Docs expects, and the missing protobuf dep

## [1.0.0-alpha34] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha33.

## [1.0.0-alpha33] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807), CONTRACT §23
- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `login_opaque` and
  `opaque_enrollment` on both `AxiamClient` and `AsyncAxiamClient`, plus
  `opaque_available()` for choosing the password path up front.
- `examples/opaque_login.py`.

### Changed

- CHANGELOG.md multiple "unreleased entries"
- Link to the AXIAM platform documentation site
- Re-vendor openapi.json at alpha32, and collapse a duplicated changelog heading (#54)
- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is a `ctypes` binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam release page. There is
  deliberately no `[opaque]` extra: the artifact is not a PyPI distribution,
  and a name that installed nothing would read as though it installed the
  thing. Put the library on the loader path or point `AXIAM_OPAQUE_LIBRARY` at
  it.
- Failure taxonomy for the OPAQUE path: a tenant with OPAQUE disabled, an
  absent library, and a key-stretching function this build cannot perform are
  all `NetworkError` (a caller can fall back, or an operator can act);
  everything else is `AuthError` and must NOT be retried over `login()`
  (§23.4 rule 7).
- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- **BREAKING** — SRP-6a. `login_srp`, `srp_enrollment`, the `axiam_sdk._srp`
  module, `srp-test-vectors.json` and the `[srp]` extra (`argon2-cffi`) are all
  gone. AXIAM's server-side SRP endpoints are removed in the same release, so
  keeping the client would leave a method that only ever returns 404.

### Fixed

- Build the KSF before spending the exchange's state handle
- OPAQUE: a refused key-stretching function no longer strands the exchange's
  native state handle. `finish()` spent the handle before building the KSF, so
  an unrecognised function or an out-of-range cost left it out of its one-shot
  slot and unreachable by `__del__` — a leaked Rust allocation once per login
  attempt against a misconfigured tenant. The KSF is now built first, so a
  refusal leaves the exchange intact: it is released normally, and a caller who
  fixes the parameters can retry.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#51)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#50)

## [1.0.0-alpha27] - 2026-08-17

### Added

- §22.14 declarative reactor handler binding — ReactorRouter

### Changed

- Re-vendor CONTRACT.md 1.23, and fix a plaintext example default
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo

### Fixed

- Reformat the §22.14 README snippets for `ruff format`

## [1.0.0-alpha25] - 2026-08-16

### Added

- Ship the CONTRACT.md §22 reactor runtime (R2.5) (#46)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#43)
- Subject_token_type is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- Wire §20.3 challenge emission into the §11 guards, plus the example pair (#37)
- §20 — UMA 2.0 Protection API and ticket grant
- Report clamped settings via §19 ConfigClamped (contract 1.9)
- §16 retry, §17 memo, §18 close(), §19 telemetry (D5) (#34)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — Reactors (AMQP extension actors).** New `axiam_sdk.amqp`
  reactor surface and `reactor_serve(dial, config, handler)`, the name §22.10's
  per-language table gives this runtime in Python: it consumes the
  server-declared per-reactor queue, verifies every event (§8 v2 —
  `key_version`, MAC, ±300 s freshness, nonce seen-set) *before* user code sees
  it, dispatches to a handler returning `allow()` / `deny()` / `mutate()` /
  `require_step_up()` / `abstain()`, then signs and publishes the reply. Also
  ships the event registry with its mutable-field allow-lists, the
  strictest-wins `failure_policy` composition (§22.8), an `amqps://`-only
  dialer (§8b), a §18 drain on cancellation, and `examples/reactor.py`.

  **§8's HMAC now runs in both directions**, and Python has *three* ways to
  produce a MAC that never verifies with no other symptom. The first is shared
  with every SDK: a reactor body signs `hmac_signature` as **`null`**, where
  `AuthzRequest` and `AuditEventMessage` omit it. The second and third are
  ours: `json.dumps` escapes every non-ASCII character into a `\uXXXX`
  sequence unless `ensure_ascii=False`, while `serde_json` escapes none of
  them; and `datetime.isoformat()` renders UTC as `+00:00` with six fractional
  digits, while the server's `chrono` emits `…T12:00:00Z` with no fraction at
  all on a whole second. `to_chrono_rfc3339()` is the fix for the third and the
  runtime always uses it. All three are pinned by the server-generated vectors
  in `testdata/reactor_v2_reference_vectors.json` — same master key, tenant and
  derived subkey as the §8 fixture, so one loader serves both.

  Three behaviours are structural rather than documented. The runtime **declares
  no topology**: the `ReactorTransport` protocol has no declare or bind method
  at all, the aio-pika adapter attaches with `get_queue(..., ensure=False)` so
  not even a passive declare goes on the wire, and tests drive both against
  fakes that *do* offer `declare_queue`/`declare_exchange`/`bind`, asserting
  none is ever called (§22.1). It **fails closed on its own errors**: a raising
  handler, a handler that outruns `timeout_ms`, an unparseable body, a closed
  window or a failed publication each publish *nothing*, so the operator's
  `failure_policy` decides rather than a synthesized `allow` from inside the
  library (§22.10 rule 2). And it **does not filter a patch** — one forbidden
  key rejects the whole patch server-side, and pruning it would leave the
  author believing a field was set (§22.4 rule 1).

  §22.7's hot-path exclusion is honoured by absence: the single check, the batch
  check and token introspection appear in no constant, no registry row and no
  example, and a test scans the reactor source for their names rather than
  trusting a comment.

  Not shipped, deliberately: a typed client for the §22.9 admin CRUD endpoints.
  That subsection is informative, and §22.9 specifically warns against
  re-deriving `PUT` merge semantics or the `failure_policy` re-derivation
  client-side — so the right surface is the server's. Reactor HKDF derivation
  also stays out, exactly as §8 already has it: §8.1 hands this SDK the
  pre-derived tenant subkey and it never sees the master key.

- **CONTRACT.md §21.7.2 DPoP proof verification (RFC 9449).** New `axiam_sdk._dpop`
  implements all ten checks and returns the proof key's RFC 7638 thumbprint, so a
  value passed on to rule 9 can only have come from a proof that verified.
  `InMemoryJtiStore` covers check 8 for a single process; the `JtiStore` protocol
  is a required argument, not an optional one, because there is no safe default
  that skips replay tracking.

  Two design points worth knowing: the algorithm is derived from the embedded
  `jwk` and the header's `alg` is **never read** (the test runs the real
  public-key-as-HMAC-secret forgery), and the `jti` is claimed **last**, after
  every other check passes, so a stream of invalid proofs cannot burn `jti`
  values out of the store and deny service to valid ones.

- **CONTRACT.md §10.1 rule 9 extended for DPoP (contract 1.16/1.17).**
  `CnfClaim` gains `jkt` (RFC 9449 §6.1), and a new `verify_token_binding(claims, *, certificate_thumbprint=..., dpop_thumbprint=...)` (keyword-only, because two same-typed optional thumbprints are exactly the pair a positional call transposes silently) applies the full
  ten-row rule against a certificate thumbprint, a verified DPoP key
  thumbprint, or **both**. A `cnf` naming both methods is a **conjunction** —
  satisfying only the more convenient one is not compliance — and a `cnf`
  naming nothing this SDK can check (including an *empty* one) is refused
  rather than read as unbound.

  `verify_certificate_binding` remains as the narrower entry point for transports that can only
  produce a certificate, and now **refuses** a DPoP-bound or both-bound token
  rather than ignoring the half it cannot check.

  New example: `examples/sender_constrained_guard.py`.

  Not a breaking change: an unbound token is still accepted with no certificate
  and no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwksVerifier.verify_sender_constrained(token, expected_tenant_id=..., presented_thumbprint=...)`
    — the guard entry point for a resource server that accepts bound tokens.
  - `verify_certificate_binding(claims, presented_thumbprint)` — the rule, standalone.
  - `certificate_thumbprint_s256(der)` — RFC 8705 §3.1 `x5t#S256`: base64url,
    **unpadded**, SHA-256 over the DER certificate. Under the stdlib `ssl` module, feed
    it `sock.getpeercert(binary_form=True)`.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate — asserted directly, because the
  likeliest wrong implementation of this rule is one that starts demanding certificates
  from every caller.

  `verify_access_token` deliberately does **not** apply rule 9: it has no transport to ask
  for a peer certificate, and folding the thumbprint in would make every existing caller
  pass `None` — which reads as "no certificate" and rejects every bound token.

  The thumbprint must come from the transport, never from a caller-settable header. A
  `cnf` naming an unimplemented method is **rejected**, never read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.

- **§15.7 external-IdP subject tokens (X4).** `token_exchange` (and its async twin) can now
  exchange a token minted by a trusted external IdP — a partner's Entra, Okta or Keycloak — for
  an AXIAM token scoped to what the resolved AXIAM user may actually do. No new operation: the
  same method, plus a `subject_token_type` keyword and the new `JWT_TOKEN_TYPE` constant
  alongside the existing `ACCESS_TOKEN_TYPE`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test. (This shipped with an `…:access_token` default; contract 1.13 removed it — see
  *Changed* above.)

  Also asserted: an `actor_token` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as
  a different type; the one normative description — `the subject token's issuer is not
  configured for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your
  token* — reaches the caller intact; and nothing re-exchanges an exchanged token, which both
  server paths refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20.3 challenge emission wired into the §11 guards.** A new `UmaChallenger` (realm,
  `as_uri`, PAT, client) passed as `uma_challenge=` to FastAPI's `require_access` or Django's
  `@require_access`: on denial the guard mints a permission ticket for the action just
  refused and sets `WWW-Authenticate: UMA` alongside the 403.

  **Opt-in by construction.** Emitting a challenge means minting a credential, so a guard
  that did it by default would turn every unauthorized request into a Protection API call.
  And **failure is not escalation**: if minting fails the denial still surfaces as a plain
  403, because a caller who was going to be refused is refused either way and an outage must
  not turn a deny into a 500 — still less into an allow.

  The challenger carries the *client* rather than a bound method, so the async guard takes
  the async client and the sync Django guard the sync one — neither has to bridge event loops
  to mint a ticket.

- **A runnable UMA example pair**: `examples/uma_resource_server.py` mints a PAT, registers a
  resource and guards a route with the challenger; `examples/uma_client.py` catches the
  refusal, parses the challenge, **makes the trust decision about `as_uri` explicitly**,
  exchanges the ticket and retries with the RPT. The client half exists partly to show what
  §20.3 is protecting: the `as_uri` is chosen by the server you just failed against, and the
  example refuses to redeem against a host that is not the issuer it already trusts.

- **§20 UMA 2.0 — Protection API and ticket grant (contract 1.10).** New methods on both
  `AxiamClient` and `AsyncAxiamClient`: `uma_register_resource` / `uma_read_resource` /
  `uma_update_resource` / `uma_delete_resource` / `uma_list_resources`, `uma_request_ticket`,
  `uma_exchange_ticket`, plus the module-level `WWW-Authenticate: UMA` helpers
  `uma_parse_challenge` and `uma_challenge_header`, and the `ResourceSet` /
  `RequestedPermission` / `RptPermission` / `RequestingPartyToken` / `UmaChallenge` models.

  Two behaviours are load-bearing rather than incidental, and both are asserted by counting
  requests. **`uma_exchange_ticket` never retries** — the one documented exception to the §16
  retry policy, because a ticket is consumed before the request is evaluated, so a retry
  cannot succeed and under concurrency is exactly the second redemption that
  ilpanich/axiam#302's measured residual describes. And **`uma_parse_challenge` does not
  exchange the ticket it parsed**: the `as_uri` names an authorization server the caller has
  not chosen to trust.

  The PAT is an explicit first argument on every Protection API call rather than being taken
  from the client's session, because that session is usually a *user* session and a ticket
  binds to a `client_id`.

- **§19 `ConfigClamped` event (contract 1.9).** A clamped setting is now reported at
  construction rather than applied silently — currently the §17.1 rule 2 memo TTL. Clamping
  is right; clamping *silently* is not: an operator who set a 60-second TTL believes their
  staleness bound is 60 seconds, and it is five. Nothing is emitted for a value already
  within its limit, or for the disabled default.

- **§16 bounded read-only retry policy** (`_retry.py`), wired into `check_access`/`can`/
  `batch_check` on **both** the sync and async clients: 3 attempts, 200 ms base, 5 s cap,
  **full jitter** over `[0, backoff]`, `Retry-After` honored as a floor. This SDK had no §16
  policy before — only §9.3's refresh-then-retry-once, which is a different mechanism — so
  §11.2 rule 5's requirement had gone unmet since it was written. Sync and async share the
  backoff arithmetic so the two cannot drift.
- **§18 shutdown semantics** on `close()`/`aclose()`: idempotent, memo cleared, and
  use-after-close raises `NetworkError` rather than silently reconnecting. Neither logs out
  nor reaches the network — the server-side session outlives the client object, and a
  `close()` that logged out would end every user's session on each deploy.
- **§19 telemetry hooks** (`_telemetry.py`) — `telemetry_hook=`, plus the frozen
  `RequestStart`/`RequestEnd`/`Retry`/`Refresh` events and `examples/telemetry_hook.py` with
  the OpenTelemetry mapping. A hook that raises cannot fail the operation that fired it, and
  no event payload can carry a token. One request pair per *attempt*, not per logical call,
  so callers can count real wire calls.
- **§17 decision memo — opt-in, off by default** (`_decision_memo.py`):
  `decision_memo_ttl_ms=`, clamped to 5000 ms, thread-safe. Allows and denies memoized
  identically, failures never memoized, cleared on any credential change.
  **Reads-your-own-writes is not guaranteed.**
- `retry_enabled=` (§16.6), default on. No knob for the attempt cap, base or delay cap:
  §16.1 forbids raising them.
- Public exports: `DecisionMemo`, `TelemetryEvent`, `TelemetryHook`, `RequestStart`,
  `RequestEnd`, `Retry`, `Refresh`.

### Changed

- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#45)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#42)
- Add the §20.7 required timeout assertion
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Format PERFORMANCE.md's example to ruff's blank-line rules
- Close the async residual — it is CPython, not the SDK (D1/J5)
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **Re-sync vendored `CONTRACT.md`, `openapi.json` and `proto/` to contract 1.19**
  (upstream **R5.8**). The vendored copies had been pinned at the 1.15-era artifacts and
  drifted three contract revisions behind `ilpanich/axiam@main`. All five files are now
  byte-identical to upstream, and `proto/axiam/v1/reactor.proto` (contract 1.18 §22, the
  AMQP reactor protocol) is vendored here for the first time.

- **Regenerated the committed gRPC stubs** (`src/axiam_sdk/grpc/gen`) from the new protos
  with the pinned `grpcio-tools==1.78.*`, per D-04. The diff is exactly the SDK-Q10 field
  additions — no toolchain-version churn — and `bash scripts/gen_grpc.sh` is reproducible
  against it, so CI's drift gate stays clean.

- **CONTRACT.md §11.2 rule 9 — the gRPC decision reads `reason`, not `deny_reason`**
  (**SDK-Q10**, contract 1.19). `CheckAccessResponse` gains `reason` (proto field 4,
  explicit presence) carrying the same string the REST decision body has always called
  `reason`; `deny_reason` (field 2) is now `[deprecated = true]` and is removed at AXIAM
  2.0. The four duplicated decision-mapping sites (sync/async × single/batch) collapse
  into one `_to_decision` helper that reads `reason`, falling back to `deny_reason` only
  when `HasField("reason")` is false — that absence is precisely a pre-SDK-Q10 server, and
  is why the guard is presence rather than truthiness. `AccessResult` still exposes one
  `reason`, so this is not a breaking change for callers and nothing changes on the wire
  today.

  **Known residual, deliberately not taken here:** contract 1.19 also relaxes gRPC
  `subject_id` to optional (an *empty* value meaning "the subject in the verified token").
  `check_access`/`batch_check` still take `subject_id` as a required argument — relaxing it
  is a signature change and belongs in its own change, not in an artifact re-sync.
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `token_exchange`'s `subject_token_type` is now required.** It
  shipped optional, defaulting to `…:access_token` when `None` — which satisfied §15.7's "never
  inspect the subject token" while leaving the rule it serves unenforced: an optional argument
  with a default *is* a default the SDK applies whenever the caller says nothing. §15.1 now
  makes it required, on both `AxiamClient` and `AsyncAxiamClient`.

  Python refuses the call before any SDK code runs — a `TypeError`, with no wire call. A test
  asserts that, including zero requests.

  **`ACCESS_TOKEN_TYPE` and `JWT_TOKEN_TYPE` are now exported from `axiam_sdk`**, not just from
  the private `axiam_sdk._oidc`. They were reachable only through a private module — survivable
  while the type was optional and defaulted, and not once naming it is mandatory: every caller
  would have had to import a private module (or retype the URN) to make a call that now requires
  one.

  **Migration** — one line, naming what you were previously getting by silence:

  ```python
  exchanged = client.token_exchange(
      subject_token=user_token,
      subject_token_type=ACCESS_TOKEN_TYPE,  # <- add this
      scopes=["orders:read"],
  )
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed. For a caller who actually held a refresh token, the old default
  traded the `invalid_request` that names the type for a generic `invalid_grant`.
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` with the UMA paths.

- Re-vendored `CONTRACT.md` at **1.8.1**. `openapi.json` unchanged — docs-only contract revs.
- `login`, `verify_mfa`, `refresh` and `logout` now clear the decision memo (§17.1 rule 9)
  and reject after close (§18.1 rule 4), on both clients.

- **`[speed]` extra (uvloop) and `PERFORMANCE.md` (D1/J5).** Benchmark run 5
  put this SDK's `check_access` at p50 40.2 ms / 311 rps against Go, Java and
  Rust's ~10 ms / ~850 rps, and the open question was what in `axiam_sdk` was
  slow. Measured against an out-of-process stub server doing no work at all,
  the answer is: nothing. `AsyncAxiamClient.check_access` costs ~50 µs/call
  more than raw `httpx` with the same cookie jar (~2% of client CPU), and every
  top cost centre in a `cProfile` of the hot path lives in `httpcore`/`anyio`.
  The ~310 rps is a per-process CPython ceiling — three client processes
  against the same zero-work stub reached 929 rps aggregate, each capped at
  ~310. `pip install "axiam-sdk[speed]"` installs uvloop, measured at −20%
  client CPU and p95 68 → 55 ms; the SDK still never installs a loop policy
  itself. `PERFORMANCE.md` carries the numbers, the method, and the guidance
  (scale with processes, not with in-flight calls per process).

### Fixed

- Close the coverage fail_under rounding loophole (precision=2)
- R5.7 — F-11/F-14 conformance follow-ups (F-08 already fixed) (#44)
- Export the token-type constants from axiam_sdk

## [1.0.0-alpha24] - 2026-08-04

### Added

- Apply the full CONTRACT §10.1 local-verification set
- Add verify_webhook signature verification helper (CONTRACT.md §13, T-145)
- **CONTRACT §10.1 rule-8 regression tests (§15.3.1).** Rule 8 — "the decision is
  about the caller's credential and no other" — was enforced only by inspection
  here. SEC-085 satisfied rules 1–7 and was still an authentication bypass, so
  the absence of a guardrail is the condition that let it survive three reviews.

  This SDK is structurally safe from that shape: `_authenticate` is handed a
  verifier and a configured tenant, **never a logged-in client session**, so
  there is no second credential in scope to substitute. The new tests pin that
  property rather than assume it — one asserts a failed verification is not
  followed by one against another token, the other asserts the guard's signature
  is exactly `(request, verifier, configured_tenant)` and would fail the moment a
  client or session parameter were threaded in, which is how the PHP bug became
  reachable.

### Changed

- Device (mTLS) tokens now carry aud=axiam:m2m (#31)
- Service accounts can use login_client_credentials (#30)
- Pin CONTRACT §10.1 rule 8 against regression (§15.3.1) (#29)
- Bump pypa/gh-action-pypi-publish from 1.14.1 to 1.14.2

### Changed — BREAKING (configuration)

- **`MAX_CLOCK_SKEW_SECONDS` lowered 300 → 60 (§13.4 observation 5).** The old
  ceiling satisfied CONTRACT.md §10.1 rule 7 — it was named and bounded — but it
  was 5× the RECOMMENDED leeway and 5× what every sibling SDK fixes its value
  at, so an operator could widen the acceptance window on an expired token to
  five minutes and still be "conformant". The ceiling now equals the
  recommendation, matching the C++ SDK.

  `JwksVerifier(..., clock_skew_seconds=...)` above 60 now raises `ValueError`
  at construction instead of being accepted. The default (60) is unchanged, so
  this affects only deployments that explicitly widened the leeway.

### Fixed

- Tighten the skew ceiling and diagnose the slug/UUID comparand (#27)
- **Slug-vs-UUID tenant comparand now diagnoses itself (§13.4 observation 6).**
  AXIAM access tokens carry the tenant **UUID** in `tenant_id`, but this SDK's
  client is commonly configured with a tenant **slug**. A guard handed that slug
  rejects 100% of traffic — fail-closed and safe, but it presents as "every token
  is invalid" with nothing pointing at the cause. `JwksVerifier` now logs a
  single `WARNING` naming the real problem. It fires **once per verifier**, only
  when the configured value is not UUID-shaped while the claim is, and strictly
  *after* the rejection is decided — so it cannot be used as a log-flood lever
  and does not alter the verification outcome. A genuine cross-tenant rejection
  (UUID vs UUID) stays silent.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Implement OIDC/SSO relying-party helpers (CONTRACT.md §12)
- Webhook signature verification (CONTRACT.md §13, T-145, contract 1.7):
  `axiam_sdk.webhook.verify_webhook(secret, signature_header, body, ...)`
  verifies the `X-Axiam-Signature: t=<unix_seconds>,v1=<hex>` header AXIAM
  sends on every webhook delivery — HMAC-SHA256 over
  `"<timestamp>.<raw_body>"`, keyed by the webhook secret's raw UTF-8 bytes.
  `body` MUST be the exact raw bytes off the wire (re-serializing parsed
  JSON breaks the MAC — documented in the README with a Flask/FastAPI
  example). Verification is constant-time (`hmac.compare_digest` over the
  *decoded* MAC bytes, never a hex-string `==`) with a two-sided freshness
  window (`abs(now - t) > tolerance` rejects both stale AND future-dated
  timestamps, default 300s) and a `now` injection seam for tests. `secret`
  accepts this SDK's §7 `Sensitive<T>` equivalent (`pydantic.SecretStr`) or
  a plain `str`. A signature header with no `v1` field is always a
  failure — never treated as "nothing to verify". On success returns a
  frozen `WebhookEvent` (`event_type`/`delivery_id` passed through from the
  caller-supplied `X-Axiam-Event`/`X-Axiam-Delivery` headers, since neither
  is covered by the MAC); on any failure raises the typed
  `WebhookVerifyError`, whose message never includes the expected/computed
  signature or the secret. New public module `axiam_sdk.webhook`
  (`verify_webhook`, `WebhookEvent`, `WebhookVerifyError`,
  `DEFAULT_TOLERANCE_SECONDS`); no new runtime dependency. Vendored
  CONTRACT.md re-synced to contract 1.7 (§13 added).
- OIDC / SSO relying-party helpers (CONTRACT.md §12, contract 1.4): the nine
  canonical operations — `oidc_discover`, `oidc_begin`, `oidc_exchange`,
  `oidc_refresh`, `login_client_credentials`, `introspect`, `revoke`,
  `sso_start`, `sso_complete` — added directly to both `AxiamClient` (sync)
  and `AsyncAxiamClient` (`async def` twins under the same names, SDK-Q08).
  Shared pure logic (PKCE via `secrets`/`hashlib`/`base64`, ID-token
  validation, discovery cache, tenant/client-credential resolution) lives in
  new `_oidc.py`/`_oidc_pkce.py`/`_oidc_idtoken.py`/`_oidc_state.py` modules;
  no new runtime dependency was added. New public types: `OidcConfiguration`,
  `IdTokenClaims`, `AuthorizationRequest`, `OidcTokenSet`,
  `IntrospectionResult`, `SsoStartResult`, `SsoCompleteResult`,
  `OidcStateStore`/`OidcStateEntry`/`MemoryOidcStateStore`, and
  `OAuthProtocolError` — a language-idiomatic sub-type of the existing
  `AuthError`, so existing `except AuthError:` code keeps matching it
  unchanged. `access_token`/`refresh_token`/`id_token`/`client_secret`/
  `code_verifier` are `pydantic.SecretStr`; `state`/`nonce` remain plain
  strings (not secrets, per §12.3 rule 2). ID-token validation (§12.4)
  reuses the existing `JwksVerifier` (extended, not forked) and raises
  `AuthError` with a stable `reason` — `invalid_alg`, `unknown_kid`,
  `invalid_signature`, `invalid_issuer`, `invalid_audience`,
  `token_expired`, or `nonce_mismatch`. `oidc_refresh` runs under the
  existing §9 single-flight refresh guard (extended with
  `run_exclusive_sync`/`run_exclusive_async`), so it can never interleave
  with a concurrent cookie-session `refresh()`, and de-duplicates its own
  concurrent callers. New framework glue: `axiam_sdk.fastapi.oidc_login_router`
  (a two-route `APIRouter`) and `axiam_sdk.django.oidc.oidc_login_views` (a
  `(login_view, callback_view)` pair). Conformance statement updated to
  "§1–§12 (including §6.1 mTLS)".

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Update grpcio requirement from <1.83,>=1.78 to >=1.78,<1.84
- Update grpcio-tools requirement
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8
- Re-sync vendored CONTRACT.md to contract 1.5

### Changed — BREAKING

- **Local token verification now applies the complete CONTRACT.md §10.1
  minimum local-verification set.** Both §10 guards — the FastAPI
  `Depends(require_authenticated_user)` dependency (and the §11
  `require_access`/`require_role` helpers that compose with it) and the Django
  `AxiamAuthMiddleware` — route through a single new entry point,
  `JwksVerifier.verify_access_token(token, expected_tenant_id=...)`. This
  **tightens acceptance**; tokens the AXIAM server mints are unaffected (they
  always carry `exp` and never a future `nbf`), but a guard fed tokens from
  another signer sharing the organization-wide JWKS may start rejecting what
  it previously accepted. That is the intent.

  What changed in behaviour:

  - **`exp` is now REQUIRED (§10.1 rule 2).** Previously the guards checked
    `exp` only *if present*, so a signature-valid token carrying **no** `exp`
    — a permanent credential — was accepted. This is the `SEC-080` defect and
    it was not closed by the JWT library: PyJWT's `verify_exp` default only
    fires when the claim is present (its own `Options` docstring says so), so
    `jwt.decode` accepts a no-`exp` token. `exp` is now in an explicit
    `require` list. An `exp` of the wrong JSON type is also rejected,
    including a numeric *string* such as `"9999999999"`, which PyJWT silently
    coerces with `int()`.
  - **`nbf` is now honoured explicitly (§10.1 rule 3).** PyJWT enforced this
    by default already, but implicitly and untested; it is now pinned by
    tests and covered by the documented clock skew.
  - **Absent `tenant_id`, or no configured tenant, now fails closed
    (§10.1 rule 4)**, and a non-string `tenant_id` is rejected rather than
    compared.
  - **`iss` and `aud` are checked when configured (§10.1 rules 5-6).** Both
    are new, **optional, and unset by default** — no issuer or audience is
    ever assumed or hardcoded, so an existing deployment that configures
    neither sees no change from these two rules. Configure them via the new
    `JwksVerifier(expected_issuer=..., expected_audience=...)` keyword
    arguments, or, for Django, the new `AXIAM_EXPECTED_ISSUER` /
    `AXIAM_EXPECTED_AUDIENCE` settings. `RECOMMENDED_RESOURCE_SERVER_AUDIENCE`
    (`"axiam:user"`) is exported for guards fronting a user-facing resource
    server.
  - **Clock skew is now a named, bounded constant (§10.1 rule 7).** Rules 2
    and 3 allow `DEFAULT_CLOCK_SKEW_SECONDS` (60 s, the RECOMMENDED value)
    of leeway, overridable via `clock_skew_seconds` / Django's
    `AXIAM_CLOCK_SKEW_SECONDS` but hard-bounded by `MAX_CLOCK_SKEW_SECONDS`
    (300 s) — a value outside that range raises `ValueError` at construction
    rather than silently widening acceptance. Previously there was no leeway
    at all, so a token within 60 s of expiry that used to be rejected on a
    skewed clock is now accepted.

- **`JwksVerifier.verify()` has been renamed to
  `JwksVerifier.verify_signature_only_unchecked()`** (source-breaking for
  anyone who called it directly). The method is unchanged: it verifies the
  EdDSA signature and *nothing else*. §10.1 permits such a raw primitive but
  requires that its name make the omission obvious at the call site and that
  it not be the documented guard entry point — `verify_access_token` is now
  that entry point. Callers doing their own policy should switch to the new
  name; callers who expected `verify()` to be a guard were relying on a
  behaviour it never had and should switch to `verify_access_token`.

### Fixed

- Enforce §9 rule 6 invariants in the oidc_refresh coalescer
- Accept any 2xx as success in revoke()
- `oidc_refresh` single-flight coalescer (CONTRACT.md §9 rule 6, contract
  1.6): the async coalescer vacated its in-flight slot **before** publishing
  the outcome (rule 6a, the same shape as the Go SDK bug) and its joiners
  awaited the shared `asyncio.Future` directly, so a single cancelled joiner
  — an `asyncio.wait_for` timeout, a cancelled request task — cancelled that
  *shared* future: the leader's own publication then raised
  `InvalidStateError` after a **successful** wire call (losing the rotated
  token set), and every other participant got a spurious `CancelledError`
  instead of the outcome. Cancelling the caller that *started* the burst
  likewise tore the shared wire call down under all the joiners. The slot now
  holds one `asyncio.Task` that every participant joins via
  `asyncio.shield`, so per-caller cancellation only cancels that caller; the
  slot is cleared by an identity-checked done callback on that same task, so
  publication provably precedes vacating (6a), a settled-but-uncleared slot
  is joined rather than re-dialled (6b), a lagging attempt cannot clear a
  newer attempt's entry (6c), and a caller arriving after full settlement
  performs its own fresh refresh (6d). The sync coalescer's waiters re-tested
  *slot occupancy* to decide whether their own refresh was still in flight
  (rule 6b), so a waiter that had not yet been rescheduled when a newly
  arrived caller legitimately started the next refresh was handed **that**
  refresh's outcome — typically the `invalid_grant` of replaying the token
  the waiter's own (successful) refresh had just consumed. Waiters now hold
  and block on the publication of the attempt they joined. Unchanged:
  exactly one wire call per burst with the outcome shared (§9 rules 1–2), no
  retry on refresh failure (§9.3 — the same exception object reaches every
  caller), and no lock held across the network call.

- `revoke()` (sync and async): a `2xx` other than the literal `200` — e.g. a
  `204 No Content` — is now treated as success, matching CONTRACT.md §12.1
  note 5 as corrected in contract 1.5 ("any 2xx MAY be treated as success,
  RECOMMENDED") and every other SDK's behavior. Previously only `200` was
  accepted and a legal `204` revocation response would incorrectly raise
  (cross-SDK conformance review F-08). A `5xx` still raises `NetworkError`
  and a `401` carrying an `OAuth2ErrorResponse` body still raises
  `OAuthProtocolError` without entering the §9 refresh guard, both unchanged.

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Bump actions/setup-python from 6.3.0 to 7.0.0 (#13)
- Bump pypa/gh-action-pypi-publish from 1.14.0 to 1.14.1 (#14)
- Bump actions/checkout from 7.0.0 to 7.0.1 (#15)
- Ratchet coverage floor 96%->97% (#17)

### Fixed

- Format README code blocks for ruff 0.16 and pin ruff (#18)

## [1.0.0-alpha16] - 2026-07-22

### Added

- Implement get_user_info (CONTRACT.md §1.1)

### Changed

- Vendor userinfo.proto + CONTRACT 1.3 (§1.1 gRPC userinfo)

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#12)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

### Added

- gRPC-only `get_user_info` operation (CONTRACT.md §1.1, contract 1.3): the
  low-latency counterpart of the server's REST `GET /oauth2/userinfo`
  endpoint, invoking `axiam.v1.UserInfoService/GetUserInfo` (new vendored
  `proto/axiam/v1/userinfo.proto`) over the SDK's existing gRPC channel,
  reusing the same `authorization`/`x-tenant-id` metadata as `check_access`.
  Exposed as `get_user_info()` on both `AuthzGrpcClient` (sync) and
  `AsyncAuthzGrpcClient` (async); the request is empty (identity from the
  bearer token) and it returns a typed `UserInfo(sub, tenant_id, org_id,
  email, preferred_username)` where `email`/`preferred_username` are `None`
  unless the token carries the `email`/`profile` scope respectively. A
  no-token call raises `AuthError` client-side without a wire call, and a gRPC
  `UNAUTHENTICATED` drives the same single-flight refresh-and-retry-once path
  as `check_access` (§9). `UserInfo` is re-exported from the package root.
  Conformance statement unchanged (§1–§11; the new operation lives in §1).
- Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1):
  `AxiamClient` and `AsyncAxiamClient` gained additive `client_cert=` /
  `client_key=` parameters (PEM certificate chain + PEM private key, each
  `str` or `bytes`), applied to both the REST (httpx `SSLContext`) and gRPC
  (`grpc.ssl_channel_credentials`) transports. The gRPC authorization clients
  and `build_channel_credentials` accept the same parameters. The two must be
  supplied together (otherwise a construction-time `ValueError`), a non-PEM
  value is rejected, and presenting a client certificate never relaxes strict
  server verification (§6). The private key is secret material — never logged,
  exposed via a getter, or shown in `repr` (§6.1 rule 3 / §7). Conformance
  statement updated to "§1–§11 (including §6.1 mTLS)".

## [1.0.0-alpha2] - 2026-07-16

### Added

- Declarative authorization helpers (CONTRACT.md §11): `require_access` /
  `require_role` for FastAPI (`axiam_sdk.fastapi`, async, takes
  `AsyncAxiamClient`) and Django (`axiam_sdk.django.decorators`, new module,
  sync `AxiamClient` with async-view support). Both compose strictly on top
  of the existing §10 authentication guards, check the authenticated
  request's caller (`subject_id`) rather than the SDK client's own identity,
  and fail closed (503) on a transport failure while calling the authz
  endpoint. `AxiamClient.check_access`/`AsyncAxiamClient.check_access` gained
  an additive `subject_id` keyword argument (CONTRACT.md §11.2) alongside
  their unchanged existing signatures.
- Conformance statement updated to CONTRACT.md §1–§11.

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official Python client SDK for AXIAM. This is an
early, pre-production preview published to PyPI for evaluation and feedback —
the public API may still change before the beta and stable releases.

> Distributed on PyPI as `1.0.0a1` (the PEP 440 spelling of `1.0.0-alpha`).

### Added

- REST client covering the AXIAM API surface (authentication, authorization
  checks, tenant/user/role/resource management).
- gRPC client for low-latency authorization checks (generated stubs shipped in
  the package; no `protoc` needed by consumers).
- FastAPI and Django integration helpers for guarding application routes.
- Strict TLS by default with no certificate-verification bypass surface.
- Fully type-annotated (`mypy --strict`) with a 100%-documented public API.
- Runnable examples for the common authentication and authorization flows.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-python-sdk/releases/tag/v1.0.0-alpha
