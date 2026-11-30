# AuthCrunch Plugin Categories

This catalog describes extension categories alongside the existing
[secrets plugins](../../secrets-plugins/SKILL.md). It describes current integration
points and the contracts needed to develop a backend. Example services and
proposed interfaces are design options, not declarations of published support.

Production backends normally live in separate repositories. Apply the
[repository workflow](repository-workflow.md) to load this guidance from another
workspace, bootstrap its `AGENTS.md` and local skills, or layer a host companion.
In-repository synthetic references belong under `plugins/<category>/<name>` and
follow the [reference contract](synthetic-reference.md); inspect availability
before assuming a category has a runnable example.

Select a category:
[identity stores](#identity-stores), [identity providers](#identity-providers),
[credential authenticators](#credential-authenticators), [messaging](#messaging),
[registration workflows](#registration-workflows),
[session and refresh storage](#session-and-refresh-storage),
[File Vault storage](#file-vault-storage),
[cryptographic signing](#cryptographic-signing),
[external authorization](#external-authorization), or
[claims enrichment](#claims-enrichment).

## Interpret integration status

An exported interface, a place to supply its implementation, and configuration
that constructs it are three separate capabilities. Verify all three for the
requested consumer. Root `authcrunch.NewServer`, direct `authn.NewPortal`, a
standalone refresh manager, and a host-framework adapter are different consumers.

The sections below distinguish **current APIs** from **implementation contracts**
for new plugins. Apply the [development blueprint](development-blueprint.md) for
module layout, typed configuration, the dedicated public `parser` package,
construction, compatibility, and test workflow. Existing settings and raw
instruction parsers do not imply that a generic plugin parser exists. Any new
configuration surface needs its own reusable parser and consumer coverage.

Configure and attach plugins before serving requests. Use detached config and
runtime objects on replacement, keep the active runtime usable if construction
fails, and explicitly dispose caller-owned clients/workers. New backend tests
must exercise the actual consuming workflow; the existing tests linked below
establish only their current implementations' behavior.

## Identity stores

**Purpose:** own accounts, credential verification, and supported account
operations in a database such as PostgreSQL, DynamoDB, or Consul. An account
store has stronger identity and mutation responsibilities than a secrets reader.

**Current APIs:** [ids.IdentityStore](../../../../pkg/ids/store.go) includes
identity metadata, authentication requests, configuration, and account-management
operations. A Go host can construct/configure an implementation and supply it in
`authn.PortalParameters.IdentityStores`; select its `GetName()` in
`PortalConfig.IdentityStores`. `NewPortal` requires `Configured()` to be true.
The [shared config](../../../../pkg/ids/config.go) and factory accept only `local`
and `ldap`. Root hosts can instead derive an `ids.ExternalIdentityStoreConfig`
from normalized backend configuration, append it to `Config.ExternalIdentityStores`,
and provide a configured handle in `ServerOptions.IdentityStores` to
`NewServerWithOptions`. This explicit borrowed-handle path preserves root
assembly without registering a new factory kind. Both paths must satisfy the
consuming authentication flow and metadata/icon APIs.

**Implementation contract:**

- Bind operations to the configured realm and backend instance. Use stable,
  immutable account identity independently of usernames or display claims.
- Declare supported operations. A read-only directory must reject unsupported
  writes explicitly instead of reporting success or modifying another backend.
- Define transaction and revocation semantics for deletion, disablement, password
  changes, roles, and factor changes. Snapshot returned attributes; do not retain
  mutable caller data or let account recreation revive old identity evidence.
- Treat optional feature capabilities separately. Refresh checks
  `WithRefreshIdentity(context.Context, requests.AuthenticationEvidence,
  func(identity.RefreshIdentity) error) error`; its callback must serialize
  issuance with security mutations. The portal's downstream OIDC adapter also
  requires a `local` store kind. Profile operations require a current local login
  and `ids.IdentityRequestStore`. Do not impersonate the `local` kind to bypass
  these limits or claim that base-interface conformance enables every feature.

Audit every exposed issuance route for a new kind. On `/basic/login/<realm>`,
the [authentication path](../../../../pkg/authn/handle_authenticate_basic_auth_request.go)
sets the method from `GetKind()`, while
[login issuance](../../../../pkg/authn/handle_http_login.go) now applies identity
transaction and challenge-policy checks to the selected identity store when its
kind matches the authentication method, including injected SQLite stores.
`WithRefreshIdentity` provides the transaction; stores without it retain their
legacy nontransactional behavior. The
[SQLite owner](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/identitystore) defines password-only support,
immutable evidence, enrollment replay protection and portal acceptance.

**Acceptance:** real login through the selected realm; unknown, disabled, and
recreated accounts; rejected cross-realm operations; concurrent credential
mutation versus issuance; challenge-policy rejection on every exposed login
route; explicit unsupported operations; fresh config/reload and caller-owned
cleanup. Trace current composition in
[portal tests](../../../../pkg/authn/portal_test.go), capability checks in
[refresh integration](../../../../pkg/authn/token_refresh_runtime.go),
[OIDC integration](../../../../pkg/authn/oidc_runtime.go), and
[profile binding](../../../../pkg/authn/profile_identity.go). The
[local identity contract](../../local-identity-database/SKILL.md) owns existing
transactional local behavior; another backend must document its own guarantees.

## Identity providers

**Purpose:** authenticate through an upstream federation service or protocol,
returning verified identity evidence and attributes. A new OAuth vendor often
fits existing OAuth configuration or a driver extension; that does not require
a new provider category or protocol kind.

**Current APIs:** [idp.IdentityProvider](../../../../pkg/idp/provider.go) exposes
configured metadata and `Request(operator.Type, *requests.Request) error`.
Supply a configured implementation through
`authn.PortalParameters.IdentityProviders`, selected by name in
`PortalConfig.IdentityProviders`. The [shared configuration](../../../../pkg/idp/config.go)
and factory support `oauth` and `saml`. Optional `idp.HTTPLoginProvider` supplies
a typed Login result and a declared browser-cookie name through the canonical
`/provider/<realm>` route and login icon. The portal checks the boundary and signs
validated identity; the backend owns protocol verification, expiry and replay.
The [SQLite ticket provider](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/ticket) implements this
capability with trusted application issuance and browser-bound consumption.
Root embedders derive `idp.ExternalIdentityProviderConfig` from normalized backend
configuration and inject the matching ready handle through
`ServerOptions.IdentityProviders`. The root validates exact metadata and readiness
before acquiring resources, preserves optional interfaces and caller-owned
attachment state, and never configures or closes the borrowed provider. Optional
attachment consumers require a nonnil attachment and an already-bound explicit
StoreName by default; unnamed private attachments remain lazy. A fresh explicit
Consumer may instead opt in through `ServerOptions.IdentityProviderAttachmentStores`
to bind the root's actual local store before publication. Follow the
[attachment ownership and failure contract](../../local-identity-database/references/external-accounts.md#configuration-and-ownership);
this does not transfer provider ownership or replace existing bindings.
Pure root validation checks selected names/realms, including unknown selections. Backend
factory dispatch remains limited to its existing built-in kinds.
Other protocol extensions still require their own verification and integration;
implementing IdentityProvider alone does not install arbitrary callback routes.

**Implementation contract:** bind issuer/tenant and immutable upstream subject;
validate protocol state, destination, audience, signatures, and replay at the
provider boundary. Construct claims only after successful verification. Keep
upstream credentials and refresh tokens separate from portal session credentials.
Define cancellation, logout, and browser correlation according to the protocol;
check legacy interface constraints before promising request-context propagation.

The reusable downstream OpenID Provider has a different boundary:
`oidc.NewProvider(config, verifier, options)` accepts
[oidc.IdentityVerifier](../../../../pkg/oidc/identity.go). That verifier checks
current identity and serializes revocation with issuance; it is not an upstream
OAuth driver. Supporting that API independently does not remove the portal
adapter's local-store restrictions.

**Acceptance:** a local provider fixture completes the real browser/HTTP flow;
untrusted issuer, wrong audience, stale state, replay, and rejected credentials
cannot mint portal credentials. Verify exact claims, realm selection, logout,
and provider shutdown. Existing [OAuth](../../oauth-identity-provider/SKILL.md)
and [SAML](../../saml-identity-provider/SKILL.md) contracts own those protocols;
the [downstream OIDC owner](../../authentication-portal-oidc/SKILL.md) owns its
separate verifier and issuance contract.

## Credential authenticators

**Purpose:** validate HTTP Basic credentials or API keys through an external
credential service without implementing an interactive federation protocol.
This is distinct from fetching a configured secret or evaluating resource access.

**Current APIs:** [authproxy.Authenticator](../../../../pkg/authproxy/authenticator.go)
has `GetName() string`, `BasicAuth(*authproxy.Request) error`, and
`APIKeyAuth(*authproxy.Request) error`. Attach implementations with
[Gatekeeper.AddAuthenticators](../../../../pkg/authz/gatekeeper.go). Configure
`PolicyConfig.AuthProxyConfig` realm entries and their enabled credential methods;
`PortalName` must match the authenticator's `GetName()`. Registration filters by
that name. A successful attachment call alone does not prove every realm has a
backend; validate mappings with `HasAuthProxies()` before serving.

The [request/response model](../../../../pkg/authproxy/request.go) carries source
address, realm, presented secret, and a response payload. The
[credential parser](../../../../pkg/authz/validator/auth.go) supplies Basic's
base64-encoded credential string as `Secret`; API-key input is the trimmed header
value. In [validator consumption](../../../../pkg/authz/validator/sources.go),
`IsPlainPayload` selects trusted JSON identity data parsed by `user.NewUser`
versus a signed token verified by the keystore. Plain identity data does not
receive JWT signature verification. The authenticator must establish its trust
before returning it.

**Implementation contract:** honor those input representations and declare
which methods are supported; verify first, then populate an independent response.
Reject credentials for the wrong realm and never return a success payload after
a backend error. Credential success remains subject to gatekeeper policy. Keep
secrets out of metadata, errors, and cache keys exposed to operators.

The optional `ContextAuthenticator` propagates HTTP cancellation and
`FreshAuthenticator` bypasses credential cache reads/writes when current backend
state must be checked on every request. Legacy methods remain compatible.
Cache keys include the Basic/API-key method, payload class, source address,
realm and secret digest. Use the
[credential owner](../../credential-authenticators/SKILL.md) for the SQLite
API-key implementation and exact capability semantics.
Attach once before concurrent use; the host retains lifecycle ownership of
manually supplied authenticators.

**Acceptance:** exercise real protected requests with valid/invalid Basic and
API-key credentials, wrong realm, disabled method, unmapped name, backend outage,
and local ACL denial after successful authentication. Check fresh and cached
identity paths, cross-method cache isolation, and the documented revocation
window. Use the real
[validator auth path](../../../../pkg/authz/validator/auth.go), not only a direct
call to the plugin method.

## Messaging

**Purpose:** deliver registration, confirmation, approval, or notification
messages through email APIs or other delivery backends. SMS is a possible
extension if its addressing and content requirements are modeled explicitly.

**Current APIs:** [messaging.Provider](../../../../pkg/messaging/provider.go)
defines `Validate`, `AsMap`, `Kind`, and `Send(*messaging.SendInput) error`.
[SendInput](../../../../pkg/messaging/send_input.go) has subject, body, recipients,
and credentials. The factory and [Config](../../../../pkg/messaging/config.go)
recognize concrete email and file providers. `Config.AddProvider(name, Provider)`
binds caller-owned runtime backends before Validate; bindings are not serialized.
Registration's [delivery selection](../../../../pkg/registry/local_user_registry.go)
consumes these generic providers in addition to built-in email/file handling.
The [SQLite outbox](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/messaging) supplies durable acceptance
and trusted worker claim/acknowledgement operations. It does not deliver SMTP.

**Implementation contract:** specify typed sender/destination configuration,
credential references, supported content/recipient formats, and bounded delivery.
Add parser, runtime binding, lifecycle, and consumer wiring together. `Send` has
no context; SQLite additionally exposes SendContext, while existing registration
calls remain bounded by the configured queue timeout.

Define whether success means provider acceptance or final delivery; existing
`Send` returns only an error. Design delivery IDs/status separately if needed.
Bound retries and account for ambiguous acceptance so a timeout does not send
unlimited duplicate verification messages. Keep template rendering and escaping
with its owner, and ensure metadata does not disclose credentials or message
bodies. A messaging plugin does not make SMS/email an available MFA checkpoint.

**Acceptance:** trigger a real registration notification and inspect the message
received by a local delivery fixture. Cover recipient selection, hostile template
values, authentication rejection by the service, timeouts, bounded retries, and
duplicate-delivery policy. Current
[provider tests](../../../../pkg/messaging/provider_test.go) and
[registration email tests](../../../../pkg/registry/local_user_registry_email_test.go)
are useful starting points, not coverage of a new channel.

For bounded SMTP delivery, the existing `EmailProvider` exposes `SendContext`.
Its context controls the actual connection, including handshake and submission;
do not emulate cancellation by abandoning a goroutine around legacy `Send`.
Delivery may have succeeded before a transport error, so queue consumers still
need at-least-once handling. The
[SQLite messaging owner](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/messaging) defines exact lease
expiry, configuration validation and worker ownership.

## Registration workflows

**Purpose:** manage invitations, confirmations, approvals, and account creation.
Delivery belongs to messaging; durable authenticated account operations belong
to the identity store. Full directory synchronization or a SCIM HTTP service
would require additional protocol/application APIs beyond registration.

**Current APIs:** [registry.Provider](../../../../pkg/registry/provider.go)
includes validation/activation, credential and messaging binding, pending-entry
operations, policy presentation, notifications, and `AddUser`. Direct consumers
can attach an initialized provider through
[Portal.AddUserRegistry](../../../../pkg/authn/portal.go). The portal config must
select that registry by name; attachment validates its selected identity store
and realm and refuses multiple registries for the same store. It recomputes
portal-owned signup metadata without changing shared store icons. The method
does not construct or activate the plugin; callers supply a ready provider.

[registry.Config](../../../../pkg/registry/config.go) stores only local provider
configurations, and [NewServer](../../../../server.go) constructs their runtimes
with `NewRuntime`. Custom providers use `Config.ExternalUserRegistries` derived
descriptors and borrowed `ServerOptions.UserRegistries` bindings. The
[SQLite registration owner](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/registration) describes pure
validation, explicit selection, readiness, fingerprints and ownership. Both root
injections and directly attached providers remain caller-owned; `Portal.Close`
does not close registries.

The portal's [confirmation handler](../../../../pkg/authn/handle_register.go)
uses optional `registry.ConfirmationProvider` before any legacy pending-entry
read/delete/AddUser calls. Success means a confirmed enabled account and produces
a 303 to login; failure does not fall through or send an admin approval notice.
The [SQLite workflow](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/registration) binds hashed pending
credentials to the SQLite account store, creates idempotently, and queues
confirmation through the SQLite outbox. Its two database files use recoverable
enrollment IDs, not a claimed cross-file transaction.

Providers without the capability retain the legacy read/code-check/delete/AddUser
sequence, passing the registration ID as req.Query.ID. Those separate operations
still lack the stronger recovery contract and can delete evidence before a failed
AddUser. Do not claim the new SQLite semantics apply to legacy registries.

**Implementation contract:** define the enrollment states and authorized
transitions, expiry, single-use confirmation/approval, username/email conflicts,
and duplicate request handling. Bind pending entries to their intended identity
store. Complete account creation and consume approval evidence under a documented
transaction/idempotency strategy; do not report account creation merely because
notification delivery succeeded. Protect pending credentials and keep raw
registration entries out of `AsMap`, which the portal may log.

**Acceptance:** a real submission, confirmation/approval, and account creation
permits subsequent login; expired/replayed evidence, duplicate users, wrong
store binding, and interrupted creation do not create unauthorized accounts.
Verify failure recovery and cleanup without disposing another runtime's state.
[Registry runtime tests](../../../../pkg/registry/runtime_test.go) demonstrate
separation of local config/runtime and worker ownership.

## Session and refresh storage

**Purpose:** retain refresh families and support atomic issuance, rotation,
revocation, and replay detection across consumers. A generic key/value cache
is insufficient for the required atomic semantics.

**Current APIs:** [tokenrefresh.Store](../../../../pkg/authn/token_refresh/store.go)
defines `Create`, `Lookup`, `Rotate`, and `Revoke` with contexts.
`tokenrefresh.NewManager(store, identity, signer, policy, binding)` accepts a
custom store. Optional `ReplacementStore` and `SessionValidator` add atomic
fresh-login replacement and non-rotating liveness checks. Configured portal
selection requires `ManagedStore` metadata/readiness/generation activation and
an immutable `ActiveStore` combining those capabilities. Root descriptors
(`Config.ExternalRefreshStores`) and runtime handles
(`ServerOptions.RefreshStores`) remain separate; handles are borrowed.

The [SQLite refresh plugin](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/refreshstore) uses a local database shared
by compatible clients and processes. The storage plugin owns its parser,
database migration and storage-specific consumer tests. Core verifies the
portable refresh binding and publication behavior.

The [portal integration](../../../../pkg/authn/token_refresh_runtime.go) owns a
`MemoryStore` when `TokenRefreshConfig.Store` is empty. A named selection requires
enabled refresh, exact limits and root state, or an equivalent standalone
persisted changing epoch. There is no memory fallback. Follow the
[managed storage contract](../../refresh-token-implementation/references/managed-storage.md)
for preparation, pending publication, failed activation and ownership.
[Persistent state](../../../../pkg/state/store.go) uses a concrete filesystem
store; OIDC grants and portal-free OAuth sessions have their own state. A
refresh-store implementation does not distribute all portal sessions or replace
those independent stores.

**Implementation contract:** implement the atomic and binding rules on the
`Store` declaration across all clients/processes. Rotation must recheck revision,
current digest, revocation, and deadlines at commit; spent-token replay revokes
the matching family. Retain replay history while descendants remain usable and
keep caller-owned snapshots independent. Never persist raw refresh credentials.

Define transaction isolation, capacity admission, expiry, outage, ambiguous
commit, restart, and durability/failover behavior. Losing acknowledged revocation
or spent-token history must not silently revive authority. Implement optional
capabilities only when their atomic contracts can be met; do not approximate
replacement with a non-atomic revoke-then-create sequence. Shared storage alone
does not establish consistent identity policy or cross-instance signing keys.

**Acceptance:** use independent clients against the same local backend fixture;
race rotations and replacements, replay a spent token, restart a client, revoke
from another client, and simulate failed commits. Assert family isolation,
retained replay history, and no credentials issued from failed operations. For
managed selection, also prove transaction-local generation checks, exact legacy
migration, old-handle exclusion, pending/failed publication, borrowed ownership,
complete removal and partial multi-store activation. Real COMMIT uncertainty
requires a real storage failure; synthetic joined errors test classification only. The
[refresh owner](../../refresh-token-implementation/SKILL.md) and
[identity owner](../../refresh-token-identity/SKILL.md) define issuance/identity
ordering; [capacity tests](../../../../pkg/authn/token_refresh/capacity_test.go)
illustrate the required atomic replacement behavior.

## File Vault storage

**Current APIs:** implement `documents.Backend` and return it from a
`documents.Factory`. An embedding server supplies named factories in
`ServerOptions.DocumentsFactories`. A direct portal supplies its selected
`PortalParameters.DocumentsFactory`. The portal config uses `Documents.Store`
with `API.DocumentsEnabled`. The host owns the selected backend’s storage configuration.
The portal owns the opened handle and validates identity realms before setup.

**Backend contract:** preserve the stable portal ID, immutable account UUID
and source, owner-only writes, recipient-specific envelopes, ciphertext
quotas, expiry, and atomic publication and revocation. The portal owns HTTP
admission and identity verification. Use the shared protocol validators and
availability/uncertainty errors. Keep storage IO out of directive parsing
and give requests a bounded context.

**Acceptance:** run a real TLS browser-session journey through the embedded
portal or host, including encrypted upload and read, sharing, revocation and
restart. Verify retries and concurrent mutations at storage boundaries. Use
the [File Vault skill](../../authentication-portal-documents/SKILL.md) for the
protocol and API rules.

## Cryptographic signing

**Purpose:** sign approved token claims using a selected local or remote key,
including a KMS/HSM-backed implementation that retains its private key remotely.
A secrets plugin retrieves material; a signing plugin performs the operation.

**Current APIs:** [tokenrefresh.Signer](../../../../pkg/authn/token_refresh/manager.go)
exposes `Sign(context.Context, map[string]any) (string, error)` and is injected
into `NewManager`. Its input is canonical claims; the output is a signed token.
The portal supplies its own signing adapter. Optional
[kms.AccessSigner](../../../../pkg/kms/access_signer.go) bindings select borrowed
access signers through root descriptors or standalone portal parameters, with
strict profiles and independent staged-output verification. Omitted selection
retains concrete [kms.CryptoKeyStore](../../../../pkg/kms/crypto_keystore.go) and
[CryptoKey](../../../../pkg/kms/crypto_key.go) paths. Downstream OIDC has
[separate key loading/signing](../../../../pkg/oidc/keys.go). None of these facts
establishes a general remote-signer registration or arbitrary `crypto.Signer`
injection into portal configuration.

The working [local RSA-PSS reference](../../cryptographic-signing/SKILL.md)
lives at `plugins/cryptographic-signing/rsapss`. It provides PS256 signing, a
public directive parser, detached public JWKS, and refresh-engine consumer tests.
Core RSA verification accepts its PS256 tokens with the required salt length;
core RSA signing defaults remain unchanged. This is local-key, engine-level
composition plus explicit root/portal access selection, not a remote backend or
automatic downstream OIDC selection. Read
[selected access signing](../../cryptographic-signing/references/selected-access-signing.md)
for descriptor, profile-parser, loaded-key, ownership and validation contracts.

**Implementation contract:** select allowed algorithm, key identity, token
purpose, and key version through trusted configuration. Preserve supplied claims
and deadlines; the signer must not grant roles, extend a session, or choose an
algorithm from untrusted request data. Specify signing-input/digest handling and
signature encoding for the backend, and independently verify generated tokens.

General integration also needs public verification-key discovery, stable `kid`
selection, rotation/verification overlap, and consumer-specific issuer/token
rules. A non-exportable private key remains non-exportable through configuration
and administrative APIs; public JWKS material has separate ownership. Bound
remote calls, dispose owned clients, and preserve the engine's sign/commit order:
a successful remote signature alone is not permission to publish credentials.

**Acceptance:** verify tokens with an independent public-key verifier, reject
wrong algorithm/key/purpose, preserve exact claims, and test key rotation and
remote failure before session commit. Exercise full portal issuance/JWKS or
OIDC only when those integrations are implemented. The
[JWKS owner](../../authentication-portal-jwks/SKILL.md) and
[OIDC owner](../../authentication-portal-oidc/SKILL.md) define their distinct
publication and token contracts.

## External authorization

**Purpose:** evaluate whether an authenticated subject may perform an action on
a resource, using an external policy service. OPA-style policy evaluation or a
relationship-based service are potential backends. Credential verification and
claim retrieval remain separate operations.

**Current APIs:** `pkg/authz/external.Backend` supplies context-aware `Decide`
calls with typed `Request`/`Result`. `external.New` validates and snapshots the
policy and identity binding. `Gatekeeper.SetExternalAuthorizer` and
`TokenValidator.SetExternalAuthorizer` attach required decisions before serving.
The working backend lives at `plugins/external-authorization/httpjson` and has
its own transport config/parser; core has a separate binding config/parser.
The [owning contract](../../external-authorization/SKILL.md) defines exact public
APIs, grammar, JSON protocol, deadlines, lifecycle and consumer acceptance.

Local authentication, constraints and ACLs must allow before external evaluation.
A remote allow cannot override local denial. The shared enforcement path covers
fresh and cached credentials, Basic/API-key authentication, and authenticated
OAuth sessions. Explicit bypass routes remain bypasses. Every request path
interpretation requires an explicit allow within one total deadline; service
failures deny access. There is no decision cache or implicit claims/header mutation.
Only selected authenticated attributes are sent; query/body/credential forwarding
is not implicit. Unsupported response fields and obligations fail closed.

The host owns backend construction, attachment and disposal. This public runtime
hook does not create a root JSON backend factory or host-module registration.
**Acceptance:** real TLS login and protected requests, an actual HTTP decision
service, no forwarding on required rejection, local/remote denial precedence,
authentication-cache and OAuth-session reevaluation, domain isolation, malformed
responses, timeouts and endpoint failure. The portable consumer also runs in an
isolated external module. See the owner for test paths and validation commands.

## Claims enrichment

**Purpose:** retrieve trusted organization, group, entitlement, or other identity
attributes for a known subject. The result supplies data; the relevant transform,
challenge, issuance, or authorization policy decides what that data permits.

**Current APIs:** `pkg/authz/enrichment.Backend` supplies context-aware lookups.
`enrichment.New` validates and snapshots its typed binding configuration;
`Gatekeeper.SetClaimsEnricher` and `TokenValidator.SetClaimsEnricher` attach it
before serving. The validator uses detached attributes for each ACL decision,
including cached users and `AuthorizeUser`. The runnable reference lives at
`plugins/claims-enrichment/static`, with its dedicated public parser and a real TLS
login-to-protected-resource test also executed from an isolated external module.
See the [implemented contract](../../claims-enrichment/SKILL.md) for exact APIs,
configuration, trust boundaries, lifecycle, and coverage.

This is request-time enrichment. Portal transforms and issuance remain separate;
there is no automatic root-config or authdb plugin loader. Only declared
custom fields can enter the detached claim map, with explicit identity/source
binding. Values support all JSON types; ACL matching retains its string and
string-list types.
Backend data does not rewrite JWTs, normalized roles, authentication evidence,
headers or cached users. Plain custom keys are additive; authenticated-claim
collisions fail. Missing data replaces earlier `enrichment.*` values; errors fail
authorization. Already completed decisions are snapshots, not transactions
with directory changes.

**Broader extension contract:** define a context-aware lookup receiving the server-selected
immutable identity plus issuer/backend/realm or tenant binding, requested
attribute names, and relevant audience/purpose. Return a fresh typed attribute
set with defined source/version/freshness information. Never key a cross-provider
lookup by mutable email, display name, or caller-supplied username alone.

Allowlist output fields and their types; distinguish absent, null, empty,
malformed, and explicitly removed values. Define collision and source precedence
before merging. Protect subject/issuer/audience, token times and identifiers,
credential versions, authentication evidence (`amr`, `acr`, `auth_time`), factor
inventory, and provider-owned claims. Ordinary enrichment must not manufacture
those values. Role/entitlement additions require an explicit trusted source and
mapping; retain provenance so data from a user-editable profile cannot grant
privileges merely because it later appears in a signed token.

Select and implement the lifecycle deliberately:

- **Issuance-time enrichment:** obtain verified subject attributes before the
  selected transform/challenge/claim-issuance phase. Define consistent behavior
  for initial login, refresh, direct authentication, and downstream OIDC. The
  existence of a transform call in several paths does not automatically install
  a remote client safely in all of them.
- **Request-time enrichment:** use a detached authenticated identity and feed the
  result to the request's authorization decision. Do not mutate a shared cached
  user or imply the new attributes were signed into an existing JWT.

Required security attributes fail the operation on outage, wrong type, or stale
validity. Optional presentation data can be omitted under an explicit policy;
that policy must not retain stale privileges. Bound/cache lookups by complete
identity and source/policy version, isolate tenants, and define how removed
entitlements reach the final consumer. Already issued access tokens retain their
claims until expiry or an implemented revocation/request-time check; backend
updates alone do not rewrite them.

Remote work must respect existing identity transactions and locks. Do not insert
an unbounded network call into a callback that serializes credential mutation
with issuance. Design a bounded acquisition plus freshness/version validation
strategy, or an explicitly bounded transaction contract, and test mutation
races before promising atomic revocation.

**Acceptance:** a verified login obtains a synthetic entitlement and the actual
protected-resource policy observes it; a different tenant with the same display
identity does not. Reject reserved-field overwrite, forged provider claims,
wrong types, and malformed JSON; treat recursive template text as literal data.
Verify unchanged caller/cached maps and entitlement removal on refresh and request-time checks as applicable.
Cover outage/expiry and races with account or role changes. Existing
[transform/challenge guidance](../../authentication-portal-challenges/SKILL.md),
[refresh identity guidance](../../refresh-token-identity/SKILL.md), and
[OIDC verifier contract](../../../../pkg/oidc/identity.go) own the authentication
and transaction guarantees this extension must preserve.
