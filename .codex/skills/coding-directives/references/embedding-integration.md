# Embedding Integration Boundaries

The in-repository standalone host is `cmd/authdb`, using `pkg/httpserver.Serve`.
Its [owning skill](../../authdb/SKILL.md) describes the JSON envelope, HTTP parser,
TLS listener, mounts, and shutdown contract.

Use these entry points when preparing configuration for an embedding server.
The host owns block traversal, tokenization, placeholder expansion, and private
credential storage. Encode each statement with `cfgutil.EncodeArgs`; reject
empty tokens before encoding. Library parser availability does not establish
that a downstream configuration language already recognizes a directive.

| Surface | Public parser | Apply to production configuration |
| --- | --- | --- |
| Named custom ACL field body | `pkg/acl/parser.NewACLFieldConfigFromDirectives(name, statements)` | Collect all fields, then `PolicyConfig.ConfigureAccessListFields`; validate the completed policy before runtime construction |
| Logging block body | `pkg/logging/parser.NewLoggingConfigFromDirectives(statements)` | `Config.Logging` before `NewServer`; wrap independently owned host loggers through `logging.Filter` |
| Runtime state body | `pkg/state/parser.NewStateConfigFromDirectives(statements)` | `Config.State` before `NewServer` |
| Standalone HTTP listener body | `pkg/httpserver/parser.NewHTTPServerConfigFromDirectives(statements)` | `httpserver.Serve` with the root security configuration |
| `oauth application <nickname>` | `pkg/oidc/parser.NewOAuthApplicationConfigFromDirectives(header, statements, persisted)` | `Config.AddOAuthApplication` |
| OIDC provider body | `pkg/oidc/parser.NewOIDCProviderConfigFromDirectives(statements, applications)` | `PortalConfig.ConfigureOIDCProvider`; root `Config.ConfigureOIDCProvider` resolves registered applications through this parser |
| `token refresh` body | `pkg/authn/token_refresh/parser.NewTokenRefreshConfigFromDirectives(statements)` | `PortalConfig.RefreshTokens`; optional `store NAME` selects a prepared managed binding |
| SQLite refresh backend body | [SQLite backend parser](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/refreshstore/parser) | Normalize backend configuration before deriving `tokenrefresh.ExternalStoreConfig` and opening its host-owned runtime |
| Cross-device login statements | `pkg/authn/cross_device/parser.NewCrossDeviceLoginConfigFromDirectives(statements)` | `PortalConfig.CrossDeviceLogin` |
| Admin API statements | `pkg/authn/admin_api/parser.NewAdminAPIConfigFromDirectives(statements)` | `PortalConfig.ConfigureAdminAPI` preserves profile API configuration |
| Complete `cookie ...` statements | `pkg/authn/cookie/parser.NewCookieConfigFromDirectives(statements)` | `PortalConfig.ConfigureCookies` |
| Direct OAuth authorization statements | `pkg/authz/oauth/parser.NewOAuthAuthorizationConfigFromDirectives(policyName, statements)` | `PolicyConfig.ConfigureOAuth`; root `NewServer` resolves shared providers |
| Upstream OAuth provider body | `pkg/idp/parser.NewOAuthIdentityProviderConfigFromDirectives(name, statements)` | `Config.IdentityProviders`; this adapter delegates grammar to `pkg/idp/oauth/parser` |
| Native login client body | `pkg/authclient/parser.NewAuthenticationClientConfigFromDirectives(statements)` | `authclient.NewClient` with explicit refresh body transport |

For an upstream provider's `login store NAME namespace NAMESPACE` setting,
construct host-owned `oauth.LoginStore` clients after restoring configuration and
pass them through `NewServerWithOptions` / `ServerOptions.OAuthLoginStores`.
Missing bindings fail closed. Draining/closing a root never closes these borrowed
clients; the host must close them after every consumer drains. The provider's
[login storage contract](../../oauth-identity-provider/references/login-storage.md)
defines atomicity, errors and the separate boundaries of full portal HA.

For managed portal refresh, derive `tokenrefresh.ExternalStoreConfig` from the
normalized backend and put it in `Config.ExternalRefreshStores`. Supply the exact
ready handle in `ServerOptions.RefreshStores`. All declarations require valid
bindings, including unused declarations; only selected stores activate. A portal
selection requires enabled refresh, matching limits and root `Config.State`.
Root construction captures metadata/readiness before opening owned resources,
then activates a generation after final configuration and loaded trust binding.
It never closes the borrowed handle or duplicates its families into root state.
Standalone callers inject `PortalParameters.RefreshStore`; the returned portal
remains pending until its one `ConfigurePersistentState` call succeeds. Follow
the [managed refresh contract](../../refresh-token-implementation/references/managed-storage.md)
for the caller-owned changing epoch, failed-publication latch and disposal order.

For an external identity store, normalize its backend configuration through the
backend parser, derive `ids.ExternalIdentityStoreConfig` with
`NewExternalIdentityStoreConfig`, and add it to `Config.ExternalIdentityStores`.
Pass the matching configured handle in `ServerOptions.IdentityStores` before
root construction. The root validates exact bindings and borrows handles; the
host owns disposal on every success/failure path. Do not use built-in kinds for
external stores. Descriptors join the root persistence binding while backend
proof epochs remain backend-owned. This derived descriptor is not an additional
operator grammar: the backend's public parser owns its configuration.

For an external registration workflow, use
`registry.NewExternalUserRegistryConfig` after backend normalization and put the
descriptor in `Config.ExternalUserRegistries`. Inject its ready handle in
`ServerOptions.UserRegistries`; select its name explicitly in each portal's
`UserRegistries`. Root validation is pure until runtime bindings arrive, then
checks metadata/readiness before resource acquisition. The root does not mutate
or close borrowed workflows. Backend constructors and the host own exact account
and messaging handle correspondence and deployment origin/mount alignment.
The descriptor participates in persistent configuration binding. The
[registration owner](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/registration) defines signup metadata,
legacy defaults, confirmation and post-registration navigation.

For external identity providers, derive `idp.NewExternalIdentityProviderConfig`
from normalized backend configuration and supply the descriptor through
`Config.ExternalIdentityProviders`. Supply the exact configured handle through
`ServerOptions.IdentityProviders`. Retain optional HTTP and attachment interfaces;
the root does not configure, close or clone borrowed providers. Existing bindings
are never replaced. To bind a fresh explicit attachment to a root-owned local
store, opt in that provider through runtime-only
`ServerOptions.IdentityProviderAttachmentStores`; include its typed attachment
configuration in the normalized descriptor. The
[attachment owner](../../local-identity-database/references/external-accounts.md#configuration-and-ownership)
defines early checks, store ownership and failure disposal. Unknown
provider selections and name/realm collisions fail pure root preflight. Omitted
portal backend selections include external providers; explicit selections do not
expand. See the [ticket provider owner](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/ticket) for
trusted issuance, transient implicit identities and pending-ticket durability.

The root completes attachment wiring for owned and explicitly opted backends,
then sets runtime-only
`PortalParameters.IdentityAttachmentsBound`. This tells the portal that its caller
has completed wiring for every supplied store/provider. Other borrowed attachment
setup remains the host's responsibility. Standalone callers retain automatic binding
unless they set this flag. Configured checks backend readiness. Root additionally
requires optional attachment consumers to return a nonnil attachment and verifies
that a non-opted explicit StoreName is already bound; it never allocates unnamed attachment
state during validation or claims broader account-store health. Do not install
persistent root state in borrowed handles.

Read the feature's owning skill for its exact grammar, defaults, and exclusions.
Keep downstream handlers thin; do not copy field allowlists or parse the same
settings independently. Do not route upstream OAuth settings into `pkg/oidc`.

Build a fresh configuration graph. Collect named applications before resolving
provider bodies, regardless of textual order. Provision omitted client IDs,
secrets, and provider signing keys through the explicit `oidc` provisioning
APIs, and persist the result before adaptation. Ordinary application adaptation
and `Config.Validate` do not generate credentials. Restore registrations by
nickname; a missing credential store must not silently rotate client identity.

Configure cookies through their parser or `SetCookieNamePrefix` before runtime
construction. Assigning `CookieNamePrefix` after `cookie.NewConfig` leaves
initialized names intact. An enabled token-refresh cookie-name override takes
precedence over the shared refresh role. Keep access, opaque refresh, OIDC
session, and pending-request cookies distinct.

One OIDC provider belongs to one portal. Its explicit realm list selects local
identity stores allowed to participate; enabling a store on the portal alone
does not grant OIDC participation. When refresh and OIDC coexist, they require
the same canonical HTTPS origin and mount. Provider signing keys must remain
separate from ordinary access-token verification keys.

Persisted configuration alone is not session persistence. Omitted `Config.State`
keeps volatile runtime behavior when no managed refresh store is selected.
A selected store requires it. Opt-in [runtime state](../../runtime-state/SKILL.md)
retains generated keys, completed portal/direct-OAuth sessions, refresh families
and OIDC grants. Pending interactions still require fresh login. It is local
single-owner storage: drain and close the old runtime before opening its
replacement. New-before-old-close fails; no distributed or overlapping reload
contract is implied. Provisioned registrations and explicit key files remain
host-owned configuration resources.

Resource ownership follows construction. `NewServer` records components as soon
as construction succeeds and unwinds errors in reverse order, including the
component whose configuration failed. `Server.Close() error` is public,
idempotent, and concurrent-safe; it waits for the same disposal and joins
cleanup errors. Optional component `Close()`/`Close() error` methods preserve
existing dispatcher interfaces. Shared providers are closed once, after portals and gatekeepers.
Registries receive independent runtime copies through
`LocalUserRegistryProvider.NewRuntime`; configuration never owns their caches.

The host supplies a fresh configuration graph per runtime and must not mutate it
while serving. It owns listeners, replacement publication, and request draining:
remove a runtime from routing and drain its requests before Close. Root lookup
returns `ErrServerClosed` after disposal starts; retained portal and gatekeeper
pointers reject new HTTP work after Close. Portal BasicAuth and OAuth provider
authentication also fail closed. Shutdown is not an HTTP server drain operation.
Coordinate shared identity-file writers during replacement; lifecycle ownership
does not add multi-process database transactions or a live configuration editor.

`Portal.Close` stops and awaits its session, sandbox, and token-validator caches,
and closes its owned memory refresh/OIDC state. Selected managed refresh handles
and immutable active views remain caller-owned and must outlive drained consumers.
`Gatekeeper.Close` owns its validator and direct OAuth session/login state, not
shared authenticators or identity providers. `oauth.IdentityProvider.Close` cancels and awaits owned delayed
or synchronous discovery, metadata/JWKS requests, retries, and state maintenance.
A closed provider cannot restart or publish readiness afterward. Cache Run/Stop
APIs that already support restarting retain it, while disposed runtimes do not.
Persistent identity data, registrations, and signing-key files are not deleted.

Validate the composition in this module: external-package tests should import
the public parsers, serialize/reload configuration, build `NewServer`, and use a
real TLS portal. Exercise combinations as well as each feature separately:
selected/unselected realms, configured claims, browser/native login consumers,
cookie overrides, credential rotation, and runtime replacement.

The external root fixtures `server_composition_e2e_test.go` and
`server_oauth_composition_e2e_test.go` exercise this handoff through actual TLS
listeners. They cover persisted application identity and secret rotation, both
local realms, effective cookie names, native body credentials, separate signing
purposes, private export opt-in, browser refresh/logout, and volatile state loss
on root replacement with persistence omitted.
`server_persistent_state_e2e_test.go` covers opt-in durable state, configuration
changes, removed/reintroduced policies, and replay protection after replacement.
`pkg/authn/token_refresh_managed_e2e_test.go` covers standalone publication and
configuration-epoch changes. The [SQLite integration tests](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/integration)
exercise selected-store root replacement, replay/logout, trust changes, and
partial activation.
The upstream fixture checks explicit issuer and access-token audience after
shared parser adaptation and JSON restoration. An invalid identity token fails
login; an unusable supplemental access token contributes no claims, preserving
the upstream adapter's compatibility contract.

Run the root composition tests through the tested lifecycle:

```sh
make test TEST_DIR=. TEST='TestE2EServer.*Composition' COVERAGE_DIR=.coverage/server-composition
make ci-check
```

These fixtures validate this library's public API; they do not
implement or certify a downstream configuration handler. The host must retain
private registrations and keys, mount HTTP endpoints, select browser/native
transport intentionally, and coordinate publication/draining during reload.

When the host disables authorization redirects, handle an error returned by
`Gatekeeper.Authenticate` with an appropriate HTTP denial. Do not fall through
to the protected handler or leave an unwritten response as an implicit 200.
The composed fixture maps these authentication errors to 401 and verifies that
OIDC ID tokens and opaque access tokens cannot authorize portal resources.

Direct OAuth authorization requires no authentication portal. Route protected
resources and the policy's callback/logout namespace through the same gatekeeper;
only `Authorized`/`Bypassed` permits downstream execution. Read the
[policy owner](../../authorization-policy-oauth/SKILL.md) for its session/transport
contract and the three authentication outcomes that every host must preserve.
