---
name: authentication-portal-cookies
description: Maintain portal cookie configuration, reusable cookie directive parsing, common prefixes and explicit names, domain attributes, factory issuance/deletion, and cookie interoperability with OIDC, refresh, OAuth, and gatekeepers.
---

# Authentication Portal Cookies

## Ownership and Configuration

`pkg/authn/cookie.Config` and `Factory` own shared cookie names and attributes.
`configuration.go` owns validation, cloning, the complete role list, and prefix
changes. `cookie_config.go` owns the public suffix constants and defaults.
OIDC and opaque refresh transports retain their own security and lifetime rules.
The SAML browser-binding cookie retains its fixed cross-site callback security
and five-minute lifetime independently of common attributes.

`pkg/authn/cookie/parser.NewCookieConfigFromDirectives(statements []string)`
accepts complete `cookie ...` statements encoded with `cfgutil.EncodeArgs`,
decodes them with `cfgutil.DecodeArgs`, and returns a validated `*cookie.Config`.
Empty input returns ordinary defaults. Use
`(*authn.PortalConfig).ConfigureCookies(config)` before runtime construction to
install an independent snapshot. It replaces the complete cookie configuration,
preserves unrelated portal settings, and leaves the portal unchanged on error.
See [directive grammar and application](references/directives.md).

## Names and Prefixes

Generated names use `AUTHP_<SUFFIX>` unless configuration specifies another
prefix. `Default...CookieName` constants are suffixes, not complete names.
Use `cookie.NewConfig()` or the effective factory fields when selecting a
default; never issue or select bare `SESSION_ID` or `ID_TOKEN` as defaults.

`NewConfig` eagerly initializes every role. Assigning `CookieNamePrefix` directly
is suitable only before default application on a fresh config literal. Use
`Config.SetCookieNamePrefix` after initialization to update all omitted or
previously defaulted names, including both OIDC names, without losing other
overrides. Empty typed prefixes reset to `AUTHP`; empty directive values fail.
An explicit name equal to the old default is indistinguishable from a generated
name, so typed callers apply that override after changing the prefix. The parser
applies the prefix before explicit names regardless of statement order.

When adding a role, update the complete name list, parser mapping, factory,
collision checks, and corresponding unit/E2E assertions. Include the effective
refresh name after its feature override in cross-role collision checks.
The SAML and sandbox transaction suffixes described below are code-owned browser isolation.
Do not introduce unrelated feature-specific hashed names or mandatory `__Host-` or
`__Secure-` prefixes. Such names are explicit compatibility configurations;
required attributes remain enforced independently of naming.

`Config.Validate` applies defaults, validates names/collisions, paths/domains,
and reserved-prefix compatibility, and normalizes SameSite. Invalid common configuration fails before feature
runtime creation. Domain-level `strip domain enabled` keeps domain selection
but emits host-only attributes; issuance and deletion must use matching scope.

## Issuance and Deletion

Deletion helpers derive scope and security attributes from their matching issuance
helpers, then set a past `Expires` and `Max-Age=0` (`http.Cookie.MaxAge = -1`).
Keep name, host-only/Domain, Path, Secure, HttpOnly, and SameSite consistent.
Deletion strings now use Go's standard cookie serialization; consumers should
parse attributes instead of depending on attribute order or trailing semicolons.

An automatic static-asset or favicon request must preserve a valid access token
that the portal's ACL refuses but another gatekeeper may accept. Keep the request
unauthenticated so restricted assets remain denied. Malformed or expired tokens
found by the validator still trigger deletion; token discovery is unchanged.
Ordinary portal admission such as `whoami` retains
its rejection behavior. The login-page `whoami?probe=login` has its own existing
non-destructive refusal contract. Cover root and nested mounts: browsers may
request a root favicon after returning to an otherwise authorized application.

Return-cookie consumption in `grantAccess` and `handleHTTPPortalScreen` uses
`GetDeleteRefererCookie` once for each consumed cookie, including ignored or
malformed return destinations. Do not construct an additional deletion by
mutating `r.Cookie`: request cookies carry names and values, without their
original scope or security attributes. The factory owns the host-only portal
mount scope and preserves the configured security policy. A login flow's own
trusted destination takes precedence over the cookie at `grantAccess`, which
still consumes the cookie. A signed-in tab with its own trusted destination
neither writes nor reads the cookie. The cookie and the flow share one set of
trust rules; see
[per-flow login destinations](../threat-hunting/references/redirects.md#per-flow-login-destinations). Keep trusted redirects,
ignored destinations, cookie removal, and unrelated-cookie preservation covered
through the real login and authenticated portal routes.

Reserved prefixes remain optional and are matched case-insensitively.
`__Secure-` requires Secure; `__Host-` also requires no Domain and explicit
`Path=/`. Validate configured scopes through `Config.Validate`; portal mounts
through `Factory.ValidatePortalPath`; and provider-owned names through
`Factory.ValidateIdentityTokenCookieName`. `Portal.ServeHTTP` validates the
inferred portal mount before issuing ordinary portal cookies. A conflicting dynamic mount fails
with HTTP 500 and no cookies, without silently widening paths or domains.
The portal checks enabled upstream identity-cookie names during construction
without changing the provider. See [reserved-prefix compatibility and logout](references/reserved-prefixes.md).

`GetRefreshTokenCookie` and `GetDeleteRefreshTokenCookie` describe the retired
`api/refresh_token` scope. They return an empty string for `__Host-` names;
callers must omit empty headers. The active refresh runtime issues and deletes
its cookie separately at its configured mount, including `/`. Do not emit an
impossible legacy `__Host-` cookie or suppress active root-cookie deletion.

## Consumer Boundaries

Browser password/MFA and connected-provider sandboxes share independent proofs.
`SandboxIDCookieNameForSession`, `GetSandboxIDCookieForSession` and the matching
deletion helper append `_` plus a generated 36–47 character ASCII alphanumeric
sandbox ID to the configured base name. Malformed IDs return an empty result.
The ID selects state; the independently random value is the credential.
Proofs are host-only at the normalized portal mount, HttpOnly, SameSite=Lax and
Max-Age=300. Secure follows the existing insecure flag; common domain, path,
lifetime and SameSite settings cannot broaden this scope. Reserve `<base>_`
against every other role and provider identity/login names, including overlap
with the SAML dynamic prefix in either direction.

Starts retain the legacy base-name cookie alongside the independent proof.
`browserSandboxSecret` selects exactly one nonempty exact flow cookie; malformed
raw occurrences, duplicate or wrong exact proofs fail without legacy fallback.
Only absence of that exact name permits the legacy base cookie. Preserve this
compatibility boundary: legacy-only clients still have the single-cookie race.
Ordinary form and connected-provider starts must use the same issuance helper.
Native JSON checkpoints retain rotating body secrets and issue no flow cookie.

Completion or termination removes only the selected flow cookie. Redemption
consumes state before credential delivery and places the scoped tombstone before
rollback snapshots. Wrong proof must not consume valid state; ordinary factor
failure remains retryable. Existing global base-cookie cleanup remains, so
independent proofs protect competing tabs. Logout does not newly invalidate
pending sandboxes; their five-minute expiry and runtime disposal remain limits.
Shared access/refresh cookies still select one current browser identity.

Sixteen visible canonical pending flow names reject another browser start with
429 before new state or proof issuance. This sequential cookie budget cannot
bound simultaneous requests or clients omitting cookies. `SandboxCache` separately
enforces an atomic default capacity of 10000 entries; it prunes expired entries
at capacity, refuses live duplicates and never evicts live flows for admission.
`SetMaxEntries` changes that runtime limit without eviction; it is not serialized
portal configuration. Exhaustion returns 503 from ordinary, connected-provider
and JSON starts. Existing flows remain usable after refusal.

Use [sqlite-ticket-provider](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/ticket) to maintain
provider-owned HTTP login binding cookies and trusted ticket federation.
Its independently configured cookie_name defaults AUTHP_PROVIDER_SESSION_ID;
it does not inherit a portal prefix. It is always Secure/HttpOnly, host-only,
SameSite=Lax and callback-scoped. Factory.ValidateProviderLoginCookieName checks
its name against the central cookieNames inventory with protocol-owned security
attributes. The optional HTTP login capability declares its cookie name before
portal construction and may emit only that name. Prefixes remain optional.
The portal copies provider binding and deletion cookies before calling the
provider's name getter. It validates the copy, rejects missing security
attributes, and explicitly sets Secure when writing the validated cookie.
[The TLS regression](../../../pkg/authn/provider_login_e2e_test.go) checks that
changes to the provider's original cookie during name lookup cannot change
the emitted security attributes, callback path, or deletion behavior.


Cross-device login uses `CrossDeviceSessionIDCookieName`, defaulting to
`AUTHP_CROSS_DEVICE_SESSION_ID`. The complete directive is
`cookie cross-device session id name <name>`; prefixes cover it too. Its factory
methods issue/delete a Secure, HttpOnly, host-only, mount-scoped, SameSite=None
cookie with a five-minute lifetime, independently of common attributes. None
supports SAML POST callbacks; the [cross-device contract](../authentication-portal-cross-device/SKILL.md)
owns origin checks, CSRF values, explicit approval, and pending state. Duplicate
binding cookies are rejected. Optional `__Host-` names require a root mount.

OIDC uses the factory's `OIDCSessionIDCookieName` and `OIDCRequestIDCookieName`.
Refresh uses `RefreshTokenCookieName`, with a nonempty feature `CookieName`
override applied before factory creation. These credentials remain Secure,
HttpOnly, host-only, and mount-scoped with their feature-owned lifetimes.

SAML uses `SAMLSessionIDCookieName`, defaulting to
`AUTHP_SAML_SESSION_ID`. `cookie saml session id name <name>` changes the base;
the common prefix also covers this role. Issuance remains host-only, `Path=/`,
`Secure`, `HttpOnly`, `SameSite=None`, and `Max-Age=300` even when ordinary
cookies configure Domain, path, insecure mode, SameSite, or lifetime. Each portal
transaction appends `_` and its canonical 43-character base64url RelayState to
that base and gets a fresh independent cookie value. The factory's
`SAMLSessionIDCookieNameForState`, `GetSAMLSessionIDCookieForState` and matching
delete helper reject malformed/noncanonical states. Only the completed cookie
is deleted. Reserve `<base>_` against other portal roles and provider-owned
identity/login cookies; the parser uses the
same validation. Initiations already carrying 16 transaction cookies receive 429;
simultaneous requests can arrive before new cookies are visible, so the provider's
atomic server-state capacity remains the hard bound.
Retain the static helpers for callers that explicitly use the older transport;
portal SAML uses the transaction helpers.
Reject duplicate callback cookies so a sibling Domain cookie cannot win by
header ordering. An optional `__Host-` configured name adds browser-enforced
Domain protection; do not require that prefix for compatibility.

Ordinary JWT gatekeepers default to `AUTHP_SESSION_ID` and accept `AUTHP_ACCESS_TOKEN` along
with the existing `access_token` and `jwt_access_token` token-source aliases.
Set `PolicyConfig.SessionIDCookieName` and `AccessTokenCookieNames` to match a
portal using overrides. Header/query aliases are not emitted cookie names.
The aggregate `authcrunch.NewServer` discovers portal access-cookie names when
a JWT policy leaves `AccessTokenCookieNames` empty. Supply an explicit list, including
an explicit default name when appropriate, to prevent cross-portal discovery.
The cookie parser itself does not rewrite policies or other portals.

Policies using [authorization-policy-oauth](../authorization-policy-oauth/SKILL.md)
use separate policy-owned opaque session/login cookies and are excluded from
portal access-cookie discovery. Their cookie overrides belong to
`OAuthAuthorizationConfig`, not `cookie.Config`; portal and upstream identity
cookies cannot authenticate those policies. Do not reuse portal cookie names
for direct-policy overrides on the same host.

Upstream OAuth identity cookies default to `AUTHP_ID_TOKEN`. A configured
`oauth.Config.IdentityTokenCookieName` governs issuance, Whoami, and external
logout. A provider can be shared by portals; its configured name is independent
of an individual portal's prefix.

Embedding adapters collect all cookie statements and call the public parser,
or use `SetCookieNamePrefix` with the typed API. Their own directive handlers
must be integrated separately in their owning repositories. Never change or
run validation in sibling checkouts to finish this library's integration.

## Validation

`browser_sandbox_test.go`, `cache/sandbox_capacity_test.go` and
`cookie/sandbox_transaction_test.go` cover exact proof precedence, malformed raw
cookies, admission, connected/native branches, name reservations and scope.
`browser_sandbox_e2e_test.go` uses the public TLS root for independent starts,
reverse password/MFA completion, fresh intent, proof attacks, replay and scoped
cleanup. Keep the same browser jar throughout successful overlap; restoring
cookies or using separate jars cannot demonstrate concurrent-tab support.

Keep parser unit tests and executable examples external. Cover all roles,
post-constructor prefix changes, explicit old-default overrides in both orders,
alias duplicates, token boundaries, invalid settings, redacted errors, clone
independence, serialization, and atomic application failures.

Consumer coverage includes the real TLS OIDC consent/logout journey in
`pkg/authn/oidc_e2e_test.go`, refresh cookie-jar rotation/logout in
`pkg/authn/token_refresh_config_parser_e2e_test.go`, upstream identity-cookie
Whoami/logout in `pkg/authn/oauth_cookie_e2e_test.go`, and portal-factory cookies
accepted by a gatekeeper in `pkg/authz/cookie_names_test.go`.
`pkg/authn/cookie_static_authorization_test.go` distinguishes admitted, refused,
invalid, expired and absent credentials without granting restricted assets.
`pkg/authn/cookie_static_authorization_e2e_test.go` uses real OAuth TLS login and
gatekeeper requests to preserve the exact browser token after missing favicons
and public assets, while ordinary `whoami` still denies portal admission.
`pkg/authn/cookie/factory_e2e_test.go` verifies configured domain stripping,
path boundaries, sharing between subdomains, and matching deletion with a TLS
listener and a public-suffix-aware cookie jar.
`pkg/authn/referer_cookie_cleanup_e2e_test.go` verifies successful login and
authenticated portal consumption of trusted, untrusted, and malformed return
cookies, including a nested custom-prefix mount and root `__Host-` cookies in
Chrome. Keep exactly one matching deletion and preserve unrelated cookies.
`pkg/authn/cookie_browser_e2e_test.go` and its dependency-free CDP driver run
headless Chrome with a temporary profile and a TLS test-certificate SPKI allowlist,
following the [browser engine policy](../testing-and-ci/SKILL.md#browser-engine).
They prove old deletion headers fail in a browser, then verify real local login,
sandbox cleanup, gatekeeper access, path isolation, logout, and subsequent denial
with default, custom, secure-prefixed, and host-prefixed names. Go's cookie jar
alone does not enforce reserved prefixes and cannot establish that regression.
`pkg/authn/saml_state_e2e_test.go` and
`pkg/authn/ui/testdata/saml_browser_e2e.cjs` configure a non-default SAML name
through the public parser, reload its serialized configuration, and prove the
signed cross-site POST journey plus isolated-browser rejection in Chrome.

```sh
make test TEST_DIR='./pkg/authn/cookie/... ./pkg/authn ./pkg/authz ./pkg/idp/oauth/parser' TEST='Cookie|TestFactory|TestPortalConfigureCookies|TestE2EOIDCProviderBrowserConsent|TestE2EOAuth|TestE2ETokenRefreshCookieLifecycle|ExampleNewCookie' COVERAGE_DIR='.coverage/cookie-directives'
make ci-check
```
