---
name: session-and-refresh-storage
description: Maintain the portable refresh stores, managed generation views, atomic rotation, replay, metadata, and lifecycle. Portal selection belongs to refresh-token-implementation.
---

# Session and Refresh Storage

The [refresh engine](../refresh-token-implementation/SKILL.md) owns portal
issuance, rotation orchestration, and publication ordering. The
[identity contract](../refresh-token-identity/SKILL.md) owns transactional
current-identity checks and provider evidence.

## Consumer APIs

`tokenrefresh.NewManager` accepts a `tokenrefresh.Store` with `Create`,
`Lookup`, `Rotate` and `Revoke`. Optional `ReplacementStore` and
`SessionValidator` supply atomic fresh-login replacement and non-rotating
liveness checks. A configured portal selects a managed store through a
descriptor and matching borrowed handle. Root selection uses
`Config.ExternalRefreshStores` and `ServerOptions.RefreshStores`. Standalone
users prepare an `ExternalStoreBinding` and activate it through portal
persistent-state configuration. Read the
[managed assembly contract](../refresh-token-implementation/references/managed-storage.md)
before changing preparation, activation, or startup ordering.

A store persists family state and credential digests. Identity and signing
remain the consumer's responsibility. Portal sessions, OIDC grants, OAuth
sessions and root state separate these responsibilities through their own
persistence contracts.

## Atomic authority changes

Make rotation test revision, current digest, binding, revocation, and deadlines
in the same transaction as replacement and spent-digest retention. Replay of
a matching spent credential revokes its whole family. Wrong scope or binding
cannot revoke it. Preserve retained replay history while descendants are live.
Enforce configured capacity and rotation bounds before publishing a change.

Atomic fresh-login replacement combines validation, rejected-target checks,
retirement, capacity admission and creation. Failed pre-commit validation
preserves the existing families, including at full capacity. Logout revokes
the presented current or spent family and succeeds idempotently for unknown
credentials. A session ID proves only liveness. Return detached snapshots of
identity, bindings and lifetimes.

`tokenrefresh.ErrInvalid` covers invalid, expired or replayed authority.
`ErrUnavailable` represents a confirmed unavailable result. A mutation that
may have committed returns `tokenrefresh.ErrCommitUncertain`, including when
joined with cancellation or denial. Withhold staged credentials and reconcile
authority before fresh authentication. A stale or damaged durable image must
not revive acknowledged revocations.

## Managed generations

`Metadata` attests the backend kind, normalized config digest, and exact
capacity and rotation limits. `CheckReady` validates a live compatible handle.
An activated `ActiveStore` retains an immutable namespace/generation pair.
Every operation checks the marker in the transaction that touches the relevant
family. Activating a new generation retires only the former generation of
that namespace. Old handles fail closed and cannot reach a newer generation.
Compatible same-generation activation retains state.

Keep legacy empty-scope interfaces isolated from managed families. A migrated
backend preserves identity/provider proofs and all live and spent history
under its documented ownership scope. Close after draining readers and writers.
The host owns the backend handles, including disposal after a later assembly
failure. A completed generation retirement survives a later failure elsewhere.

## Verification

Core scopes its tests to portable store, rotation, publication and identity
contracts. Qualify persistent state with independent backend clients and
processes. Cover metadata, readiness, atomic replacement at capacity, replay
after restart, stale managed handles, retirement isolation, context deadlines,
and a genuine uncertain commit with staged credentials withheld.

The [SQLite refresh backend](https://github.com/greenpau/go-authcrunch-sqlite/tree/main/refreshstore) and
[DynamoDB refresh backend](https://github.com/greenpau/go-authcrunch-aws-dyndb/tree/main/refreshstore)
own their parsers, physical durability, and backend-specific consumer tests.

```sh
make test TEST_DIR='./pkg/authn/token_refresh/... ./pkg/authn .' TEST='ManagedRefresh|^TestStore|Generation|Replacement'
```
