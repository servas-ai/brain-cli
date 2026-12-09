# AccessOne Go SDK

Tool servers use their own ZITADEL machine identity to call AccessOne. The
agent's token is forwarded only as `CheckInput.AgentToken`. Create a client via
`NewClient(Config{BaseURL, Tenant, Audience, Token})`; the `Token` callback returns
the machine access token. Production URLs require HTTPS. Credentials are never
included in SDK errors. Redirects are refused.

Normalize the operation once as JSON with exactly `capability`, `resource` and
object `args`. `DigestJSON` / `ParseJSON` implement accessone-digest/1 with exact
safe integers, duplicate-key and Unicode rejection, depth 32, UTF-16 key order
and no Unicode normalization. `StrictJSONDepth` validates a surrounding API
envelope separately without weakening the operation's own depth limit.

For each operation:

1. `Check(ctx, input)` requests a grant using the machine token.
2. `VerifyGrant(ctx, token, operation, consumeID)` verifies the grant and consumes
   a single-use authorization online before the effect. Preserve `consumeID`
   across a lost response. The SDK retries once within a total two-second bound.
3. Atomically claim a persistent operation record before the first effect. An
   idempotent consume receipt authorizes one execution, never another execution.

For a tool endpoint that accepts Human and Agent sessions, use
`VerifyCallerGrant(ctx, callerToken, grant, operation, consumeID)` instead of step 2.
It verifies the grant, introspects the caller at the configured AccessOne
`/v1/whoami` origin and binds tenant, human subject and the exact optional agent
actor before any single-use consumption. A Human cannot use an Agent grant or
vice versa, even for the same human. The selected tenant must have an active
membership. Identity-only introspection is not an authorization decision: retain
Check, quota handling and persistent effect deduplication. No caller identity is
cached; this method needs live AccessOne even for P0. `VerifyGrant`, `Guard` and
`BeginOperation` retain their existing contracts and do not call this new method
automatically. Ledger adapters use
`VerifyCaller(ctx, callerToken, grant, operation)` to perform the same live binding
without consumption, then `BeginOperation`/`RecordUse` before any effect. The
gateway migration is a separate integration step.

`Guard` combines these steps as HTTP middleware. Its `Build` callback supplies
normalized input. Execute the verified bytes obtained with `Operation(ctx)`;
do not independently parse/default the original request again. Mutations and single-use grants
require `ClaimOperation` backed by a durable atomic operation record. Return false
for an already claimed or uncertain effect; reconcile before any new attempt.
The SDK deliberately provides no in-memory production execution ledger.

Stateless tools (no execution state in memory, safe across restarts and
replicas) use AccessOne's ledger instead of `ClaimOperation`:
`BeginOperation(ctx, grant, operation, key, lease)` verifies the grant offline
and records its use. `Replay == false` permits exactly one execution;
`Replay == true` means it already started anywhere: report `Use.Outcome` and
`Use.Result`, never execute. Call `Step(ctx, step, bind)` before each low-level
call of a leased operation and `Finish(ctx, outcome, result)` afterwards.
`GuardConfig{Ledger: true, Lease: spec}` does the same in the middleware;
`Started(ctx)` returns the operation. Low-level: `RecordUse`, `VerifyLease`,
`SettleUse`. See docs/contract.md and docs/integration-gateway-stateless.md.

Start `RunRevocations(ctx, onError)` during service startup; it polls immediately
and every five seconds. Failed polls do not update freshness. Known revoked
grants, agents and users are refused. Revocations are unioned across full snapshots
and retained for the entire client lifetime; stale or concurrent snapshots cannot
remove an existing denial. Restart the client only against a fresh complete list. P1–P4 grants fail closed after fifteen
seconds without a fresh server snapshot; existing P0 grants remain valid only
through normal expiry. Every new check and single-use consume requires AccessOne.
The JWKS cache lasts ten minutes; an unknown `kid` triggers at most one refetch
per thirty seconds. Keys are selected only from the configured AccessOne URL.

The low-level `Verifier.Verify` / package `VerifyGrant` performs offline
verification only; callers using that API must invoke `Consume` for single-use
grants themselves. Configure the expected `Tenant` as well as issuer and service
audience. The high-level client sets these bindings automatically.

Run `go test -race ./...` and `go test ./aogrant -run '^$' -bench VerifyGrant`
inside an owned disposable vmcli VM. Tests load the unchanged shared corpus at
`../../testdata/vectors.json`: 65 operation cases, 49 grant cases and 16 raw JCS
cases. Raw JCS tests document binary64 behavior; they never relax the strict
AccessOne numeric profile. See `../../examples/guard` for a runnable synthetic tool.

Implementation provenance: original AccessOne code, with exact integer rules,
claim ordering, test fixtures and vector loaders adapted from
`servas-ai/accessone-spikes/s3-grant-digest` (2026-11-24). Runtime dependencies are
the Go standard library only. The repository Apache-2.0 license applies.

Epoch-bound production grants also require a current recovery epoch snapshot.
The SDK rejects a different epoch for every risk level, including P0, and refuses
epoch-bound grants before the first successful snapshot. Recovery still requires
tools to remain closed through key/cache refresh and the documented old-token
expiry drain; offline clients cannot learn a new epoch while disconnected.

## Manifest registration at startup

Before serving operations, submit the owning service's schema-valid JSON manifest
using the same machine-token provider as Check:

```go
if err := client.RegisterManifest(ctx, manifestJSON); err != nil {
    return err // do not start serving with an unregistered revision
}
```

Registration returns a bounded acknowledgement. It records proposals and does
not grant permission; a human administrator reviews them with `synclogin caps review`.
Identical version/content can be submitted again safely. A changed version must
have higher SemVer precedence; reusing a version with different content is refused.
Every operation still calls Check. The server owns schema, namespace, review and
availability decisions; the SDK never approves a manifest.

## Quota effect receipts and reconciliation

Persist the reservation returned by Check with the PEP operation record. After
the actual effect, call `CommitQuota(ctx, reservationID, QuotaCommitInput{...})`
using actual totals for the reservation's dimensions and a stable receipt ID.
Use `ReleaseQuota` only after confirmed no effect; use `FreeQuota` after confirmed
resource deletion. Replaying a receipt never authorizes a repeated backend effect.
A lost or malformed mutation response is `outcome_unknown`; inspect or reconcile
the operation using its original identity.

Use `BeginReconcile` before listing all live resources, then submit the complete
listing with `ReconcileQuota`. Retain the exact snapshot for an uncertain-response
replay. The convenience `Reconcile` callback submits only after a successful
complete listing; its callback must return an error for any partial result.
`ReconcileEvery(ctx, 0, list, onError)` runs immediately and then every five
minutes, serially until context cancellation. Each resource carries its canonical
ID, actual budget amounts and, when known, owner/reservation tags. Unknown owners
count at tenant level. See [the full protocol](../../docs/quotas.md).

Native PEP credentials: use `NewServiceTokenProvider(ServiceTokenConfig{...})`
and pass its `Token` method to `Config.Token` with `MachineChannel: "native"`. The protected PKCS8 Ed25519 key
stays on the PEP. See `docs/native-machine-credentials.md` in the main repository
for registration, revisions, expiry and rotation. No human/agent/IdP fallback is
performed. `VerifyCaller` now uses authenticated `/v1/caller/check` with the
service bearer and the separate caller token in its JSON body; the result must
match the grant human/agent, tenant and this service. Upgrade Core first; an old
Core without that endpoint fails closed rather than using public `whoami`.

`CheckCaller(ctx, callerToken)` returns the live `Caller` identity for the pinned
service and tenant without requiring an operation grant or fetching grant keys.
It is useful for connection brokers; it authorizes no tool effect. `VerifyCaller`
and `VerifyCallerGrant` reuse this identity check and additionally bind the exact
operation grant. Never cache its result as permission.

Agent caller verification now checks the signed session ID against the live login
ledger after signature and service-audience validation. An unchanged access token
is refused after logout; an unavailable login ledger fails closed. Agent caller
verification is unavailable when the server has no configured login service.

Human service-audience issuance remains an open cutover boundary: today's human
CLI sessions carry the AccessOne audience and `access-cli` target. They remain
accepted on the existing parallel contract. They are not claimed to be newly
issued per-service caller tokens; a dedicated exchange/issuance contract must
precede that consumer cutover.

Native service proofs have a maximum signed lifetime of 60 seconds. Core allows
30 seconds of clock skew: `iat` may be at most 30 seconds in the future, `exp`
must be strictly later than server time minus 30 seconds, and `iat` must be no
more than 90 seconds old. Keep PEP clocks synchronized; expired proofs are
refused and never fall back to another authentication channel.

## Tenant administration

`AdminClient` manages users and delegated roles as a provisioned native admin
client. The server checks its current permissions and tenant on every request.
Create a `ServiceTokenProvider` with the admin client's service ID, registered
Ed25519 key and current generation, then bind it to the same origin and tenant:

```go
admin, err := accessone.NewAdminClient(accessone.AdminConfig{
    BaseURL: "https://access.servas.ai", Tenant: tenant, ServiceID: adminServiceID,
    ServiceTokenProvider: provider,
})
if err != nil { return err }
users, err := admin.ListUsers(ctx, accessone.ListUsersInput{Org: orgID, Limit: 50})
```

The client offers list/show/create/invite, lock/unlock, deactivate/reactivate,
MFA reset, end sessions, operation status/reconcile, role catalog, role-grant
pages, assign/revoke, and `ListAllRoleGrants`. Human-only deletion and platform
approval/denial remain outside this machine client. Construct one client per
tenant; no forwarded identity, interactive login or credential fallback exists.
The explicit `Token` hook supports integrations that already hold a native admin
client credential; it is mutually exclusive with `ServiceTokenProvider`.

Persist each `uop_…` operation ID **before** mutation dispatch and pass it in the
input. The SDK never generates a replacement or automatically retries POSTs.
A lost, malformed or oversized mutation response yields `outcome_unknown`:
inspect/reconcile that same operation before retrying. API errors are `*Error`
and retain `Code`, `Detail`, `Message`, `Next` and `HumanCommand`; use
`errors.As` and inspect `Detail` for causes such as `permission_missing`.
Per-request context and timeout bound requests (default 30 seconds; a supplied
HTTP client's timeout may be shorter). Redirects are refused and responses are
limited to 1 MiB.

`ListAllRoleGrants` starts at the first page, retains filters, deduplicates by
`grant_id`, and returns only a completed consistent view with `Snapshot` and
`AsOf`. `invalid_args/snapshot_changed` discards the entire partial view and
restarts at most five times, then returns an error with no partial result.
Only a successful full pass permits removal detection; absence from an
individual page never does. User lists expose server pagination directly.

Shared synthetic, secret-free users/roles/error wire fixtures live in
`testdata/sdk-admin-vectors.json`, derived from the FADM OpenAPI schemas. Native
Ed25519 proof behavior continues to use the existing `ServiceTokenProvider`
conformance tests; this client introduces no alternate signing protocol.

Cross-language native proof conformance uses
[`sdk-service-proof-vectors.json`](../../testdata/sdk-service-proof-vectors.json):
a public synthetic test key plus claim, lifetime and nonce requirements. The Go
suite verifies two fresh Ed25519 proofs against it; Python and TypeScript clients
must reuse these vectors. Never provision the fixture key.
