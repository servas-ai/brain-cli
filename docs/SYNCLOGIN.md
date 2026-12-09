# brain and SyncLogin

brain logs in only through SyncLogin. The Forge runs the SyncLogin adapter
`brain-adapter` in front of it. Direct Zitadel OIDC remains only behind
`BRAIN_LEGACY_ZITADEL=1` (default off).

## Client

```sh
brain auth configure --url https://<forge> --service svc_<brain service ID>
# Agent (after `synclogin login`, confirmed once by the human):
synclogin sdk run -- brain sync
synclogin sdk run -- brain git -- push origin proposal
# Human, own terminal only:
synclogin login --human
export ACCESSONE_HUMAN_TOKEN_FILE="$HOME/.config/synclogin/human-token"
brain sync
```

brain stores no SyncLogin credential. Agent tokens come from
`ACCESSONE_TOKEN_FILE`; human sessions are exchanged for a five-minute caller
token bound to the brain service (`/v1/auth/human/service-token`). Only that
derived token reaches the Forge adapter.

## Adapter (`cmd/brain-adapter`)

On start it registers `adapter/manifest.json` (audience = service ID) and
refuses to serve without registration; it polls revocations every 5 s. Each
request: Check (decision, quota reservation, ledger) → VerifyCaller (grant bound
to the live human/agent) → for writes RecordUse (durable ledger use; a replay is
never executed again) → forward with the adapter's own Forge token →
SettleUse and CommitQuota/ReleaseQuota. Unlisted routes are refused.

Resources carry the tenant segment SyncLogin requires:
`brain:org/<tnt>/<org>`, `brain:repo/<tnt>/<owner>/<repo>` (names lower-case),
open proposals `brain:pr/<tnt>/<owner>/<repo>/<number>`. Requests with
`?token=`/`?access_token=` and caller `X-Brain-*` headers never reach the Forge.

| Capability | Class | Risk | Route |
| --- | --- | --- | --- |
| `brain.cells.list@1` | READ | P0 | `GET /api/v1/orgs/{org}/repos` |
| `brain.repo.read@1` | READ | P0 | Git `info/refs`, `git-upload-pack` |
| `brain.repo.write@1` | WRITE | P1 | Git `git-receive-pack`, only `refs/heads/proposal[/…]`; no deletes, tags, `refs/for/*` |
| `brain.proposal.create@1` | WRITE | P1 | `POST /api/v1/repos/{owner}/{repo}/pulls`, budget `brain.proposals.open` |

Environment: `ACCESSONE_URL`, `ACCESSONE_TENANT`, `BRAIN_ADAPTER_SERVICE_ID`,
`BRAIN_ADAPTER_KEY_ID`, `BRAIN_ADAPTER_KEY_FILE`, `BRAIN_ADAPTER_KEY_GENERATION`,
`BRAIN_ADAPTER_UPSTREAM`, `BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE`,
`BRAIN_ADAPTER_LISTEN`; `BRAIN_ADAPTER_REGISTER_ONLY=1` registers and exits.

## Registration (human platform administrator)

```sh
synclogin service add brain --tenant tnt_<id> --name "Brain Forge adapter"
# On the adapter host: generate an Ed25519 key (PKCS8 PEM, 0600), then
synclogin service machine-credential register svc_<id> --public-key brain-adapter.jwk --expires <RFC3339> --revision 0
BRAIN_ADAPTER_REGISTER_ONLY=1 brain-adapter      # submits the manifest
synclogin cap review                             # David reviews and approves
synclogin quota ...                              # limit for brain.proposals.open
```
