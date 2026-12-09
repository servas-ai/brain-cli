# brain and SyncLogin

brain logs in only through SyncLogin. The Forge runs the SyncLogin adapter
`brain-adapter` in front of it. Direct Zitadel OIDC remains only behind
`BRAIN_LEGACY_ZITADEL=1` (default off).

## Client

```sh
brain auth configure --url https://<adapter> --service svc_<brain service ID>
# Agent (after `synclogin login`, confirmed once by the human):
synclogin sdk run -- brain sync
synclogin sdk run -- brain git -- push origin HEAD:proposal/<agt_ID>/<name>
synclogin sdk run -- brain propose --repo owner/repo --branch proposal/<agt_ID>/<name> --title '…'
# Human, own terminal only:
synclogin login --human
export ACCESSONE_HUMAN_TOKEN_FILE="$HOME/.config/synclogin/human-token"
brain sync
```

brain stores no SyncLogin credential. Agent tokens come from
`ACCESSONE_TOKEN_FILE`; brain sends one only if its `aud` names the configured
brain service (`svc_…`), otherwise nothing leaves the machine. Token files must
be regular 0600 files owned by the current user (no symlinks). Human sessions
are exchanged for a five-minute caller token bound to the brain service
(`/v1/auth/human/service-token`); only that derived token reaches the adapter.

Proposal branches are per caller: `proposal/<caller>/<name>`, where `<caller>`
is the agent ID (`agt_…`, `synclogin whoami`) or, for a direct human, the user
ID (`usr_…`). The adapter refuses pushes to and proposals from any other branch,
so nobody can move or force-push another caller's proposal.

## Adapter (`cmd/brain-adapter`)

On start it registers `adapter/manifest.json` (audience = service ID) and
refuses to serve without registration; it polls revocations every 5 s and
reports its open proposals every 5 minutes (quota reconcile, below). Each
request: Check (decision, quota reservation, ledger) → VerifyCaller (grant
bound to the live human/agent) → caller namespace check for writes → RecordUse
(durable ledger use; a replay is never executed again) → forward with the
adapter's own Forge token → SettleUse and CommitQuota/ReleaseQuota. Unlisted
routes and repositories outside `BRAIN_ADAPTER_REPOS` are refused before
SyncLogin is asked.

Resources carry the tenant segment SyncLogin requires:
`brain:org/<tnt>/<org>`, `brain:repo/<tnt>/<owner>/<repo>` (names lower-case),
open proposals `brain:pr/<tnt>/<owner>/<repo>/<number>`. Requests with
`?token=`/`?access_token=` and caller `X-Brain-*` headers never reach the Forge.

| Capability | Class | Risk | Front route (Forgejo-shaped for every upstream) |
| --- | --- | --- | --- |
| `brain.cells.list@1` | READ | P0 | `GET /api/v1/orgs/{org}/repos` (answered by the adapter from the served repositories) |
| `brain.repo.read@1` | READ | P0 | Git `info/refs`, `git-upload-pack` |
| `brain.repo.write@1` | WRITE | P1 | Git `git-receive-pack`, only `refs/heads/proposal/<caller>/…`; no deletes, tags, `refs/for/*` |
| `brain.proposal.create@1` | WRITE | P1 | `POST /api/v1/repos/{owner}/{repo}/pulls` from `proposal/<caller>/…`, budget `brain.proposals.open` |

### Quota `brain.proposals.open` (gauge)

A created proposal commits one unit on `brain:pr/<tnt>/<owner>/<repo>/<n>` with
the agent as owner. Every 5 minutes (`BRAIN_ADAPTER_RECONCILE_INTERVAL`) the
adapter runs the SyncLogin reconcile (`/v1/quota/reconcile/begin`, complete
listing, `/v1/quota/reconcile`): it lists all open pull requests of the served
repositories whose author is the adapter's own Forge account and whose head is a
`proposal/…` branch of the same repository. A merged or closed proposal is
missing from the snapshot and SyncLogin frees its unit; known owners are kept.
A proposal whose commit was lost (uncertain upstream answer) appears in the
snapshot and is charged at tenant level. A failed or partial listing is never
submitted. Use a dedicated Forge account for the adapter so that only
adapter-created proposals are counted.

### Upstream GitHub (today's Brain: `DalexKraus/davids-brain`)

There is no Forgejo; GitHub works as upstream:

- `BRAIN_ADAPTER_FORGE=github`; Git smart HTTP goes to `https://github.com/<owner>/<repo>.git/…`
  with `Authorization: Basic x-access-token:<token>`, the REST API to
  `https://api.github.com` with `Bearer <token>` (`/repos/{o}/{r}/pulls`,
  `/repos/{o}/{r}`, `/user`).
- Token: a **GitHub App installation token** (preferred; no person's account involved), written to
  `BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE` by `brain-github-app token` and re-read by the adapter on every request, so a refresh
  needs no restart. The App has Contents read/write, Pull requests read/write, Metadata read, is installed only on the served
  repositories, and every token is minted for exactly those repositories and those three permissions (a broader answer is
  refused). Set `BRAIN_ADAPTER_UPSTREAM_ACCOUNT=<app-slug>[bot]` (proposals are authored by the bot; an installation token cannot
  call `/user`). A fine-grained personal access token of a dedicated machine account works too (then omit the account variable).
  Nothing else is granted (no Administration, no Workflows).
- Branch protection on `main` (PR required, no force-push) stays on GitHub as a
  second line; the adapter already refuses every ref outside `proposal/<caller>/`.
- The client talks only to the adapter (`brain auth configure --url https://<adapter>`).
  Clone URLs in the cell listing point to the adapter; the proposal link printed
  by `brain propose` points to github.com.
- Direct GitHub access of humans (`gh`, browser) is unaffected; it does not go
  through SyncLogin and is outside this adapter.

### Environment

| Variable | Meaning |
| --- | --- |
| `ACCESSONE_URL` | SyncLogin API (default `https://api.synclog.in`) |
| `ACCESSONE_TENANT` | `tnt_…` of the adapter |
| `BRAIN_ADAPTER_SERVICE_ID` | `svc_…` of the registered brain service |
| `BRAIN_ADAPTER_KEY_ID`, `BRAIN_ADAPTER_KEY_FILE`, `BRAIN_ADAPTER_KEY_GENERATION` | native machine credential (Ed25519 PKCS8, 0600) |
| `BRAIN_ADAPTER_FORGE` | `forgejo` (default) or `github` |
| `BRAIN_ADAPTER_UPSTREAM` | Git origin (github: default `https://github.com`) |
| `BRAIN_ADAPTER_UPSTREAM_API` | API origin (default: forgejo = upstream, github = `https://api.github.com`) |
| `BRAIN_ADAPTER_PUBLIC_URL` | the adapter's own HTTPS origin (clone URLs) |
| `BRAIN_ADAPTER_REPOS` | served repositories, comma-separated `owner/repo` (1–200) |
| `BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE` | the adapter's Forge token, regular 0600 file owned by the adapter user |
| `BRAIN_ADAPTER_UPSTREAM_ACCOUNT` | Forge login that authors proposals (GitHub App: `<slug>[bot]`; default: asked from `/user`) |
| `BRAIN_ADAPTER_RECONCILE_INTERVAL` | quota report interval, 30s–1h (default `5m`) |
| `BRAIN_ADAPTER_LISTEN` | listen address (default `127.0.0.1:8088`, TLS in front) |
| `BRAIN_ADAPTER_REGISTER_ONLY=1` | register the manifest and exit |

## Registration (human platform administrator)

```sh
synclogin service add brain --tenant tnt_<id> --name "Brain Forge adapter"
# On the adapter host: generate an Ed25519 key (PKCS8 PEM, 0600), then
synclogin service machine-credential register svc_<id> --public-key brain-adapter.jwk --expires <RFC3339> --revision 0
BRAIN_ADAPTER_REGISTER_ONLY=1 brain-adapter      # submits the manifest
synclogin cap review                             # David reviews and approves
synclogin quota ...                              # limit for brain.proposals.open
```

## GitHub App (`cmd/brain-github-app`)

One-time, by the owner of the Brain repository (their click is the only manual step):

```sh
brain-github-app setup --dir ~/.config/brain-adapter-app      # prints a localhost URL
# open it in the browser logged in to GitHub as the repository owner -> "Continue to GitHub" -> "Create GitHub App"
# the redirect returns the key to the local process: app.pem (0600) + app.json (ID, slug); no client/webhook secret is kept
# then open the printed install link: "Only select repositories" -> the Brain repository -> Install
```

Operation (sidecar next to the adapter, shared `emptyDir`; `--once` as init container so the adapter never starts without a token):

```sh
BRAIN_GITHUB_APP_ID=<id> BRAIN_GITHUB_APP_KEY_FILE=app.pem BRAIN_GITHUB_APP_REPOS=owner/repo \
BRAIN_GITHUB_APP_TOKEN_FILE=/run/brain/upstream-token brain-github-app token [--once]
```

The installation is looked up from the first repository (`BRAIN_GITHUB_APP_INSTALLATION` overrides). Tokens last one hour and
are refreshed every 30 minutes (`BRAIN_GITHUB_APP_REFRESH`); a failed refresh keeps the previous token and retries after 30 s.
The container image (`Dockerfile`) holds `/brain-adapter` and `/brain-github-app`.
