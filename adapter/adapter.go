// Package adapter is the SyncLogin (AccessOne) adapter of the Brain Forge.
//
// It runs as a stateless policy enforcement point in front of the Forge. Two
// upstreams are supported: Forgejo (API /api/v1, Git smart HTTP on the same
// origin) and GitHub (REST API api.github.com, Git smart HTTP github.com with a
// fine-grained token of the adapter). Clients always speak the Forgejo-shaped
// front API of the adapter, whatever the upstream is.
//
// On startup it registers the Brain capability manifest with SyncLogin, keeps
// the revocation list fresh and reports the open proposals it created every
// five minutes (quota reconcile), so a merged or closed proposal frees its
// brain.proposals.open budget again. Every request is authorized through
// SyncLogin: Check (decision, quota reservation, ledger entry), VerifyCaller
// (grant bound to the live human or agent caller), and for writes
// RecordUse/SettleUse (durable ledger use, no second execution after a replay).
// Only then is the request forwarded with the adapter's own upstream
// credential. The caller's token never reaches the Forge and the adapter never
// calls the ZITADEL management API.
package adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	accessone "github.com/servas-ai/accessone/sdk/go"
)

//go:embed manifest.json
var manifestTemplate []byte

// Capability IDs registered by the adapter.
const (
	CapCellsList      = "brain.cells.list@1"
	CapRepoRead       = "brain.repo.read@1"
	CapRepoWrite      = "brain.repo.write@1"
	CapProposalCreate = "brain.proposal.create@1"
	BudgetOpen        = "brain.proposals.open"
)

// Supported upstream Forges.
const (
	ForgeForgejo = "forgejo"
	ForgeGitHub  = "github"
)

// Authority is the part of the SyncLogin Go SDK client the adapter uses.
// *accessone.Client implements it.
type Authority interface {
	RegisterManifest(ctx context.Context, manifest []byte) error
	Check(ctx context.Context, in accessone.CheckInput) (*accessone.CheckResult, error)
	VerifyCaller(ctx context.Context, callerToken, grant string, operation []byte) (*accessone.Claims, error)
	RecordUse(ctx context.Context, grantID, digest, key string, lease *accessone.LeaseSpec) (*accessone.UseResult, error)
	SettleUse(ctx context.Context, useID, outcome string, result map[string]any) (*accessone.UseResult, error)
	CommitQuota(ctx context.Context, reservationID string, in accessone.QuotaCommitInput) (*accessone.QuotaReservation, error)
	ReleaseQuota(ctx context.Context, reservationID, receiptID string) (*accessone.QuotaReservation, error)
	RunRevocations(ctx context.Context, onError func(error))
	ReconcileEvery(ctx context.Context, interval time.Duration, list func(context.Context) ([]accessone.ResourceSnapshot, error), onError func(error))
}

var _ Authority = (*accessone.Client)(nil)

// Manifest returns the Brain manifest with the registered service ID as audience.
func Manifest(serviceID string) ([]byte, error) {
	if !regexp.MustCompile(`^svc_[A-Za-z0-9_-]+$`).MatchString(serviceID) {
		return nil, errors.New("invalid service ID")
	}
	var m map[string]any
	if err := json.Unmarshal(manifestTemplate, &m); err != nil {
		return nil, err
	}
	m["audience"] = serviceID
	return json.Marshal(m)
}

// Config configures one adapter instance.
type Config struct {
	Tenant    string
	ServiceID string
	Authority Authority
	// Forge is ForgeForgejo (default) or ForgeGitHub.
	Forge string
	// Upstream is the Forge Git origin (Forgejo: https://git.example;
	// GitHub: https://github.com).
	Upstream *url.URL
	// API is the Forge API origin. Empty: Forgejo uses Upstream (+/api/v1),
	// GitHub uses https://api.github.com.
	API *url.URL
	// PublicURL is the adapter's own HTTPS origin; listed clone URLs point here.
	PublicURL *url.URL
	// Repos are the served repositories (owner/repo). Everything else is
	// refused before SyncLogin is asked, and the quota reconcile lists exactly
	// these repositories.
	Repos []string
	// UpstreamToken returns the adapter's own Forge credential.
	UpstreamToken func() (string, error)
	// UpstreamAccount is the Forge login that authors the adapter's proposals
	// (GitHub App: "<slug>[bot]"). Empty: asked from the Forge (/user), which an
	// installation token cannot do.
	UpstreamAccount string
	// ReconcileInterval of the open-proposal report; 0 selects five minutes.
	ReconcileInterval time.Duration
	// Transport for upstream requests (tests); nil uses http.DefaultTransport.
	Transport http.RoundTripper
	// Logf receives operational messages without credentials.
	Logf func(format string, args ...any)
}

// Adapter is an http.Handler.
type Adapter struct {
	cfg   Config
	api   *url.URL
	repos map[string]bool // lower-case owner/repo
	owner map[string]bool // lower-case owners of served repos
	http  *http.Client
	proxy *httputil.ReverseProxy
}

var namePart = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}`
var repoEntry = regexp.MustCompile(`^(` + namePart + `)/(` + namePart + `)$`)

func originURL(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || u.Scheme == "http" && (h == "127.0.0.1" || h == "localhost")
}

// Start registers the manifest (refusing to serve without it), starts the
// revocation poller and the open-proposal reconcile loop. The returned adapter
// is ready to serve.
func Start(ctx context.Context, cfg Config) (*Adapter, error) {
	if cfg.Authority == nil || cfg.Upstream == nil || cfg.UpstreamToken == nil || !strings.HasPrefix(cfg.Tenant, "tnt_") {
		return nil, errors.New("adapter: tenant, authority, upstream and upstream credential are required")
	}
	if cfg.Forge == "" {
		cfg.Forge = ForgeForgejo
	}
	if cfg.Forge != ForgeForgejo && cfg.Forge != ForgeGitHub {
		return nil, errors.New("adapter: forge must be forgejo or github")
	}
	api := cfg.API
	if api == nil {
		api = cfg.Upstream
		if cfg.Forge == ForgeGitHub {
			api = &url.URL{Scheme: "https", Host: "api.github.com"}
		}
	}
	if !originURL(cfg.Upstream) || !originURL(api) {
		return nil, errors.New("adapter: upstream and API must be HTTPS origins")
	}
	if !originURL(cfg.PublicURL) {
		return nil, errors.New("adapter: public URL must be the adapter's HTTPS origin")
	}
	if len(cfg.Repos) == 0 || len(cfg.Repos) > 200 {
		return nil, errors.New("adapter: 1 to 200 served repositories (owner/repo) are required")
	}
	a := &Adapter{cfg: cfg, api: api, repos: map[string]bool{}, owner: map[string]bool{}}
	for _, r := range cfg.Repos {
		m := repoEntry.FindStringSubmatch(strings.TrimSpace(r))
		if m == nil || strings.HasSuffix(m[2], ".git") {
			return nil, fmt.Errorf("adapter: invalid served repository %q", r)
		}
		a.repos[repoName(m[1], m[2])] = true
		a.owner[strings.ToLower(m[1])] = true
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
		a.cfg.Logf = cfg.Logf
	}
	m, err := Manifest(cfg.ServiceID)
	if err != nil {
		return nil, err
	}
	if err := cfg.Authority.RegisterManifest(ctx, m); err != nil {
		return nil, fmt.Errorf("adapter: manifest registration failed: %w", err)
	}
	a.http = &http.Client{Transport: cfg.Transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			t := pr.In.Context().Value(targetKey{}).(*url.URL)
			pr.Out.URL = t
			pr.Out.Host = t.Host
		},
		Transport: cfg.Transport,
	}
	go cfg.Authority.RunRevocations(ctx, func(err error) { cfg.Logf("revocation poll failed: %s", accessone.ErrCode(err)) })
	go cfg.Authority.ReconcileEvery(ctx, cfg.ReconcileInterval, a.OpenProposals, func(err error) { cfg.Logf("proposal quota reconcile failed: %s", errText(err)) })
	return a, nil
}

type targetKey struct{}

func errText(err error) string {
	var ae *accessone.Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	return err.Error()
}

// Operation is the normalized SyncLogin operation for one Forge request.
type Operation struct {
	Capability string         `json:"capability"`
	Resource   string         `json:"resource"`
	Args       map[string]any `json:"args"`
}

// route is one classified front request.
type route struct {
	op          *Operation
	org         string // cells.list
	owner, repo string // lower-case served repository
	git         string // Git smart HTTP suffix
}

var (
	orgReposPath = regexp.MustCompile(`^/api/v1/orgs/(` + namePart + `)/repos$`)
	pullsPath    = regexp.MustCompile(`^/api/v1/repos/(` + namePart + `)/(` + namePart + `)/pulls$`)
	gitPath      = regexp.MustCompile(`^/(` + namePart + `)/(` + namePart + `)/(info/refs|git-upload-pack|git-receive-pack)$`)
)

// Forge owner and repository names are case-insensitive; SyncLogin resources
// use one lower-case spelling so a grant scope cannot be sidestepped by case.
func repoName(owner, repo string) string {
	return strings.ToLower(owner + "/" + strings.TrimSuffix(repo, ".git"))
}

// SyncLogin accepts only resources with exactly one tenant path segment
// (brain:<kind>/<tenant>/...); without it every Check is refused
// (resource_outside_tenant) and every quota commit is invalid_args.
func repoResource(tenant, repo string) string { return "brain:repo/" + tenant + "/" + repo }
func orgResource(tenant, org string) string {
	return "brain:org/" + tenant + "/" + strings.ToLower(org)
}
func proposalResource(tenant, repo string, number int64) string {
	return "brain:pr/" + tenant + "/" + repo + "/" + strconv.FormatInt(number, 10)
}

// ProposalPrefix is the only branch namespace brain.repo.write@1 may update and
// brain.proposal.create@1 may propose from: proposal/<caller>/<name>, where
// <caller> is the agent ID (act.sub) of an agent caller or the user ID (sub)
// of a direct human caller. Nobody can move, force-push or propose another
// caller's branches. The default branch, tags, AGit refs/for/* (which would
// open a proposal outside brain.proposal.create@1 and its quota) and ref
// deletions are refused before SyncLogin is asked, so a WRITE/P1 grant (no
// approval) never reaches protected branches even without branch protection.
const ProposalPrefix = "proposal/"

var (
	segment    = `[A-Za-z0-9_][A-Za-z0-9_.-]*`
	segmentRe  = regexp.MustCompile(`^` + segment + `$`)
	branchName = regexp.MustCompile(`^proposal/` + segment + `(/` + segment + `)+$`)
	objectID   = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

func validBranch(b string) bool {
	return branchName.MatchString(b) && !strings.Contains(b, "..") && !strings.Contains(b, ".lock/") && !strings.HasSuffix(b, ".lock") && !strings.HasSuffix(b, ".") && !strings.Contains(b, "./")
}

// callerNamespace is the proposal namespace of the verified caller.
func callerNamespace(c *accessone.Claims) string {
	ns := c.Sub
	if c.Act != nil && c.Act.Sub != "" {
		ns = c.Act.Sub
	}
	if !segmentRe.MatchString(ns) || len(ns) > 100 {
		return ""
	}
	return ns
}

// classify maps a front request to its operation. Requests outside the
// registered capabilities or the served repositories return an error and are
// never forwarded.
func (a *Adapter) classify(r *http.Request, body []byte) (*route, error) {
	tenant := a.cfg.Tenant
	p := r.URL.Path
	if m := orgReposPath.FindStringSubmatch(p); m != nil && r.Method == http.MethodGet {
		org := strings.ToLower(m[1])
		if !a.owner[org] {
			return nil, errors.New("organization is not served by this Brain adapter")
		}
		return &route{op: &Operation{CapCellsList, orgResource(tenant, org), map[string]any{"org": org}}, org: org}, nil
	}
	served := func(owner, repo string) (*route, error) {
		name := repoName(owner, repo)
		if !a.repos[name] {
			return nil, errors.New("repository is not served by this Brain adapter")
		}
		o, rp, _ := strings.Cut(name, "/")
		return &route{op: &Operation{CapRepoRead, repoResource(tenant, name), map[string]any{"repo": name}}, owner: o, repo: rp}, nil
	}
	if m := pullsPath.FindStringSubmatch(p); m != nil && r.Method == http.MethodPost {
		var in struct{ Head, Base, Title string }
		if json.Unmarshal(body, &in) != nil || in.Head == "" || in.Base == "" || in.Title == "" {
			return nil, errors.New("proposal needs head, base and title")
		}
		if !validBranch(in.Head) {
			return nil, errors.New("proposals come only from branches proposal/<your-id>/<name>")
		}
		rt, err := served(m[1], m[2])
		if err != nil {
			return nil, err
		}
		rt.op.Capability = CapProposalCreate
		rt.op.Args = map[string]any{"repo": rt.owner + "/" + rt.repo, "head": in.Head, "base": in.Base, "title": in.Title}
		return rt, nil
	}
	if m := gitPath.FindStringSubmatch(p); m != nil {
		rt, err := served(m[1], m[2])
		if err != nil {
			return nil, err
		}
		rt.git = m[3]
		switch {
		case m[3] == "info/refs" && r.Method == http.MethodGet:
			s := r.URL.Query().Get("service")
			if s != "git-upload-pack" && s != "git-receive-pack" {
				return nil, errors.New("only smart HTTP is offered")
			}
			return rt, nil // ref advertisement only, no effect
		case m[3] == "git-upload-pack" && r.Method == http.MethodPost:
			return rt, nil
		case m[3] == "git-receive-pack" && r.Method == http.MethodPost:
			rt.op.Capability = CapRepoWrite
			return rt, nil
		}
	}
	return nil, errors.New("route is not offered by the Brain adapter")
}

func (o *Operation) write() bool {
	return o.Capability == CapRepoWrite || o.Capability == CapProposalCreate
}

const (
	maxPushCommands     = 100
	maxPushCommandBytes = 1 << 20
)

// receivePackRefs reads the command list of a receive-pack request, enforces
// the proposal ref syntax and restores the complete body for forwarding. The
// caller namespace is enforced after VerifyCaller (ownNamespace).
func receivePackRefs(r *http.Request) ([]string, error) {
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, errors.New("compressed push requests are not accepted")
	}
	var consumed bytes.Buffer
	original := r.Body
	br := bufio.NewReader(io.TeeReader(io.LimitReader(original, maxPushCommandBytes), &consumed))
	refs := []string{}
	seen := map[string]bool{}
	// Capabilities ride on the first real command line. Shallow clones send
	// `shallow <oid>` lines before it, so the cut must not hit those.
	cmdSeen := false
	for {
		var size [4]byte
		if _, err := io.ReadFull(br, size[:]); err != nil {
			return nil, errors.New("truncated push command list")
		}
		n, err := strconv.ParseUint(string(size[:]), 16, 16)
		if err != nil {
			return nil, errors.New("invalid push command list")
		}
		if n == 0 {
			break // flush: end of the command list (also git's auth probe)
		}
		if n <= 4 {
			return nil, errors.New("invalid push command list")
		}
		line := make([]byte, n-4)
		if _, err := io.ReadFull(br, line); err != nil {
			return nil, errors.New("truncated push command list")
		}
		text := strings.TrimSuffix(string(line), "\n")
		if strings.HasPrefix(text, "shallow ") {
			continue
		}
		if !cmdSeen {
			text, _, _ = strings.Cut(text, "\x00")
			cmdSeen = true
		}
		if strings.HasPrefix(text, "push-cert") {
			return nil, errors.New("signed pushes are not offered")
		}
		f := strings.Split(text, " ")
		if len(f) != 3 || !objectID.MatchString(f[0]) || !objectID.MatchString(f[1]) || len(f[0]) != len(f[1]) {
			return nil, errors.New("invalid push command")
		}
		if strings.Trim(f[1], "0") == "" {
			return nil, errors.New("deleting refs is not offered")
		}
		ref := f[2]
		branch, ok := strings.CutPrefix(ref, "refs/heads/")
		if !ok || !validBranch(branch) {
			return nil, errors.New("pushes may only update refs/heads/proposal/<your-id>/<name>")
		}
		if seen[ref] {
			return nil, errors.New("invalid push command")
		}
		seen[ref] = true
		refs = append(refs, ref)
		if len(refs) > maxPushCommands {
			return nil, errors.New("too many ref updates in one push")
		}
	}
	sort.Strings(refs)
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(consumed.Bytes()), original), original}
	return refs, nil
}

// ownNamespace refuses branches outside proposal/<caller>/.
func ownNamespace(rt *route, claims *accessone.Claims) error {
	ns := callerNamespace(claims)
	if ns == "" {
		return errors.New("caller has no usable proposal namespace")
	}
	prefix := ProposalPrefix + ns + "/"
	switch rt.op.Capability {
	case CapRepoWrite:
		for _, ref := range rt.op.Args["refs"].([]string) {
			if !strings.HasPrefix(ref, "refs/heads/"+prefix) {
				return errors.New("you may only push refs/heads/" + prefix + "<name>")
			}
		}
	case CapProposalCreate:
		if !strings.HasPrefix(rt.op.Args["head"].(string), prefix) {
			return errors.New("you may only propose from " + prefix + "<name>")
		}
	}
	return nil
}

// Idempotency keys follow the SyncLogin key alphabet; anything else gets a
// fresh random key (the key never becomes a quota receipt).
var idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func randomKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "brn-" + hex.EncodeToString(b)
}

// refuse writes the SyncLogin decision envelope. Nothing was forwarded.
func refuse(w http.ResponseWriter, err error) {
	var ae *accessone.Error
	if !errors.As(err, &ae) {
		ae = &accessone.Error{Code: "accessone_unavailable", Message: "SyncLogin could not decide. Nothing was executed.", Next: "Retry later."}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Brain-Decision", "synclogin")
	w.WriteHeader(accessone.HTTPStatus(ae.Code))
	_ = json.NewEncoder(w).Encode(ae)
}

func plainRefusal(w http.ResponseWriter, code, msg string) {
	refuse(w, &accessone.Error{Code: code, Message: msg + " Nothing was executed.", Next: "Read brain --help."})
}

const maxProposalBody = 64 << 10

// ServeHTTP authorizes one request through SyncLogin and forwards it.
func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	auth := r.Header.Get("Authorization")
	caller, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		// Git sends credentials as Basic username=oidc password=<token>.
		if u, p, basic := r.BasicAuth(); basic && (u == "oidc" || u == "synclogin") {
			caller, ok = p, true
		}
	}
	if !ok || caller == "" || strings.ContainsAny(caller, " \t\r\n") {
		w.Header().Set("WWW-Authenticate", `Basic realm="brain (SyncLogin)"`)
		plainRefusal(w, "auth_required", "Sign in through SyncLogin.")
		return
	}
	var body []byte
	if r.Method == http.MethodPost && pullsPath.MatchString(r.URL.Path) {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxProposalBody+1))
		if err != nil || len(b) > maxProposalBody {
			plainRefusal(w, "invalid_args", "Proposal request too large.")
			return
		}
		body = b
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
	}
	// Forgejo prefers ?token= / ?access_token= over the Authorization header,
	// so such a request would run under another Forge identity than checked.
	if q := r.URL.Query(); q.Has("token") || q.Has("access_token") {
		plainRefusal(w, "forbidden", "Forge credentials in the query are not accepted.")
		return
	}
	rt, err := a.classify(r, body)
	if err != nil {
		plainRefusal(w, "forbidden", err.Error()+".")
		return
	}
	op := rt.op
	if op.Capability == CapRepoWrite {
		refs, err := receivePackRefs(r)
		if err != nil {
			plainRefusal(w, "forbidden", err.Error()+".")
			return
		}
		op.Args["refs"] = refs
	}
	operation, _ := json.Marshal(op)
	key := r.Header.Get("Idempotency-Key")
	if !idempotencyKey.MatchString(key) {
		key = randomKey()
	}
	res, err := a.cfg.Authority.Check(ctx, accessone.CheckInput{Tenant: a.cfg.Tenant, AgentToken: caller, Operation: operation, IdempotencyKey: key})
	if err != nil {
		refuse(w, err)
		return
	}
	claims, err := a.cfg.Authority.VerifyCaller(ctx, caller, res.Grant, operation)
	if err != nil {
		a.release(ctx, res)
		refuse(w, err)
		return
	}
	if op.write() {
		if err := ownNamespace(rt, claims); err != nil {
			a.release(ctx, res)
			plainRefusal(w, "forbidden", err.Error()+".")
			return
		}
	}
	var use *accessone.UseResult
	if op.write() {
		use, err = a.cfg.Authority.RecordUse(ctx, claims.Jti, claims.Digest, key, nil)
		if err != nil {
			a.release(ctx, res)
			refuse(w, err)
			return
		}
		if use.Replay {
			u := use.Use
			refuse(w, &accessone.Error{Code: "grant_used", Message: "This operation already started. Nothing was executed again.", Next: "Inspect the recorded outcome.", Use: &u})
			return
		}
	}
	upstreamToken, err := a.cfg.UpstreamToken()
	if err != nil {
		a.settle(ctx, op, res, use, claims, "failed", 0, nil)
		plainRefusal(w, "accessone_unavailable", "Forge credential unavailable.")
		return
	}
	if res.DecisionID != "" {
		w.Header().Set("X-Brain-Decision-Id", res.DecisionID)
	}
	if op.Capability == CapCellsList {
		a.serveCells(w, r, rt.org, upstreamToken)
		return
	}
	var target *url.URL
	gitRequest := rt.git != ""
	if gitRequest {
		target = a.gitURL(rt.owner, rt.repo, rt.git, r.URL.RawQuery)
	} else {
		target = a.apiURL("/repos/"+rt.owner+"/"+rt.repo+"/pulls", nil)
	}
	r = r.Clone(context.WithValue(ctx, targetKey{}, target))
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	// Identity headers come only from the verified grant, never from the caller.
	r.Header.Del("X-Brain-Subject")
	r.Header.Del("X-Brain-Agent")
	r.Header.Set("Authorization", a.authHeader(gitRequest, upstreamToken))
	if !gitRequest {
		a.apiHeaders(r.Header)
	}
	r.Header.Set("X-Brain-Subject", claims.Sub)
	if claims.Act != nil {
		r.Header.Set("X-Brain-Agent", claims.Act.Sub)
	}
	rec := &recorder{ResponseWriter: w, capture: op.Capability == CapProposalCreate}
	a.proxy.ServeHTTP(rec, r)
	if !op.write() {
		return
	}
	outcome := "unknown"
	switch {
	case rec.status >= 200 && rec.status < 300:
		outcome = "succeeded"
	case rec.status >= 400 && rec.status < 500:
		outcome = "failed"
	}
	a.settle(ctx, op, res, use, claims, outcome, rec.status, rec.buf.Bytes())
}

// apiURL is the upstream API URL of a Forgejo-shaped path (/repos/..., /user).
func (a *Adapter) apiURL(path string, q url.Values) *url.URL {
	u := *a.api
	prefix := ""
	if a.cfg.Forge == ForgeForgejo {
		prefix = "/api/v1"
	}
	u.Path = strings.TrimRight(u.Path, "/") + prefix + path
	u.RawPath = ""
	u.RawQuery = q.Encode()
	return &u
}

func (a *Adapter) gitURL(owner, repo, suffix, rawQuery string) *url.URL {
	u := *a.cfg.Upstream
	u.Path = "/" + owner + "/" + repo + ".git/" + suffix
	u.RawPath = ""
	u.RawQuery = rawQuery
	return &u
}

// authHeader: Forgejo takes "token" for API and Git; GitHub takes a bearer
// token for the REST API and Basic x-access-token:<token> for Git smart HTTP
// (fine-grained personal access token or GitHub App installation token).
func (a *Adapter) authHeader(git bool, token string) string {
	if a.cfg.Forge == ForgeGitHub {
		if git {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
		}
		return "Bearer " + token
	}
	return "token " + token
}

func (a *Adapter) apiHeaders(h http.Header) {
	h.Set("User-Agent", "brain-adapter")
	if a.cfg.Forge == ForgeGitHub {
		h.Set("Accept", "application/vnd.github+json")
		h.Set("X-GitHub-Api-Version", "2022-11-28")
	} else if h.Get("Accept") == "" {
		h.Set("Accept", "application/json")
	}
}

type statusError int

func (s statusError) Error() string { return "Forge answered HTTP " + strconv.Itoa(int(s)) }

// apiGet reads one upstream API resource with the adapter's credential.
func (a *Adapter) apiGet(ctx context.Context, token string, u *url.URL, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", a.authHeader(false, token))
	a.apiHeaders(req.Header)
	res, err := a.http.Do(req)
	if err != nil {
		return errors.New("Forge request failed (TLS/network)")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return statusError(res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(v); err != nil {
		return errors.New("invalid Forge response")
	}
	return nil
}

// cell is the Forgejo-shaped listing entry the brain client reads.
type cell struct {
	Name     string   `json:"name"`
	FullName string   `json:"full_name"`
	CloneURL string   `json:"clone_url"`
	Topics   []string `json:"topics"`
}

// serveCells answers brain.cells.list@1 itself: only served repositories of
// the organization, upstream metadata (topics), clone URLs on the adapter.
func (a *Adapter) serveCells(w http.ResponseWriter, r *http.Request, org, token string) {
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 || limit > 50 {
		limit = 50
	}
	page, err := strconv.Atoi(q.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	names := []string{}
	for name := range a.repos {
		if o, _, _ := strings.Cut(name, "/"); o == org {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	cells := []cell{}
	for _, name := range names {
		var meta struct {
			Name   string   `json:"name"`
			Topics []string `json:"topics"`
		}
		err := a.apiGet(r.Context(), token, a.apiURL("/repos/"+name, nil), &meta)
		if s, ok := err.(statusError); ok && s == http.StatusNotFound {
			continue // not visible to the adapter's credential
		}
		if err != nil {
			a.cfg.Logf("list cells %s: %s", name, err)
			plainRefusal(w, "accessone_unavailable", "Forge listing failed.")
			return
		}
		_, repo, _ := strings.Cut(name, "/")
		pub := *a.cfg.PublicURL
		pub.Path, pub.RawPath = "/"+name+".git", ""
		cells = append(cells, cell{Name: repo, FullName: name, CloneURL: pub.String(), Topics: meta.Topics})
	}
	from := (page - 1) * limit
	if from > len(cells) {
		from = len(cells)
	}
	to := min(from+limit, len(cells))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(cells[from:to])
}

// OpenProposals lists every open proposal the adapter created in the served
// repositories (author = the adapter's own Forge account, head branch
// proposal/... in the same repository) as SyncLogin quota resources. It fails
// on any error, so a partial listing is never submitted. A proposal that is
// merged or closed is missing from the listing and SyncLogin frees its
// brain.proposals.open usage; one whose commit was lost (uncertain upstream
// answer) is added at tenant level.
func (a *Adapter) OpenProposals(ctx context.Context) ([]accessone.ResourceSnapshot, error) {
	token, err := a.cfg.UpstreamToken()
	if err != nil {
		return nil, errors.New("Forge credential unavailable")
	}
	var self struct {
		Login string `json:"login"`
	}
	if a.cfg.UpstreamAccount != "" {
		self.Login = a.cfg.UpstreamAccount
	} else if err := a.apiGet(ctx, token, a.apiURL("/user", nil), &self); err != nil {
		return nil, fmt.Errorf("adapter account: %w", err)
	}
	if self.Login == "" {
		return nil, errors.New("adapter account has no login")
	}
	names := make([]string, 0, len(a.repos))
	for name := range a.repos {
		names = append(names, name)
	}
	sort.Strings(names)
	out := []accessone.ResourceSnapshot{}
	pageSize := 50
	sizeKey := "limit"
	if a.cfg.Forge == ForgeGitHub {
		pageSize, sizeKey = 100, "per_page"
	}
	type repoRef struct {
		FullName string `json:"full_name"`
	}
	for _, name := range names {
		for page := 1; ; page++ {
			if page > 100 {
				return nil, fmt.Errorf("%s: too many open proposals to list completely", name)
			}
			var pulls []struct {
				Number int64 `json:"number"`
				User   *struct {
					Login string `json:"login"`
				} `json:"user"`
				Head *struct {
					Ref  string   `json:"ref"`
					Repo *repoRef `json:"repo"`
				} `json:"head"`
			}
			q := url.Values{"state": {"open"}, sizeKey: {strconv.Itoa(pageSize)}, "page": {strconv.Itoa(page)}}
			if err := a.apiGet(ctx, token, a.apiURL("/repos/"+name+"/pulls", q), &pulls); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, pr := range pulls {
				if pr.Number <= 0 || pr.User == nil || !strings.EqualFold(pr.User.Login, self.Login) || pr.Head == nil || pr.Head.Repo == nil ||
					!strings.EqualFold(pr.Head.Repo.FullName, name) || !strings.HasPrefix(pr.Head.Ref, ProposalPrefix) {
					continue
				}
				out = append(out, accessone.ResourceSnapshot{ResourceID: proposalResource(a.cfg.Tenant, name, pr.Number), Amounts: map[string]int64{BudgetOpen: 1}})
			}
			if len(pulls) < pageSize {
				break
			}
		}
	}
	return out, nil
}

// settle closes the ledger use and settles the quota reservation.
func (a *Adapter) settle(ctx context.Context, op *Operation, res *accessone.CheckResult, use *accessone.UseResult, claims *accessone.Claims, outcome string, status int, body []byte) {
	ctx = context.WithoutCancel(ctx)
	result := map[string]any{"status": status}
	resource := ""
	if op.Capability == CapProposalCreate && outcome == "succeeded" {
		var pr struct {
			Number  int64  `json:"number"`
			HTMLURL string `json:"html_url"`
		}
		if json.Unmarshal(body, &pr) == nil && pr.Number > 0 {
			result["number"], result["url"] = pr.Number, pr.HTMLURL
			resource = proposalResource(a.cfg.Tenant, op.Args["repo"].(string), pr.Number)
		}
	}
	if use != nil {
		if _, err := a.cfg.Authority.SettleUse(ctx, use.Use.ID, outcome, result); err != nil {
			a.cfg.Logf("settle use %s: %s", use.Use.ID, accessone.ErrCode(err))
		}
	}
	if res.ReservationID == "" {
		return
	}
	switch outcome {
	case "succeeded":
		// Receipts are bound to the reservation: stable, short, no caller text,
		// no collision between callers that reuse an Idempotency-Key. A commit
		// with a resource must name the reservation's agent (SyncLogin rule).
		in := accessone.QuotaCommitInput{ReceiptID: "brn-commit-" + res.ReservationID, Used: map[string]int64{BudgetOpen: 1}, Resource: resource}
		if resource != "" && claims != nil && claims.Act != nil {
			in.OwnerAgent = claims.Act.Sub
		}
		if _, err := a.cfg.Authority.CommitQuota(ctx, res.ReservationID, in); err != nil {
			a.cfg.Logf("commit quota %s: %s", res.ReservationID, accessone.ErrCode(err))
		}
	case "failed":
		a.release(ctx, res)
	default:
		// Uncertain effect: keep the reservation for reconciliation.
	}
}

func (a *Adapter) release(ctx context.Context, res *accessone.CheckResult) {
	if res == nil || res.ReservationID == "" {
		return
	}
	if _, err := a.cfg.Authority.ReleaseQuota(context.WithoutCancel(ctx), res.ReservationID, "brn-release-"+res.ReservationID); err != nil {
		a.cfg.Logf("release quota %s: %s", res.ReservationID, accessone.ErrCode(err))
	}
}

type recorder struct {
	http.ResponseWriter
	status  int
	capture bool
	buf     bytes.Buffer
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.capture && r.buf.Len() < 1<<20 {
		r.buf.Write(b)
	}
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
