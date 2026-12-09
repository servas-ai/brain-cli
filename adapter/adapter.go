// Package adapter is the SyncLogin (AccessOne) adapter of the Brain Forge.
//
// It runs as a stateless policy enforcement point in front of the Forge
// (Forgejo API and Git smart HTTP). On startup it registers the Brain
// capability manifest with SyncLogin and keeps the revocation list fresh.
// Every request is authorized through SyncLogin: Check (decision, quota
// reservation, ledger entry), VerifyCaller (grant bound to the live human or
// agent caller), and for writes RecordUse/SettleUse (durable ledger use, no
// second execution after a replay). Only then is the request forwarded with the
// adapter's own upstream credential. The caller's token never reaches the Forge
// and the adapter never calls the ZITADEL management API.
package adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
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
	// Upstream is the Forge origin (https://host[:port]).
	Upstream *url.URL
	// UpstreamToken returns the adapter's own Forge credential.
	UpstreamToken func() (string, error)
	// Transport for upstream requests (tests); nil uses http.DefaultTransport.
	Transport http.RoundTripper
	// Logf receives operational messages without credentials.
	Logf func(format string, args ...any)
}

// Adapter is an http.Handler.
type Adapter struct {
	cfg   Config
	proxy *httputil.ReverseProxy
}

// Start registers the manifest (refusing to serve without it) and starts the
// revocation poller. The returned adapter is ready to serve.
func Start(ctx context.Context, cfg Config) (*Adapter, error) {
	if cfg.Authority == nil || cfg.Upstream == nil || cfg.UpstreamToken == nil || !strings.HasPrefix(cfg.Tenant, "tnt_") {
		return nil, errors.New("adapter: tenant, authority, upstream and upstream credential are required")
	}
	if cfg.Upstream.Scheme != "https" && cfg.Upstream.Hostname() != "127.0.0.1" && cfg.Upstream.Hostname() != "localhost" {
		return nil, errors.New("adapter: upstream must use HTTPS")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	m, err := Manifest(cfg.ServiceID)
	if err != nil {
		return nil, err
	}
	if err := cfg.Authority.RegisterManifest(ctx, m); err != nil {
		return nil, fmt.Errorf("adapter: manifest registration failed: %w", err)
	}
	go cfg.Authority.RunRevocations(ctx, func(err error) { cfg.Logf("revocation poll failed: %s", accessone.ErrCode(err)) })
	a := &Adapter{cfg: cfg}
	a.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.Upstream)
			pr.Out.Host = cfg.Upstream.Host
		},
		Transport: cfg.Transport,
	}
	return a, nil
}

// Operation is the normalized SyncLogin operation for one Forge request.
type Operation struct {
	Capability string         `json:"capability"`
	Resource   string         `json:"resource"`
	Args       map[string]any `json:"args"`
}

var (
	namePart     = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}`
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

// Classify maps a Forge request to its operation. Requests outside the
// registered capabilities return an error and are never forwarded.
func Classify(tenant string, r *http.Request, body []byte) (*Operation, error) {
	p := r.URL.Path
	if m := orgReposPath.FindStringSubmatch(p); m != nil && r.Method == http.MethodGet {
		return &Operation{CapCellsList, orgResource(tenant, m[1]), map[string]any{"org": strings.ToLower(m[1])}}, nil
	}
	if m := pullsPath.FindStringSubmatch(p); m != nil && r.Method == http.MethodPost {
		var in struct{ Head, Base, Title string }
		if json.Unmarshal(body, &in) != nil || in.Head == "" || in.Base == "" || in.Title == "" {
			return nil, errors.New("proposal needs head, base and title")
		}
		repo := repoName(m[1], m[2])
		return &Operation{CapProposalCreate, repoResource(tenant, repo), map[string]any{"repo": repo, "head": in.Head, "base": in.Base, "title": in.Title}}, nil
	}
	if m := gitPath.FindStringSubmatch(p); m != nil {
		repo := repoName(m[1], m[2])
		op := &Operation{CapRepoRead, repoResource(tenant, repo), map[string]any{"repo": repo}}
		switch {
		case m[3] == "info/refs" && r.Method == http.MethodGet:
			s := r.URL.Query().Get("service")
			if s != "git-upload-pack" && s != "git-receive-pack" {
				return nil, errors.New("only smart HTTP is offered")
			}
			return op, nil // ref advertisement only, no effect
		case m[3] == "git-upload-pack" && r.Method == http.MethodPost:
			return op, nil
		case m[3] == "git-receive-pack" && r.Method == http.MethodPost:
			op.Capability = CapRepoWrite
			return op, nil
		}
	}
	return nil, errors.New("route is not offered by the Brain adapter")
}

func (o *Operation) write() bool {
	return o.Capability == CapRepoWrite || o.Capability == CapProposalCreate
}

// ProposalRef is the only branch namespace brain.repo.write@1 may update:
// refs/heads/proposal and refs/heads/proposal/<name>. The default branch, tags,
// AGit refs/for/* (which would open a proposal outside brain.proposal.create@1
// and its quota) and ref deletions are refused before SyncLogin is asked, so a
// WRITE/P1 grant (no approval) never reaches protected branches even when the
// Forge has no branch protection.
const ProposalRef = "refs/heads/proposal"

var (
	refName  = regexp.MustCompile(`^refs/heads/proposal(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$`)
	objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

const (
	maxPushCommands     = 100
	maxPushCommandBytes = 1 << 20
)

// receivePackRefs reads the command list of a receive-pack request, enforces
// the proposal ref policy and restores the complete body for forwarding.
func receivePackRefs(r *http.Request) ([]string, error) {
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, errors.New("compressed push requests are not accepted")
	}
	var consumed bytes.Buffer
	original := r.Body
	br := bufio.NewReader(io.TeeReader(io.LimitReader(original, maxPushCommandBytes), &consumed))
	refs := []string{}
	seen := map[string]bool{}
	for first := true; ; first = false {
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
		if first {
			text, _, _ = strings.Cut(text, "\x00")
		}
		if strings.HasPrefix(text, "shallow ") {
			continue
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
		if !refName.MatchString(ref) || strings.Contains(ref, "..") || strings.HasSuffix(ref, ".lock") || strings.HasSuffix(ref, ".") {
			return nil, errors.New("pushes may only update " + ProposalRef + " or " + ProposalRef + "/<name>")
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
	op, err := Classify(a.cfg.Tenant, r, body)
	if err != nil {
		plainRefusal(w, "forbidden", err.Error()+".")
		return
	}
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
	r = r.Clone(ctx)
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	// Identity headers come only from the verified grant, never from the caller.
	r.Header.Del("X-Brain-Subject")
	r.Header.Del("X-Brain-Agent")
	r.Header.Set("Authorization", "token "+upstreamToken)
	r.Header.Set("X-Brain-Subject", claims.Sub)
	if claims.Act != nil {
		r.Header.Set("X-Brain-Agent", claims.Act.Sub)
	}
	if res.DecisionID != "" {
		w.Header().Set("X-Brain-Decision-Id", res.DecisionID)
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
