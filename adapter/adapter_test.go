package adapter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	accessone "github.com/servas-ai/accessone/sdk/go"
)

type fakeAuthority struct {
	mu          sync.Mutex
	registered  []byte
	checks      []accessone.CheckInput
	checkErr    error
	verifyErr   error
	replay      bool
	reservation string
	settled     []string
	committed   []accessone.QuotaCommitInput
	released    []string
	revocations bool
}

func (f *fakeAuthority) RegisterManifest(_ context.Context, m []byte) error {
	f.registered = m
	return nil
}
func (f *fakeAuthority) Check(_ context.Context, in accessone.CheckInput) (*accessone.CheckResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, in)
	if f.checkErr != nil {
		return nil, f.checkErr
	}
	return &accessone.CheckResult{DecisionID: "dec_1", Grant: "grant", ReservationID: f.reservation}, nil
}
func (f *fakeAuthority) VerifyCaller(_ context.Context, caller, grant string, op []byte) (*accessone.Claims, error) {
	if f.verifyErr != nil {
		return nil, f.verifyErr
	}
	return &accessone.Claims{Sub: "usr_1", Act: &accessone.Act{Sub: "agt_1"}, Jti: "grt_1", Digest: "sha256:x"}, nil
}
func (f *fakeAuthority) RecordUse(_ context.Context, grantID, digest, key string, _ *accessone.LeaseSpec) (*accessone.UseResult, error) {
	return &accessone.UseResult{Replay: f.replay, Use: accessone.Use{ID: "use_1", GrantID: grantID, IdempotencyKey: key, Outcome: "pending"}}, nil
}
func (f *fakeAuthority) SettleUse(_ context.Context, useID, outcome string, _ map[string]any) (*accessone.UseResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settled = append(f.settled, useID+":"+outcome)
	return &accessone.UseResult{}, nil
}
func (f *fakeAuthority) CommitQuota(_ context.Context, id string, in accessone.QuotaCommitInput) (*accessone.QuotaReservation, error) {
	f.committed = append(f.committed, in)
	return &accessone.QuotaReservation{ID: id}, nil
}
func (f *fakeAuthority) ReleaseQuota(_ context.Context, id, _ string) (*accessone.QuotaReservation, error) {
	f.released = append(f.released, id)
	return &accessone.QuotaReservation{ID: id}, nil
}
func (f *fakeAuthority) RunRevocations(ctx context.Context, _ func(error)) {
	f.mu.Lock()
	f.revocations = true
	f.mu.Unlock()
}

type upstream struct {
	calls  int
	auth   string
	status int
	body   string
}

func setup(t *testing.T, f *fakeAuthority) (*httptest.Server, *upstream) {
	t.Helper()
	u := &upstream{status: 200, body: `[]`}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls++
		u.auth = r.Header.Get("Authorization")
		w.WriteHeader(u.status)
		_, _ = io.WriteString(w, u.body)
	}))
	t.Cleanup(up.Close)
	upURL, _ := url.Parse(up.URL)
	a, err := Start(context.Background(), Config{Tenant: "tnt_1", ServiceID: "svc_1", Authority: f, Upstream: upURL,
		UpstreamToken: func() (string, error) { return "forge-service-token", nil }})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(a)
	t.Cleanup(s.Close)
	return s, u
}

func do(t *testing.T, method, u, token, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, u, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	b, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(b, &m)
	return res, m
}

func TestStartRegistersManifestWithServiceAudience(t *testing.T) {
	f := &fakeAuthority{}
	setup(t, f)
	var m map[string]any
	if err := json.Unmarshal(f.registered, &m); err != nil {
		t.Fatal(err)
	}
	if m["audience"] != "svc_1" || m["service"] != "brain" {
		t.Fatalf("manifest = %v", m)
	}
}

func TestManifestShape(t *testing.T) {
	var m struct {
		Budgets      map[string]map[string]any `json:"budgets"`
		Capabilities []struct {
			ID, ActionClass, Risk string
			Consumes              map[string]any `json:"consumes"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(manifestTemplate, &m); err != nil {
		t.Fatal(err)
	}
	idRe := regexp.MustCompile(`^brain\.[a-z][a-z0-9_.-]*@[1-9][0-9]*$`)
	want := map[string]bool{CapCellsList: true, CapRepoRead: true, CapRepoWrite: true, CapProposalCreate: true}
	for _, c := range m.Capabilities {
		if !idRe.MatchString(c.ID) || !want[c.ID] {
			t.Fatalf("unexpected capability %q", c.ID)
		}
		delete(want, c.ID)
		for b := range c.Consumes {
			if _, ok := m.Budgets[b]; !ok {
				t.Fatalf("%s consumes undeclared budget %s", c.ID, b)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing capabilities %v", want)
	}
	if _, err := Manifest("not-a-service"); err == nil {
		t.Fatal("invalid service ID accepted")
	}
}

func TestNoTokenIsRefusedWithoutForwarding(t *testing.T) {
	f := &fakeAuthority{}
	s, u := setup(t, f)
	res, body := do(t, "GET", s.URL+"/api/v1/orgs/brain/repos", "", "")
	if res.StatusCode != 401 || body["error"] != "auth_required" || u.calls != 0 || len(f.checks) != 0 {
		t.Fatalf("status %d body %v calls %d", res.StatusCode, body, u.calls)
	}
}

func TestReadIsCheckedAndForwardedWithAdapterCredential(t *testing.T) {
	f := &fakeAuthority{}
	s, u := setup(t, f)
	res, _ := do(t, "GET", s.URL+"/api/v1/orgs/brain/repos?limit=50&page=1", "agent-token", "")
	if res.StatusCode != 200 || u.calls != 1 {
		t.Fatalf("status %d calls %d", res.StatusCode, u.calls)
	}
	if u.auth != "token forge-service-token" {
		t.Fatalf("upstream saw %q; caller token must never reach the Forge", u.auth)
	}
	if len(f.checks) != 1 || f.checks[0].AgentToken != "agent-token" || f.checks[0].Tenant != "tnt_1" || f.checks[0].IdempotencyKey == "" {
		t.Fatalf("checks %+v", f.checks)
	}
	var op Operation
	_ = json.Unmarshal(f.checks[0].Operation, &op)
	if op.Capability != CapCellsList || op.Resource != "brain:brain" {
		t.Fatalf("op %+v", op)
	}
	if len(f.settled) != 0 {
		t.Fatal("reads must not record ledger uses")
	}
	if res.Header.Get("X-Brain-Decision-Id") != "dec_1" {
		t.Fatal("decision id not passed through")
	}
}

func TestGitBasicCredentialIsAccepted(t *testing.T) {
	f := &fakeAuthority{}
	s, u := setup(t, f)
	req, _ := http.NewRequest("GET", s.URL+"/brain/cell.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("oidc", "agent-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var op Operation
	_ = json.Unmarshal(f.checks[0].Operation, &op)
	if res.StatusCode != 200 || u.calls != 1 || op.Capability != CapRepoRead || op.Resource != "brain:brain/cell" {
		t.Fatalf("status %d op %+v", res.StatusCode, op)
	}
}

func TestApprovalRequiredIsRelayedAndNothingForwarded(t *testing.T) {
	human := "synclogin approve req_1"
	f := &fakeAuthority{checkErr: &accessone.Error{Code: "approval_required", Message: "Needs approval.", HumanCommand: &human, ApprovalURL: "https://synclog.in/r/req_1"}}
	s, u := setup(t, f)
	res, body := do(t, "POST", s.URL+"/brain/cell.git/git-receive-pack", "agent-token", "pack")
	if res.StatusCode == 200 || body["error"] != "approval_required" || body["human_command"] != human || u.calls != 0 {
		t.Fatalf("status %d body %v calls %d", res.StatusCode, body, u.calls)
	}
}

func TestCallerMismatchIsRefused(t *testing.T) {
	f := &fakeAuthority{verifyErr: &accessone.Error{Code: "forbidden", Message: "x"}, reservation: "qres_1"}
	s, u := setup(t, f)
	res, _ := do(t, "POST", s.URL+"/api/v1/repos/brain/cell/pulls", "agent-token", `{"head":"p","base":"main","title":"T"}`)
	if res.StatusCode != 403 || u.calls != 0 || len(f.released) != 1 {
		t.Fatalf("status %d calls %d released %v", res.StatusCode, u.calls, f.released)
	}
}

func TestWriteRecordsUseAndSettles(t *testing.T) {
	f := &fakeAuthority{}
	s, u := setup(t, f)
	res, _ := do(t, "POST", s.URL+"/brain/cell.git/git-receive-pack", "agent-token", "pack")
	if res.StatusCode != 200 || u.calls != 1 || len(f.settled) != 1 || f.settled[0] != "use_1:succeeded" {
		t.Fatalf("status %d calls %d settled %v", res.StatusCode, u.calls, f.settled)
	}
}

func TestReplayNeverExecutesAgain(t *testing.T) {
	f := &fakeAuthority{replay: true}
	s, u := setup(t, f)
	res, body := do(t, "POST", s.URL+"/brain/cell.git/git-receive-pack", "agent-token", "pack")
	if res.StatusCode == 200 || body["error"] != "grant_used" || u.calls != 0 {
		t.Fatalf("status %d body %v calls %d", res.StatusCode, body, u.calls)
	}
}

func TestProposalCommitsQuotaWithResource(t *testing.T) {
	f := &fakeAuthority{reservation: "qres_1"}
	s, u := setup(t, f)
	u.status, u.body = 201, `{"number":7,"html_url":"https://forge/brain/cell/pulls/7"}`
	res, _ := do(t, "POST", s.URL+"/api/v1/repos/brain/cell/pulls", "agent-token", `{"head":"p","base":"main","title":"T"}`)
	if res.StatusCode != 201 || len(f.committed) != 1 || f.committed[0].Resource != "pr:brain/cell#7" || f.committed[0].Used[BudgetOpen] != 1 {
		t.Fatalf("status %d committed %+v", res.StatusCode, f.committed)
	}
	var op Operation
	_ = json.Unmarshal(f.checks[0].Operation, &op)
	if op.Capability != CapProposalCreate || op.Args["head"] != "p" || op.Args["title"] != "T" {
		t.Fatalf("op %+v", op)
	}
}

func TestRejectedProposalReleasesQuota(t *testing.T) {
	f := &fakeAuthority{reservation: "qres_1"}
	s, u := setup(t, f)
	u.status, u.body = 422, `{"message":"exists"}`
	do(t, "POST", s.URL+"/api/v1/repos/brain/cell/pulls", "agent-token", `{"head":"p","base":"main","title":"T"}`)
	if len(f.released) != 1 || len(f.committed) != 0 || f.settled[0] != "use_1:failed" {
		t.Fatalf("released %v committed %v settled %v", f.released, f.committed, f.settled)
	}
}

func TestUnofferedRoutesAreRefused(t *testing.T) {
	f := &fakeAuthority{}
	s, u := setup(t, f)
	for _, c := range [][2]string{{"DELETE", "/api/v1/repos/brain/cell"}, {"GET", "/api/v1/admin/users"}, {"GET", "/brain/cell.git/info/refs"}, {"POST", "/api/v1/repos/brain/cell/merge"}} {
		res, body := do(t, c[0], s.URL+c[1], "agent-token", "")
		if res.StatusCode != 403 || body["error"] != "forbidden" {
			t.Fatalf("%v: status %d", c, res.StatusCode)
		}
	}
	if u.calls != 0 || len(f.checks) != 0 {
		t.Fatal("unoffered routes reached SyncLogin or the Forge")
	}
}

// The real SDK client registers the manifest over the documented endpoint.
func TestSDKClientRegistersManifest(t *testing.T) {
	var got struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	var path, tenant, bearer string
	ao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, tenant, bearer = r.URL.Path, r.Header.Get("X-AccessOne-Tenant"), r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"error":null,"message":"Registered.","next":"Review.","human_command":null,"retry_command":null,"items":[]}`)
	}))
	defer ao.Close()
	c, err := accessone.NewClient(accessone.Config{BaseURL: ao.URL, Tenant: "tnt_1", Audience: "svc_1", Token: func(context.Context) (string, error) { return "machine", nil }})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := Manifest("svc_1")
	if err := c.RegisterManifest(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/capabilities/register" || tenant != "tnt_1" || bearer != "Bearer machine" || !strings.Contains(string(got.Manifest), `"svc_1"`) {
		t.Fatalf("path %q tenant %q bearer %q", path, tenant, bearer)
	}
}

func TestMain(m *testing.M) { os.Exit(m.Run()) }
