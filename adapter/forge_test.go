package adapter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	accessone "github.com/servas-ai/accessone/sdk/go"
)

func TestGitHubUpstream(t *testing.T) {
	f := &fakeAuthority{}
	s, u, _ := setupForge(t, f, ForgeGitHub)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:forge-service-token"))

	// Git smart HTTP: github.com/<owner>/<repo>.git/..., Basic x-access-token.
	req, _ := http.NewRequest("GET", s.URL+"/Brain/Cell.git/info/refs?service=git-upload-pack", nil)
	req.SetBasicAuth("oidc", "agent-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || u.path != "/brain/cell.git/info/refs" || u.query != "service=git-upload-pack" || u.auth != basic {
		t.Fatalf("git: status %d path %s query %s auth %q", res.StatusCode, u.path, u.query, u.auth)
	}
	res, _ = do(t, "POST", s.URL+"/brain/cell.git/git-receive-pack", "agent-token", push("refs/heads/proposal/agt_1/x"))
	if res.StatusCode != 200 || u.path != "/brain/cell.git/git-receive-pack" || u.auth != basic {
		t.Fatalf("push: status %d path %s", res.StatusCode, u.path)
	}

	// Proposals: REST API /repos/<owner>/<repo>/pulls, bearer, GitHub headers.
	f.reservation = "qres_1"
	u.status, u.body = 201, `{"number":12,"html_url":"https://github.com/brain/cell/pull/12"}`
	res, body := do(t, "POST", s.URL+"/api/v1/repos/brain/cell/pulls", "agent-token", `{"head":"proposal/agt_1/x","base":"main","title":"T","body":"B"}`)
	if res.StatusCode != 201 || body["html_url"] != "https://github.com/brain/cell/pull/12" || u.method != "POST" || u.path != "/repos/brain/cell/pulls" ||
		u.auth != "Bearer forge-service-token" || u.headers.Get("X-GitHub-Api-Version") == "" || !strings.Contains(string(u.got), `"body":"B"`) {
		t.Fatalf("proposal: status %d path %s auth %q headers %v", res.StatusCode, u.path, u.auth, u.headers)
	}
	if len(f.committed) != 1 || f.committed[0].Resource != "brain:pr/tnt_1/brain/cell/12" {
		t.Fatalf("committed %+v", f.committed)
	}

	// Cells: GET /repos/<owner>/<repo> on the API, clone URLs on the adapter.
	u.routes["/repos/brain/cell"] = `{"name":"cell","topics":["brain-cell"]}`
	u.routes["/repos/brain/other"] = `{"name":"Other","topics":["brain-cell"]}`
	req, _ = http.NewRequest("GET", s.URL+"/api/v1/orgs/brain/repos?limit=1&page=2", nil)
	req.Header.Set("Authorization", "Bearer agent-token")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var cells []cell
	_ = json.NewDecoder(res.Body).Decode(&cells)
	res.Body.Close()
	if res.StatusCode != 200 || len(cells) != 1 || cells[0].CloneURL != publicURL+"/brain/other.git" {
		t.Fatalf("cells page 2: %d %+v", res.StatusCode, cells)
	}
	if !strings.HasSuffix(u.seen[len(u.seen)-1], " Bearer forge-service-token") {
		t.Fatalf("API auth %v", u.seen)
	}
}

func TestStartValidatesConfiguration(t *testing.T) {
	_, upURL := newUpstream(t)
	for name, mut := range map[string]func(*Config){
		"no repos":         func(c *Config) { c.Repos = nil },
		"bad repo":         func(c *Config) { c.Repos = []string{"brain"} },
		"repo with .git":   func(c *Config) { c.Repos = []string{"brain/cell.git"} },
		"no public URL":    func(c *Config) { c.PublicURL = nil },
		"public with path": func(c *Config) { c.PublicURL, _ = url.Parse("https://x/y") },
		"unknown forge":    func(c *Config) { c.Forge = "gitlab" },
		"plain http":       func(c *Config) { c.Upstream, _ = url.Parse("http://git.example") },
	} {
		c := config(&fakeAuthority{}, upURL, "")
		mut(&c)
		if _, err := Start(context.Background(), c); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// pulls returns a page of open pull requests in the Forge JSON shape.
func pulls(items ...string) string { return "[" + strings.Join(items, ",") + "]" }
func pull(n int, author, ref, headRepo string) string {
	return `{"number":` + itoa(n) + `,"user":{"login":"` + author + `"},"head":{"ref":"` + ref + `","repo":{"full_name":"` + headRepo + `"}}}`
}
func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestOpenProposalsListsOnlyAdapterProposals(t *testing.T) {
	for _, forge := range []string{ForgeForgejo, ForgeGitHub} {
		t.Run(forge, func(t *testing.T) {
			f := &fakeAuthority{}
			_, u, a := setupForge(t, f, forge)
			list := f.lister(t)
			api, size, n := "/api/v1", "limit", 50
			if forge == ForgeGitHub {
				api, size, n = "", "per_page", 100
			}
			full := make([]string, n)
			for i := range full {
				full[i] = pull(100+i, "brain-bot", "proposal/agt_1/p", "brain/cell")
			}
			u.routes[api+"/user"] = `{"login":"Brain-Bot"}`
			q := func(page int) string {
				return "?" + url.Values{"state": {"open"}, size: {itoa(n)}, "page": {itoa(page)}}.Encode()
			}
			u.routes[api+"/repos/brain/cell/pulls"+q(1)] = pulls(full...)
			u.routes[api+"/repos/brain/cell/pulls"+q(2)] = pulls(
				pull(7, "brain-bot", "proposal/agt_1/x", "Brain/Cell"),
				pull(8, "david", "proposal/agt_1/y", "brain/cell"),     // not created by the adapter
				pull(9, "brain-bot", "feature", "brain/cell"),          // not a proposal branch
				pull(10, "brain-bot", "proposal/agt_1/z", "fork/cell"), // from a fork
			)
			u.routes[api+"/repos/brain/other/pulls"+q(1)] = pulls()
			got, err := list(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != n+1 {
				t.Fatalf("listed %d resources, want %d", len(got), n+1)
			}
			last := got[len(got)-1]
			if last.ResourceID != "brain:pr/tnt_1/brain/cell/7" || last.Amounts[BudgetOpen] != 1 || last.Owner != "" || last.ReservationID != "" {
				t.Fatalf("resource %+v", last)
			}
			for _, r := range got {
				if !resourceInTenant(r.ResourceID, "brain", "tnt_1") {
					t.Fatalf("SyncLogin would refuse %q", r.ResourceID)
				}
			}
			// A failing listing is never submitted.
			delete(u.routes, api+"/repos/brain/other/pulls"+q(1))
			u.status = 502
			if _, err := a.OpenProposals(context.Background()); err == nil {
				t.Fatal("partial listing returned without error")
			}
		})
	}
}

// End to end with the real SDK client: a merged proposal is missing from the
// snapshot, so SyncLogin frees its brain.proposals.open usage.
func TestReconcileSubmitsCompleteSnapshotThroughSDK(t *testing.T) {
	var paths []string
	var snapshot accessone.ReconcileInput
	ao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/quota/reconcile/begin":
			_, _ = io.WriteString(w, `{"error":null,"message":"Begun.","next":"List.","cursor":42,"tenant":"tnt_1","service_id":"svc_1"}`)
		case "/v1/quota/reconcile":
			_ = json.NewDecoder(r.Body).Decode(&snapshot)
			_, _ = io.WriteString(w, `{"error":null,"message":"Reconciled.","next":"Done.","corrected":true,"warning":null,"reconciled_at":"2026-12-09T12:00:00Z"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer ao.Close()
	c, err := accessone.NewClient(accessone.Config{BaseURL: ao.URL, Tenant: "tnt_1", Audience: "svc_1", Token: func(context.Context) (string, error) { return "machine", nil }})
	if err != nil {
		t.Fatal(err)
	}
	_, u, a := setupForge(t, &fakeAuthority{}, ForgeGitHub)
	u.routes["/user"] = `{"login":"brain-bot"}`
	u.routes["/repos/brain/cell/pulls?page=1&per_page=100&state=open"] = pulls(pull(3, "brain-bot", "proposal/agt_1/a", "brain/cell"))
	u.routes["/repos/brain/other/pulls?page=1&per_page=100&state=open"] = pulls()
	if _, err := c.Reconcile(context.Background(), "brn-snapshot-1", a.OpenProposals); err != nil {
		t.Fatal(err)
	}
	if strings.Join(paths, ",") != "/v1/quota/reconcile/begin,/v1/quota/reconcile" || snapshot.Cursor != 42 || snapshot.Tenant != "tnt_1" ||
		len(snapshot.Resources) != 1 || snapshot.Resources[0].ResourceID != "brain:pr/tnt_1/brain/cell/3" {
		t.Fatalf("paths %v snapshot %+v", paths, snapshot)
	}
}

// lister waits for Start's reconcile goroutine to hand over its listing.
func (f *fakeAuthority) lister(t *testing.T) func(context.Context) ([]accessone.ResourceSnapshot, error) {
	t.Helper()
	for i := 0; i < 200; i++ {
		f.mu.Lock()
		l := f.reconcile
		f.mu.Unlock()
		if l != nil {
			return l
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("reconcile loop not started")
	return nil
}

// A GitHub App installation token cannot call /user: the configured account
// login (<slug>[bot]) is used instead and /user is never asked.
func TestOpenProposalsUsesConfiguredUpstreamAccount(t *testing.T) {
	f := &fakeAuthority{}
	_, u, a := setupForge(t, f, ForgeGitHub)
	a.cfg.UpstreamAccount = "brain-app[bot]"
	q := "?" + url.Values{"state": {"open"}, "per_page": {"100"}, "page": {"1"}}.Encode()
	u.routes["/repos/brain/cell/pulls"+q] = pulls(
		pull(5, "Brain-App[bot]", "proposal/agt_1/a", "brain/cell"),
		pull(6, "david", "proposal/agt_1/b", "brain/cell"),
	)
	u.routes["/repos/brain/other/pulls"+q] = pulls()
	got, err := a.OpenProposals(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ResourceID != "brain:pr/tnt_1/brain/cell/5" {
		t.Fatalf("listed %+v", got)
	}
	for _, s := range u.seen {
		if strings.Contains(s, "/user") {
			t.Fatalf("asked /user: %v", u.seen)
		}
	}
}
