package pod

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var brainBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "brain-pod-test-")
	if err != nil {
		panic(err)
	}
	brainBin = filepath.Join(dir, "brain")
	cmd := exec.Command("go", "build", "-o", brainBin, ".")
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building brain: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func sh(t testing.TB, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func frontmatter(id, summary string) string {
	return "---\nid: " + id + "\nowner: david\nscope: public\nstatus: aktuell\nsummary: " + summary +
		"\nevidence: [test]\nreview_by: 2027-12-31\nkeys: [" + id + "]\n---\n# " + id + "\n"
}

// seedBare creates a bare repo with an initial commit on main.
func seedBare(t testing.TB, bare string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(bare, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, bare, "init", "--bare", "-b", "main")
	work := t.TempDir()
	sh(t, work, "init", "-b", "main")
	for p, c := range files {
		fp := filepath.Join(work, p)
		os.MkdirAll(filepath.Dir(fp), 0o755)
		if err := os.WriteFile(fp, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sh(t, work, "add", "-A")
	sh(t, work, "commit", "-m", "seed")
	sh(t, work, "push", bare, "main")
}

type fakeAPI struct {
	mu    sync.Mutex
	prs   []map[string]any
	repos []map[string]any
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ghs_") {
		http.Error(w, "no", 401)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/installation/repositories":
		json.NewEncoder(w).Encode(map[string]any{"total_count": len(f.repos), "repositories": f.repos})
	case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/pulls"):
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		b["path"] = r.URL.Path
		f.prs = append(f.prs, b)
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"html_url": fmt.Sprintf("https://github.example/pr/%d", len(f.prs))})
	default:
		http.NotFound(w, r)
	}
}

type fakeHub struct {
	mu    sync.Mutex
	calls int
	ttl   time.Duration
}

func (f *fakeHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if r.URL.Path != "/internal/github-token" || r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer podsecret" {
		http.Error(w, "no", 401)
		return
	}
	if r.Header.Get("X-Brain-Id") != "abc123" {
		http.Error(w, "no", 404)
		return
	}
	ttl := f.ttl
	if ttl == 0 {
		ttl = time.Hour
	}
	json.NewEncoder(w).Encode(Token{Token: "ghs_" + strings.Repeat("a", 36), ExpiresAt: time.Now().Add(ttl), Repositories: []string{"org/main"}})
}

// fakeSandbox serves Interface 3 and really executes the command in root.
func fakeSandbox(t testing.TB, sock, root string) {
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var req SandboxRequest
				if json.NewDecoder(bufio.NewReader(c)).Decode(&req) != nil {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutMS)*time.Millisecond)
				defer cancel()
				cmd := exec.CommandContext(ctx, "/bin/sh", "-c", req.Command)
				cmd.Dir = root
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "HOME=/tmp"}
				var so, se strings.Builder
				cmd.Stdout, cmd.Stderr = &so, &se
				start := time.Now()
				err := cmd.Run()
				res := SandboxResult{Stdout: so.String(), Stderr: se.String(), DurationMS: time.Since(start).Milliseconds()}
				if ee, ok := err.(*exec.ExitError); ok {
					res.ExitCode = ee.ExitCode()
				}
				if len(res.Stdout) > req.MaxOutput {
					res.Stdout, res.Truncated = res.Stdout[:req.MaxOutput], true
				}
				json.NewEncoder(c).Encode(res)
			}()
		}
	}()
}

type testEnv struct {
	t        testing.TB
	base     string // file:// base: <base>/org/<name>.git
	mainBare string
	cellBare string
	root     string
	cfg      Config
	api      *fakeAPI
	apiSrv   *httptest.Server
	hub      *fakeHub
	hubSrv   *httptest.Server
	mgr      *Manager
	wr       *Writer
	srv      *Server
	mcpSrv   *httptest.Server
	disc     *GitHubDiscoverer
}

const knownNote = "zebrafinch-known-note"

func newEnv(t testing.TB) *testEnv {
	t.Helper()
	tmp, err := os.MkdirTemp("", "bp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	e := &testEnv{t: t, base: filepath.Join(tmp, "remote")}
	e.mainBare = filepath.Join(e.base, "org", "main.git")
	e.cellBare = filepath.Join(e.base, "org", "cell-a.git")
	seedBare(t, e.mainBare, map[string]string{
		".gitignore":                   "/workspaces/*/\n/personal/\n_perspektive.md\n_workspaces.md\n_katalog/\n_kinder.md\n",
		"AGENTS.md":                    "# Brain rules\nStart here.\n",
		"README.md":                    frontmatter("root", "Root of the test brain"),
		"projekte/README.md":           frontmatter("projekte", "Projects"),
		"projekte/alpha/README.md":     frontmatter("projekte.alpha", "Alpha project") + "\nThe " + knownNote + " lives here.\n",
		"projekte/alpha/decisions.md":  "# Decisions\nUse Go.\n",
		"personal-notes/README.md":     frontmatter("pn", "Personal notes of the main repo"),
		"personal-notes/old/a.md":      "a\n",
		"personal-notes/old/b.md":      "b\n",
		"personal-notes/old/c.md":      "c\n",
		"personal-notes/old/d.md":      "d\n",
		"personal-notes/old/e.md":      "e\n",
		"personal-notes/old/f.md":      "f\n",
		"personal-notes/old/g.md":      "g\n",
		"personal-notes/old/README.md": frontmatter("pn.old", "Old"),
	})
	seedBare(t, e.cellBare, map[string]string{
		".cell.yml":   "titel: Cell A\nart: kunde\nphase: aktiv\nstatus: aktiv\nsatz: Cell A summary\nkeys: [CELL-A]\n",
		"README.md":   frontmatter("cell-a", "Cell A"),
		"intern/x.md": "cell note\n",
		"AGENTS.md":   "# must not appear in the clone\n",
	})
	e.api = &fakeAPI{repos: []map[string]any{
		{"name": "main", "full_name": "org/main", "topics": []string{}},
		{"name": "cell-a", "full_name": "org/cell-a", "topics": []string{"brain-cell"}},
		{"name": "other", "full_name": "org/other", "topics": []string{"x"}},
	}}
	e.apiSrv = httptest.NewServer(e.api)
	t.Cleanup(e.apiSrv.Close)
	e.hub = &fakeHub{}
	e.hubSrv = httptest.NewServer(e.hub)
	t.Cleanup(e.hubSrv.Close)

	e.root = filepath.Join(tmp, "brain")
	sock := filepath.Join(tmp, "s.sock")
	e.cfg = Config{ID: "abc123", Secret: "podsecret", HubURL: e.hubSrv.URL, MainRepo: "org/main", Login: "dev",
		Root: e.root, SandboxSocket: sock, Refresh: time.Minute, GitBase: "file://" + e.base, APIBase: e.apiSrv.URL,
		BrainBin: brainBin, CredCache: filepath.Join(tmp, "cred.json"), WorkDir: tmp}
	fakeSandbox(t, sock, e.root)
	tok := NewTokenProvider(e.cfg)
	g := NewGit("", filepath.Join(tmp, "home"))
	e.disc = &GitHubDiscoverer{APIBase: e.cfg.APIBase, Tokens: tok, HTTP: http.DefaultClient}
	e.mgr = NewManager(e.cfg, g, e.disc, tok)
	e.wr = NewWriter(e.mgr, tok)
	e.srv = &Server{Cfg: e.cfg, Manager: e.mgr, Writer: e.wr, Sandbox: Sandbox{Socket: sock}}
	e.mcpSrv = httptest.NewServer(e.srv.Handler())
	t.Cleanup(e.mcpSrv.Close)
	if err := e.mgr.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

type hdrTransport struct{ h http.Header }

func (h hdrTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h.h {
		r.Header[k] = v
	}
	return http.DefaultTransport.RoundTrip(r)
}

// client connects like the hub does: pod secret plus caller headers.
func (e *testEnv) client(agent string) *mcp.ClientSession {
	e.t.Helper()
	h := http.Header{}
	h.Set("Authorization", "Bearer podsecret")
	h.Set("X-Brain-Sub", "usr_test")
	h.Set("X-Brain-Tenant", "tnt_test")
	h.Set("X-Brain-Agent", agent)
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.mcpSrv.URL + "/mcp", HTTPClient: &http.Client{Transport: hdrTransport{h}}}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t testing.TB, cs *mcp.ClientSession, tool string, args any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

func (e *testEnv) show(bare, path string) (string, bool) {
	c := exec.Command("git", "--git-dir", bare, "show", "main:"+path)
	out, err := c.Output()
	return string(out), err == nil
}

func (e *testEnv) outsidePush(bare, path, content string) {
	e.t.Helper()
	w := e.t.TempDir()
	sh(e.t, w, "clone", bare, ".")
	os.MkdirAll(filepath.Dir(filepath.Join(w, path)), 0o755)
	os.WriteFile(filepath.Join(w, path), []byte(content), 0o644)
	sh(e.t, w, "add", "-A")
	sh(e.t, w, "commit", "-m", "outside")
	sh(e.t, w, "push", "origin", "main")
}

func note(id, summary string) string { return frontmatter(id, summary) }
