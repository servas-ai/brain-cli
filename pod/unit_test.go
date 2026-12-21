package pod

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func httptestServer(t *testing.T, s *Server) string {
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestCleanPathAndMap(t *testing.T) {
	good := map[string]Target{
		"projekte/a.md":                 {Rel: "projekte/a.md"},
		"workspaces/cell-a/x/README.md": {Cell: "cell-a", Rel: "x/README.md"},
		"workspaces/cell-a/.cell.yml":   {Cell: "cell-a", Rel: ".cell.yml"},
		"a/b.yml":                       {Rel: "a/b.yml"},
	}
	for p, want := range good {
		cp, err := CleanPath(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		got, err := MapPath(cp)
		if err != nil || got.Cell != want.Cell || got.Rel != want.Rel {
			t.Errorf("%s: %+v %v", p, got, err)
		}
	}
	bad := []string{"", "/a.md", "../a.md", "a/../b.md", "a\\b.md", "a/./b.md", "a/b.txt", "a/b", ".git/config.md", "x/.GIT/a.md",
		".github/a.yml", ".claude/a.md", ".codex/a.md", "_kinder.md", "a/_kinder.md", "_katalog/a.md", "_workspaces.md", "_perspektive.md", "a\x00.md", "a/"}
	for _, p := range bad {
		if _, err := CleanPath(p); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for _, p := range []string{"personal/a.md", "workspaces/a.md", "workspaces/c/", "workspaces/c/_kinder.md", "workspaces/c/AGENTS.md"} {
		cp, err := CleanPath(p)
		if err != nil {
			continue
		}
		if _, err := MapPath(cp); err == nil {
			t.Errorf("mapped %q", p)
		}
	}
	if tg, _ := MapPath("AGENTS.md"); !tg.NeedsProposal() {
		t.Error("AGENTS.md must need a proposal")
	}
	if tg, _ := MapPath("sub/AGENTS.md"); tg.NeedsProposal() {
		t.Error("only the root AGENTS.md")
	}
}

func TestScanSecrets(t *testing.T) {
	hits := []string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"x gh" + "p_" + strings.Repeat("a1B2", 9),
		"github_" + "pat_" + strings.Repeat("a1", 30),
		"AK" + "IA" + "ABCDEFGHIJKLMNOP",
		"xox" + "b-123456789012-abcdefghij",
		"sk-" + strings.Repeat("a1", 20),
		"postgres://admin:hunter2secret@db.example.com/x",
		"password: " + "Zk3pQ9vL2mXw8Rt5Yh",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
	}
	for _, h := range hits {
		if len(ScanSecrets(h)) == 0 {
			t.Errorf("not detected: %q", h)
		}
	}
	for _, ok := range []string{"token: see the vault entry", "Das Passwort steht im Vault.", "password: changeme-in-vault", "git commit abc123def456", "https://example.com/a/b"} {
		if r := ScanSecrets(ok); len(r) > 0 {
			t.Errorf("false positive %q: %v", ok, r)
		}
	}
	r := ScanSecrets("a\nb\n" + "gh" + "p_" + strings.Repeat("a1B2", 9))
	if len(r) != 1 || !strings.Contains(r[0], "line 3") || strings.Contains(r[0], "a1B2") {
		t.Errorf("finding format: %v", r)
	}
}

func TestTokenProviderCachesAndRefreshes(t *testing.T) {
	h := &fakeHub{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	dir := t.TempDir()
	cfg := Config{ID: "abc123", Secret: "podsecret", HubURL: srv.URL, CredCache: filepath.Join(dir, "c.json")}
	p := NewTokenProvider(cfg)
	for i := 0; i < 3; i++ {
		if _, err := p.Get(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if h.calls != 1 {
		t.Fatalf("hub calls %d, want 1", h.calls)
	}
	// a second process (the helper) uses the 0600 file
	p2 := NewTokenProvider(cfg)
	if _, err := p2.Get(context.Background()); err != nil || h.calls != 1 {
		t.Fatalf("file cache not used: %v calls %d", err, h.calls)
	}
	if st, _ := os.Stat(cfg.CredCache); st.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode %v", st.Mode())
	}
	// within 5 min of expiry: refetch
	p3 := NewTokenProvider(cfg)
	p3.Now = func() time.Time { return time.Now().Add(56 * time.Minute) }
	if _, err := p3.Get(context.Background()); err != nil || h.calls != 2 {
		t.Fatalf("no refresh near expiry: %v calls %d", err, h.calls)
	}
	// errors
	bad := NewTokenProvider(Config{ID: "abc123", Secret: "wrong", HubURL: srv.URL})
	if _, err := bad.Get(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("401 expected: %v", err)
	}
	unk := NewTokenProvider(Config{ID: "zzz", Secret: "podsecret", HubURL: srv.URL})
	if _, err := unk.Get(context.Background()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404 expected: %v", err)
	}
}

func TestGitCredentialHelper(t *testing.T) {
	h := &fakeHub{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	p := NewTokenProvider(Config{ID: "abc123", Secret: "podsecret", HubURL: srv.URL, CredCache: filepath.Join(t.TempDir(), "c.json")})
	var out bytes.Buffer
	err := GitCredential(context.Background(), p, "https://github.com", "get", strings.NewReader("protocol=https\nhost=github.com\npath=org/main.git\n\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out.String(), "username=x-access-token\n", "password=ghs_")
	// other host or plain http: nothing is printed
	for _, in := range []string{"protocol=https\nhost=evil.example\n\n", "protocol=http\nhost=github.com\n\n"} {
		out.Reset()
		if err := GitCredential(context.Background(), p, "https://github.com", "get", strings.NewReader(in), &out); err != nil || out.Len() != 0 {
			t.Fatalf("leaked to %q: %v %q", in, err, out.String())
		}
	}
	out.Reset()
	if err := GitCredential(context.Background(), p, "https://github.com", "store", strings.NewReader("password=x\n"), &out); err != nil || out.Len() != 0 {
		t.Fatal("store must be a no-op")
	}
	bad := NewTokenProvider(Config{ID: "abc123", Secret: "wrong", HubURL: srv.URL})
	if err := GitCredential(context.Background(), bad, "https://github.com", "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &out); err == nil {
		t.Fatal("hub 401 must fail the helper")
	}
}

func TestGitConfigNeverHoldsToken(t *testing.T) {
	e := newEnv(t)
	b, _ := os.ReadFile(filepath.Join(e.root, ".git", "config"))
	if strings.Contains(string(b), "ghs_") || strings.Contains(string(b), "x-access-token") || strings.Contains(string(b), "credential") {
		t.Fatalf("config: %s", b)
	}
	if !strings.HasPrefix(NewGit("/usr/local/bin/brain-pod", "/tmp/h").Prefix[len(NewGit("", "").Prefix)+1], "credential.helper=!'/usr/local/bin/brain-pod' git-credential") {
		t.Fatal("helper command")
	}
}

func TestConfigFromEnv(t *testing.T) {
	for k, v := range map[string]string{"BRAIN_ID": "i", "BRAIN_POD_SECRET": "s", "BRAIN_MAIN_REPO": "o/n", "BRAIN_REFRESH": "30s"} {
		t.Setenv(k, v)
	}
	c, err := ConfigFromEnv()
	if err != nil || c.Root != "/brain" || c.Refresh != 30*time.Second || c.SandboxSocket != "/run/brain/sandbox.sock" || c.Listen != ":8080" {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv("BRAIN_MAIN_REPO", "bad")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("bad repo accepted")
	}
}

func TestClassifyPush(t *testing.T) {
	mk := func(s string) error { return &GitError{Stderr: s} }
	if classifyPush(mk("! [rejected] main -> main (fetch first)")) != pushRetry ||
		classifyPush(mk("! [remote rejected] main -> main (failed to update ref)")) != pushRetry ||
		classifyPush(mk("! [remote rejected] main -> main (pre-receive hook declined)")) != pushProtected ||
		classifyPush(mk("remote: error: GH006: Protected branch update failed")) != pushProtected ||
		classifyPush(mk("fatal: unable to access: Could not resolve host")) != pushOther {
		t.Fatal("classification")
	}
}

func TestHelperBinaryTalksToHub(t *testing.T) {
	h := &fakeHub{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	bin := filepath.Join(t.TempDir(), "brain-pod")
	b := exec.Command("go", "build", "-o", bin, "./cmd/brain-pod")
	b.Dir = ".."
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(secret string) (string, error) {
		c := exec.Command(bin, "git-credential", "get")
		c.Env = append(os.Environ(), "BRAIN_ID=abc123", "BRAIN_POD_SECRET="+secret, "BRAIN_MAIN_REPO=org/main",
			"BRAIN_HUB_INTERNAL="+srv.URL, "BRAIN_CRED_CACHE="+filepath.Join(t.TempDir(), "c.json"))
		c.Stdin = strings.NewReader("protocol=https\nhost=github.com\n\n")
		out, err := c.CombinedOutput()
		return string(out), err
	}
	out, err := run("podsecret")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	mustContain(t, out, "username=x-access-token", "password=ghs_")
	if out, err := run("wrong"); err == nil {
		t.Fatalf("wrong secret accepted: %s", out)
	}
}

// /brain is an emptyDir owned by root while the pod runs as 65532; git must
// not refuse it as "dubious ownership" (seen on prod2 at the first connect).
func TestGitTrustsForeignOwnedRoot(t *testing.T) {
	g := NewGit("", t.TempDir())
	if !strings.Contains(strings.Join(g.Prefix, " "), "-c safe.directory=*") {
		t.Fatalf("prefix lacks safe.directory=*: %v", g.Prefix)
	}
	if os.Getuid() != 0 {
		t.Skip("ownership check needs root to create a foreign-owned dir")
	}
	dir, err := os.MkdirTemp("", "safedir")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { // t.TempDir parents are 0700
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	// Owned by root, run git as 65532 like the pod.
	cmd := exec.Command("setpriv", "--reuid=65532", "--regid=65532", "--clear-groups",
		"git", "-c", "safe.directory=*", "-C", dir, "rev-parse", "--git-dir")
	cmd.Env = append(os.Environ(), "HOME=/tmp", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git as 65532 in root-owned repo: %v %s", err, out)
	}
	bad := exec.Command("setpriv", "--reuid=65532", "--regid=65532", "--clear-groups",
		"git", "-C", dir, "rev-parse", "--git-dir")
	bad.Env = cmd.Env
	if out, err := bad.CombinedOutput(); err == nil || !strings.Contains(string(out), "dubious ownership") {
		t.Fatalf("control: expected dubious ownership without safe.directory, got %v %s", err, out)
	}
}
