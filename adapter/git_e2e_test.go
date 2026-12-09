package adapter

import (
	"context"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A real git client clones and pushes through the adapter to git http-backend
// (Forgejo-shaped paths). Only refs/heads/proposal/<caller>/... reach the repo.
func TestRealGitThroughAdapter(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+root, "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@x", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@x")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	bare := filepath.Join(root, "srv", "brain", "cell.git")
	if out, err := run(root, "init", "-q", "--bare", "-b", "main", bare); err != nil {
		t.Fatal(out)
	}
	if out, err := run(bare, "config", "http.receivepack", "true"); err != nil {
		t.Fatal(out)
	}
	seed := filepath.Join(root, "seed")
	for _, args := range [][]string{{"init", "-q", "-b", "main", seed}, {"-C", seed, "commit", "-q", "--allow-empty", "-m", "seed"}, {"-C", seed, "push", "-q", bare, "main"}} {
		if out, err := run(root, args...); err != nil {
			t.Fatal(out)
		}
	}
	backend := &cgi.Handler{Path: gitBin, Args: []string{"http-backend"}, Env: []string{"GIT_PROJECT_ROOT=" + filepath.Join(root, "srv"), "GIT_HTTP_EXPORT_ALL=1"}}
	up := httptest.NewServer(backend)
	defer up.Close()
	upURL, _ := url.Parse(up.URL)
	f := &fakeAuthority{}
	a, err := Start(context.Background(), config(f, upURL, ForgeForgejo))
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(a)
	defer front.Close()
	remote := strings.Replace(front.URL, "http://", "http://oidc:agent-token@", 1) + "/brain/cell.git"

	work := filepath.Join(root, "work")
	if out, err := run(root, "clone", "-q", remote, work); err != nil {
		t.Fatalf("clone through adapter: %s", out)
	}
	if out, err := run(work, "commit", "-q", "--allow-empty", "-m", "change"); err != nil {
		t.Fatal(out)
	}
	if out, err := run(work, "push", "-q", "origin", "HEAD:refs/heads/proposal/agt_1/change"); err != nil {
		t.Fatalf("own proposal push refused: %s", out)
	}
	for _, ref := range []string{"main", "proposal/agt_2/change", "proposal/shared"} {
		if out, err := run(work, "push", "-q", "-f", "origin", "HEAD:refs/heads/"+ref); err == nil {
			t.Fatalf("push to %s accepted: %s", ref, out)
		}
	}
	out, err := run(bare, "for-each-ref", "--format=%(refname)")
	if err != nil || strings.TrimSpace(out) != "refs/heads/main\nrefs/heads/proposal/agt_1/change" {
		t.Fatalf("refs on the server: %q", out)
	}
	var reads, writes int
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.checks {
		if strings.Contains(string(c.Operation), CapRepoWrite) {
			writes++
		} else {
			reads++
		}
	}
	if reads == 0 || writes == 0 {
		t.Fatalf("checks: %d reads, %d writes", reads, writes)
	}
}
