package pod

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, x := range subs {
		if !strings.Contains(s, x) {
			t.Fatalf("expected %q in:\n%s", x, s)
		}
	}
}

func TestStartupClonesMainAndCellsAndGenerates(t *testing.T) {
	e := newEnv(t)
	if !e.mgr.Ready() {
		t.Fatal("not ready")
	}
	for _, p := range []string{"AGENTS.md", "_workspaces.md", "_katalog/README.md", "projekte/_kinder.md", "workspaces/cell-a/README.md", "workspaces/cell-a/.cell.yml"} {
		if _, err := os.Stat(filepath.Join(e.root, p)); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	// same as brain clone-cell: AGENTS.md of a cell is not checked out; "other" (no topic) is not cloned
	if _, err := os.Stat(filepath.Join(e.root, "workspaces/cell-a/AGENTS.md")); err == nil {
		t.Error("cell AGENTS.md must be excluded by sparse checkout")
	}
	if _, err := os.Stat(filepath.Join(e.root, "workspaces/other")); err == nil {
		t.Error("repo without topic cloned")
	}
	cs := e.client("tester")
	out, isErr := call(t, cs, "run", map[string]any{"command": "cat _workspaces.md"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, "cell-a", "Cell A")
	st, _ := call(t, cs, "status", map[string]any{})
	mustContain(t, st, `"ready": true`, "org/main", "org/cell-a", "workspaces/cell-a")
}

func TestAcceptanceFlow(t *testing.T) {
	e := newEnv(t)
	cs := e.client("claude-code")

	// run finds a known note
	out, isErr := call(t, cs, "run", map[string]any{"command": "rg -n " + knownNote})
	if isErr || !strings.Contains(out, "projekte/alpha/README.md") {
		t.Fatalf("run did not find the known note: %v %q", isErr, out)
	}

	// write lands on origin main and run finds it at once
	out, isErr = call(t, cs, "write", map[string]any{
		"files":   []map[string]any{{"path": "projekte/beta/README.md", "content": note("projekte.beta", "Beta project") + "\nOkapi-written-by-agent\n"}},
		"message": "Add beta project",
	})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, `"status": "merged"`)
	if c, ok := e.show(e.mainBare, "projekte/beta/README.md"); !ok || !strings.Contains(c, "Okapi-written-by-agent") {
		t.Fatalf("not on origin main: %v", ok)
	}
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Okapi-written-by-agent"})
	mustContain(t, out, "projekte/beta/README.md")
	out, _ = call(t, cs, "run", map[string]any{"command": "cat projekte/_kinder.md"})
	mustContain(t, out, "beta") // generated files were regenerated
	// commit identity and trailer
	msg := sh(t, e.mainBare, "log", "-1", "--format=%an <%ae>%n%B", "main")
	mustContain(t, msg, "claude-code via Brain", "Add beta project", "Brain-Caller: usr_test")

	// an outside push appears after the refresh, not before
	e.outsidePush(e.mainBare, "projekte/gamma.md", "Outside-note-quokka\n")
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Outside-note-quokka || true"})
	if strings.Contains(out, "gamma") {
		t.Fatal("outside push visible before refresh")
	}
	e.mgr.Refresh(context.Background())
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Outside-note-quokka"})
	mustContain(t, out, "projekte/gamma.md")

	// an outside push to a cell too, and a new cell appearing
	e.outsidePush(e.cellBare, "intern/y.md", "Cell-outside-lemur\n")
	seedBare(t, filepath.Join(e.base, "org", "cell-b.git"), map[string]string{".cell.yml": "titel: Cell B\nstatus: aktiv\nkeys: [CELL-B]\n", "README.md": frontmatter("cell-b", "Cell B")})
	e.api.mu.Lock()
	e.api.repos = append(e.api.repos, map[string]any{"name": "cell-b", "full_name": "org/cell-b", "topics": []string{"brain-cell", "x"}})
	e.api.mu.Unlock()
	e.mgr.Refresh(context.Background())
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Cell-outside-lemur; cat _workspaces.md"})
	mustContain(t, out, "workspaces/cell-a/intern/y.md", "cell-b")
}

func TestParallelWritesBothLand(t *testing.T) {
	e := newEnv(t)
	const n = 5
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cs := e.client(fmt.Sprintf("agent-%d", i))
			out, isErr := call(t, cs, "write", map[string]any{
				"files":   []map[string]any{{"path": fmt.Sprintf("projekte/p%d/README.md", i), "content": note(fmt.Sprintf("projekte.p%d", i), "Parallel")}},
				"message": fmt.Sprintf("parallel %d", i),
			})
			if isErr || !strings.Contains(out, `"status": "merged"`) {
				errs <- fmt.Sprintf("write %d: %v %s", i, isErr, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for m := range errs {
		t.Error(m)
	}
	for i := 0; i < n; i++ {
		if _, ok := e.show(e.mainBare, fmt.Sprintf("projekte/p%d/README.md", i)); !ok {
			t.Errorf("write %d missing on origin main", i)
		}
	}
	cs := e.client("x")
	out, _ := call(t, cs, "run", map[string]any{"command": "ls projekte | tr '\\n' ' '"})
	for i := 0; i < n; i++ {
		mustContain(t, out, fmt.Sprintf("p%d", i))
	}
}

func TestRebaseRetryAndConflict(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	// someone pushes another file between our fetch and push: rebase retry, both land
	fired := false
	e.wr.beforePush = func(attempt int) {
		if attempt == 1 && !fired {
			fired = true
			e.outsidePush(e.mainBare, "projekte/other.md", "other\n")
		}
	}
	out, isErr := call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "projekte/mine.md", "content": "mine\n"}}, "message": "mine"})
	if isErr || !strings.Contains(out, "merged") {
		t.Fatalf("%v %s", isErr, out)
	}
	for _, p := range []string{"projekte/mine.md", "projekte/other.md"} {
		if _, ok := e.show(e.mainBare, p); !ok {
			t.Errorf("%s missing", p)
		}
	}
	// someone changes the same path: conflict naming it, nothing written
	fired = false
	e.wr.beforePush = func(attempt int) {
		if attempt == 1 && !fired {
			fired = true
			e.outsidePush(e.mainBare, "projekte/alpha/decisions.md", "# Decisions\nUse Rust.\n")
		}
	}
	out, isErr = call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "projekte/alpha/decisions.md", "content": "# Decisions\nUse Zig.\n"}}, "message": "decide"})
	if !isErr {
		t.Fatalf("expected conflict: %s", out)
	}
	mustContain(t, out, "conflict", "projekte/alpha/decisions.md")
	if c, _ := e.show(e.mainBare, "projekte/alpha/decisions.md"); !strings.Contains(c, "Rust") {
		t.Fatalf("outside change lost: %s", c)
	}
}

func TestSecretRejected(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	secret := "gh" + "p_" + strings.Repeat("A1b2", 9)
	out, isErr := call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "projekte/s.md", "content": "token is " + secret + "\n"}}, "message": "oops"})
	if !isErr {
		t.Fatalf("secret accepted: %s", out)
	}
	mustContain(t, out, "secret", "projekte/s.md")
	if strings.Contains(out, secret) {
		t.Fatal("the answer repeats the secret")
	}
	if _, ok := e.show(e.mainBare, "projekte/s.md"); ok {
		t.Fatal("secret note landed")
	}
}

func TestProtectedMainBecomesProposal(t *testing.T) {
	e := newEnv(t)
	hook := filepath.Join(e.mainBare, "hooks", "pre-receive")
	script := "#!/bin/sh\nwhile read old new ref; do\n  if [ \"$ref\" = refs/heads/main ]; then echo 'protected branch: pull request required' >&2; exit 1; fi\ndone\nexit 0\n"
	if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cs := e.client("Claude Code")
	out, isErr := call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "projekte/prop.md", "content": "Proposal-body\n"}}, "message": "Add a proposal note"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, `"status": "proposal"`, "proposal/claude-code/add-a-proposal-note-", "https://github.example/pr/1", "human")
	if _, ok := e.show(e.mainBare, "projekte/prop.md"); ok {
		t.Fatal("landed on protected main")
	}
	br := sh(t, e.mainBare, "branch", "--list", "proposal/*")
	mustContain(t, br, "proposal/claude-code/add-a-proposal-note-")
	e.api.mu.Lock()
	defer e.api.mu.Unlock()
	if len(e.api.prs) != 1 || e.api.prs[0]["base"] != "main" || e.api.prs[0]["path"] != "/repos/org/main/pulls" {
		t.Fatalf("PR call: %v", e.api.prs)
	}
	// not merged → the working copy does not have it
	if _, err := os.Stat(filepath.Join(e.root, "projekte/prop.md")); err == nil {
		t.Fatal("proposal appeared in the working copy")
	}
}

func TestAgentsMdGoesToProposal(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	out, isErr := call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "AGENTS.md", "content": "# New rules\n"}}, "message": "Change rules"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, `"status": "proposal"`, "pr/1", "NOT merged")
	if c, _ := e.show(e.mainBare, "AGENTS.md"); strings.Contains(c, "New rules") {
		t.Fatal("AGENTS.md changed on main")
	}
}

func TestWriteIntoCell(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	out, isErr := call(t, cs, "write", map[string]any{"files": []map[string]any{{"path": "workspaces/cell-a/intern/new.md", "content": "Cell-write-ibex\n"}}, "message": "cell note"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, "org/cell-a")
	if c, ok := e.show(e.cellBare, "intern/new.md"); !ok || !strings.Contains(c, "ibex") {
		t.Fatal("not in the cell repo")
	}
	if _, ok := e.show(e.mainBare, "workspaces/cell-a/intern/new.md"); ok {
		t.Fatal("cell file landed in main")
	}
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Cell-write-ibex"})
	mustContain(t, out, "workspaces/cell-a/intern/new.md")
	// the pre-existing AGENTS.md of the cell repo survived the temp-tree commit
	if _, ok := e.show(e.cellBare, "AGENTS.md"); !ok {
		t.Fatal("excluded files must stay in the repo")
	}
}

func TestWriteRejections(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	os.Symlink("../../README.md", filepath.Join(e.root, "projekte", "link.md")) // in the working copy only
	big := strings.Repeat("x", MaxFileBytes+1)
	var many []map[string]any
	for i := 0; i < MaxFiles+1; i++ {
		many = append(many, map[string]any{"path": fmt.Sprintf("projekte/m%d.md", i), "content": "x"})
	}
	var del []string
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		del = append(del, "personal-notes/old/"+n+".md")
	}
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"absolute", map[string]any{"files": f("/etc/x.md", "x"), "message": "m"}, "relative"},
		{"dotdot", map[string]any{"files": f("projekte/../../x.md", "x"), "message": "m"}, ".."},
		{"unclean", map[string]any{"files": f("projekte//x.md", "x"), "message": "m"}, "clean"},
		{"extension", map[string]any{"files": f("projekte/x.sh", "x"), "message": "m"}, ".md and .yml"},
		{"git dir", map[string]any{"files": f(".git/x.md", "x"), "message": "m"}, "not writable"},
		{"github dir", map[string]any{"files": f("a/.github/x.yml", "x"), "message": "m"}, "not writable"},
		{"claude dir", map[string]any{"files": f(".claude/x.md", "x"), "message": "m"}, "not writable"},
		{"generated kinder", map[string]any{"files": f("projekte/_kinder.md", "x"), "message": "m"}, "generated"},
		{"generated katalog", map[string]any{"files": f("_katalog/x.md", "x"), "message": "m"}, "generated"},
		{"generated workspaces", map[string]any{"files": f("_workspaces.md", "x"), "message": "m"}, "generated"},
		{"generated perspektive", map[string]any{"files": f("_perspektive.md", "x"), "message": "m"}, "generated"},
		{"personal", map[string]any{"files": f("personal/x.md", "x"), "message": "m"}, "personal"},
		{"unknown cell", map[string]any{"files": f("workspaces/nope/x.md", "x"), "message": "m"}, "unknown cell"},
		{"cell agents", map[string]any{"files": f("workspaces/cell-a/AGENTS.md", "x"), "message": "m"}, "not allowed in cells"},
		{"two repos", map[string]any{"files": []map[string]any{{"path": "projekte/x.md", "content": "x"}, {"path": "workspaces/cell-a/y.md", "content": "y"}}, "message": "m"}, "one repo"},
		{"symlink", map[string]any{"files": f("projekte/link.md", "x"), "message": "m"}, ""}, // symlink is not in git: plain create, must not follow
		{"no message", map[string]any{"files": f("projekte/x.md", "x")}, "message"},
		{"nothing", map[string]any{"message": "m"}, "nothing to do"},
		{"too big", map[string]any{"files": f("projekte/big.md", big), "message": "m"}, "1 MiB"},
		{"too many", map[string]any{"files": many, "message": "m"}, "too many"},
		{"duplicate", map[string]any{"files": []map[string]any{{"path": "projekte/d.md", "content": "1"}, {"path": "projekte/d.md", "content": "2"}}, "message": "m"}, "twice"},
		{"confirm delete", map[string]any{"delete": del, "message": "m"}, "confirm_delete"},
		{"no frontmatter", map[string]any{"files": f("projekte/zeta/README.md", "# no frontmatter\n"), "message": "m"}, "brain check"},
		{"missing field", map[string]any{"files": f("projekte/zeta/README.md", "---\nid: z\n---\n# z\n"), "message": "m"}, "required field owner"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, isErr := call(t, cs, "write", c.args)
			if c.name == "symlink" {
				// pod working copy symlinks are irrelevant: the write is based on origin
				if isErr {
					t.Fatalf("unexpected: %s", out)
				}
				return
			}
			if !isErr {
				t.Fatalf("accepted: %s", out)
			}
			mustContain(t, out, c.want)
		})
	}
	// nothing from the rejected calls reached origin
	if _, ok := e.show(e.mainBare, "projekte/zeta/README.md"); ok {
		t.Fatal("rejected file landed")
	}
	// but 6 deletions work with confirm_delete
	out, isErr := call(t, cs, "write", map[string]any{"delete": del, "message": "cleanup", "confirm_delete": true})
	if isErr || !strings.Contains(out, "merged") {
		t.Fatalf("%v %s", isErr, out)
	}
	if _, ok := e.show(e.mainBare, "personal-notes/old/a.md"); ok {
		t.Fatal("not deleted")
	}
	// symlink in the repo itself is refused
	w := t.TempDir()
	sh(t, w, "clone", e.mainBare, ".")
	os.Symlink("README.md", filepath.Join(w, "projekte", "sym.md"))
	sh(t, w, "add", "-A")
	sh(t, w, "commit", "-m", "symlink")
	sh(t, w, "push", "origin", "main")
	e.mgr.Refresh(context.Background())
	out, isErr = call(t, cs, "write", map[string]any{"files": f("projekte/sym.md", "x"), "message": "m"})
	if !isErr {
		t.Fatalf("wrote through a symlink: %s", out)
	}
	mustContain(t, out, "symlink")
}

func f(path, content string) []map[string]any {
	return []map[string]any{{"path": path, "content": content}}
}

func TestPreExistingViolationDoesNotBlock(t *testing.T) {
	e := newEnv(t)
	e.outsidePush(e.mainBare, "projekte/broken/README.md", "# no frontmatter, pushed by hand\n")
	e.mgr.Refresh(context.Background())
	cs := e.client("a")
	out, isErr := call(t, cs, "write", map[string]any{"files": f("projekte/fine.md", "ok\n"), "message": "fine"})
	if isErr {
		t.Fatalf("old violation blocked an unrelated write: %s", out)
	}
}

func TestUnchangedWrite(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	c, _ := e.show(e.mainBare, "projekte/alpha/decisions.md")
	out, isErr := call(t, cs, "write", map[string]any{"files": f("projekte/alpha/decisions.md", c), "message": "same"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, "unchanged")
}

func TestPodSecretRequired(t *testing.T) {
	e := newEnv(t)
	for _, auth := range []string{"", "Bearer wrong", "Bearer podsecre", "podsecret"} {
		req, _ := http.NewRequest("POST", e.mcpSrv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("auth %q: status %d", auth, res.StatusCode)
		}
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		res, _ := http.Get(e.mcpSrv.URL + p)
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestReadyzWaitsForInit(t *testing.T) {
	e := newEnv(t)
	m := NewManager(e.cfg, e.mgr.Git, e.disc, e.mgr.Tokens)
	s := &Server{Cfg: e.cfg, Manager: m, Writer: e.wr, Sandbox: e.srv.Sandbox}
	ts := httptestServer(t, s)
	res, _ := http.Get(ts + "/readyz")
	res.Body.Close()
	if res.StatusCode != 503 {
		t.Fatalf("readyz before init: %d", res.StatusCode)
	}
	if err := m.Init(context.Background()); err != nil { // second pod on the existing volume: no re-clone
		t.Fatal(err)
	}
	res, _ = http.Get(ts + "/readyz")
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("readyz after init: %d", res.StatusCode)
	}
}

func TestRunReportsSandboxFailure(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	out, isErr := call(t, cs, "run", map[string]any{"command": "echo hi; echo err >&2; exit 3"})
	if isErr {
		t.Fatal(out)
	}
	mustContain(t, out, "hi", "[stderr]", "err", "[exit code 3]")
	os.Remove(e.cfg.SandboxSocket)
	out, isErr = call(t, cs, "run", map[string]any{"command": "ls"})
	if !isErr {
		t.Fatalf("expected error: %s", out)
	}
}

func TestPlainRgFindsCellsAndGeneratedFiles(t *testing.T) {
	e := newEnv(t)
	cs := e.client("a")
	os.MkdirAll(filepath.Join(e.root, "personal"), 0o755)
	os.WriteFile(filepath.Join(e.root, "personal", "p.md"), []byte("rg-personal-marker\n"), 0o644)
	e.outsidePush(e.cellBare, "intern/lynx.md", "Cell-note-lynxword\n")
	e.mgr.Refresh(context.Background())
	out, isErr := call(t, cs, "run", map[string]any{"command": "rg -n Cell-note-lynxword ."})
	if isErr || !strings.Contains(out, "workspaces/cell-a/intern/lynx.md") {
		t.Fatalf("cell note not found: %s", out)
	}
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -n CELL-A ."})
	mustContain(t, out, "_katalog/", "_workspaces.md")
	out, _ = call(t, cs, "run", map[string]any{"command": "rg -l Alpha . ; rg -n 'projekte.alpha' ."})
	mustContain(t, out, "_kinder.md", "_katalog/")
	if out, _ := call(t, cs, "run", map[string]any{"command": "rg -l rg-personal-marker . ; rg -l 'ref:' . || true"}); strings.Contains(out, "personal") {
		t.Fatalf("personal/ must stay out of the pod search: %s", out)
	}
	// never in git status, never committed
	if st := sh(t, e.root, "status", "--porcelain", "--ignored=no"); strings.Contains(st, ".rgignore") {
		t.Fatalf("status: %s", st)
	}
	if _, ok := e.show(e.mainBare, ".rgignore"); ok {
		t.Fatal(".rgignore committed")
	}
	// rewritten after a refresh
	os.Remove(filepath.Join(e.root, ".rgignore"))
	e.mgr.Refresh(context.Background())
	if _, err := os.Stat(filepath.Join(e.root, ".rgignore")); err != nil {
		t.Fatal("not regenerated")
	}
}
