package pod

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Caller is who the hub says is calling (Interface 1 headers).
type Caller struct{ Sub, Tenant, Client, Agent string }

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string, max int) string {
	s = strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > max {
		s = strings.Trim(s[:max], "-")
	}
	return s
}

// AgentLabel is the short agent label, default "agent".
func (c Caller) AgentLabel() string {
	if l := strings.TrimSpace(c.Agent); l != "" && utf8.ValidString(l) {
		if len(l) > 60 {
			l = l[:60]
		}
		return strings.Map(func(r rune) rune {
			if r < 32 || r == '<' || r == '>' {
				return -1
			}
			return r
		}, l)
	}
	return "agent"
}

func (c Caller) agentSlug() string {
	if s := slugify(c.AgentLabel(), 32); s != "" {
		return s
	}
	return "agent"
}

type WriteFile struct {
	Path    string `json:"path" jsonschema:"path relative to the Brain root, .md or .yml"`
	Content string `json:"content" jsonschema:"complete new file content"`
}

type WriteInput struct {
	Files         []WriteFile `json:"files,omitempty" jsonschema:"files to create or overwrite (max 50, 1 MiB each, 5 MiB total)"`
	Delete        []string    `json:"delete,omitempty" jsonschema:"paths to delete; more than 5 need confirm_delete"`
	Message       string      `json:"message" jsonschema:"commit message: what changed and why"`
	ConfirmDelete bool        `json:"confirm_delete,omitempty" jsonschema:"must be true when deleting more than 5 files"`
}

type WriteResult struct {
	Status      string   `json:"status" jsonschema:"merged, proposal or unchanged"`
	Repo        string   `json:"repo"`
	Commit      string   `json:"commit,omitempty"`
	Branch      string   `json:"branch,omitempty"`
	PullRequest string   `json:"pull_request,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Message     string   `json:"message"`
}

type Writer struct {
	M      *Manager
	HTTP   *http.Client
	Tokens *TokenProvider
	Sleep  func(time.Duration)

	beforePush func(attempt int) // test hook
}

func NewWriter(m *Manager, tok *TokenProvider) *Writer {
	return &Writer{M: m, Tokens: tok, HTTP: &http.Client{Timeout: 30 * time.Second}, Sleep: time.Sleep}
}

const maxAttempts = 5

type change struct {
	rel     string
	full    string
	content []byte // nil for delete
	del     bool
}

func (w *Writer) Write(ctx context.Context, c Caller, in WriteInput) (*WriteResult, error) {
	msg := strings.TrimSpace(in.Message)
	if msg == "" {
		return nil, uerr("message is required (what changed and why)")
	}
	if len(msg) > maxMessageBytes || !utf8.ValidString(msg) || strings.ContainsRune(msg, 0) {
		return nil, uerr("message is too long or not valid text (max %d bytes)", maxMessageBytes)
	}
	if len(in.Files)+len(in.Delete) == 0 {
		return nil, uerr("nothing to do: give files and/or delete")
	}
	if len(in.Files) > MaxFiles || len(in.Delete) > MaxFiles {
		return nil, uerr("too many files: at most %d files and %d deletions per call", MaxFiles, MaxFiles)
	}
	if len(in.Delete) > MaxDeleteNoAsk && !in.ConfirmDelete {
		return nil, uerr("%d deletions: more than %d need confirm_delete=true. Check the list and repeat the call with confirm_delete.", len(in.Delete), MaxDeleteNoAsk)
	}
	var changes []change
	seen := map[string]bool{}
	cell, first := "", true
	total := 0
	add := func(p string, content []byte, del bool) error {
		cp, err := CleanPath(p)
		if err != nil {
			return err
		}
		t, err := MapPath(cp)
		if err != nil {
			return err
		}
		if seen[cp] {
			return uerr("path %q appears twice in this call", cp)
		}
		seen[cp] = true
		if first {
			cell, first = t.Cell, false
		} else if t.Cell != cell {
			return uerr("one call changes one repo only: %q belongs to %s, the others to %s. Split the call.", cp, repoLabel(t.Cell), repoLabel(cell))
		}
		changes = append(changes, change{rel: t.Rel, full: cp, content: content, del: del})
		return nil
	}
	proposal := false
	for _, f := range in.Files {
		b := []byte(f.Content)
		if len(b) > MaxFileBytes {
			return nil, uerr("file %q is %d bytes: the limit is 1 MiB per file", f.Path, len(b))
		}
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return nil, uerr("file %q is not valid UTF-8 text", f.Path)
		}
		if total += len(b); total > MaxCallBytes {
			return nil, uerr("this call carries more than 5 MiB in total")
		}
		if err := add(f.Path, b, false); err != nil {
			return nil, err
		}
	}
	for _, p := range in.Delete {
		if err := add(p, nil, true); err != nil {
			return nil, err
		}
	}
	for _, ch := range changes {
		if (Target{Cell: cell, Rel: ch.rel}).NeedsProposal() {
			proposal = true
		}
	}
	var problems []string
	for _, ch := range changes {
		if !ch.del {
			for _, f := range ScanSecrets(string(ch.content)) {
				problems = append(problems, fmt.Sprintf("%s: %s", ch.full, f))
			}
		}
	}
	if len(problems) > 0 {
		return nil, uerr("rejected: possible secrets found (nothing was written). Remove them and store credentials in the vault, not in the Brain:\n- %s", strings.Join(problems, "\n- "))
	}
	repo := w.M.Repo(cell)
	if repo == nil {
		return nil, uerr("unknown cell %q: it is not mounted in this Brain (see status)", cell)
	}
	if !w.M.Ready() {
		return nil, uerr("the Brain is still starting; try again in a few seconds")
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].rel < changes[j].rel })

	var prevBase string
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		base, err := w.fetchBase(ctx, repo)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s from GitHub: %w", repo.Full, err)
		}
		if prevBase != "" && prevBase != base {
			if err := w.conflicts(ctx, repo, prevBase, base, changes); err != nil {
				return nil, err
			}
		}
		prevBase = base
		commit, err := w.build(ctx, repo, base, changes, msg, c)
		if err != nil {
			return nil, err
		}
		if commit == "" {
			return &WriteResult{Status: "unchanged", Repo: repo.Full, Message: "No changes: the files already have exactly this content."}, nil
		}
		paths := make([]string, 0, len(changes))
		for _, ch := range changes {
			paths = append(paths, ch.full)
		}
		if proposal {
			return w.propose(ctx, repo, c, commit, base, msg, paths, "root AGENTS.md/CLAUDE.md are changed by proposal only")
		}
		if w.beforePush != nil {
			w.beforePush(attempt)
		}
		_, perr := w.M.Git.Run(ctx, repo.Dir, nil, "push", "origin", commit+":refs/heads/"+repo.Branch)
		if perr == nil {
			res := &WriteResult{Status: "merged", Repo: repo.Full, Commit: commit, Paths: paths,
				Message: fmt.Sprintf("Merged to %s of %s as %s. The change is visible in the Brain now.", repo.Branch, repo.Full, commit[:10])}
			if err := w.M.AfterMerge(ctx, repo); err != nil {
				res.Message += " (Working copy refresh failed and is retried by the next refresh: " + err.Error() + ")"
			}
			return res, nil
		}
		switch classifyPush(perr) {
		case pushRetry:
			w.Sleep(time.Duration(50+rand.Intn(200*attempt)) * time.Millisecond)
			continue
		case pushProtected:
			return w.propose(ctx, repo, c, commit, base, msg, paths, "main is protected")
		default:
			return nil, fmt.Errorf("push to %s failed: %w", repo.Full, perr)
		}
	}
	return nil, uerr("%s is changing too fast: gave up after %d attempts, nothing was lost on your side; repeat the call", repo.Full, maxAttempts)
}

func repoLabel(cell string) string {
	if cell == "" {
		return "the main repo"
	}
	return "cell " + cell
}

type pushClass int

const (
	pushOther pushClass = iota
	pushRetry
	pushProtected
)

func classifyPush(err error) pushClass {
	ge, ok := err.(*GitError)
	if !ok {
		return pushOther
	}
	s := strings.ToLower(ge.Stderr)
	switch {
	case strings.Contains(s, "non-fast-forward"), strings.Contains(s, "fetch first"),
		strings.Contains(s, "failed to update ref"), strings.Contains(s, "cannot lock ref"),
		strings.Contains(s, "stale info"), strings.Contains(s, "incorrect old value"):
		return pushRetry
	case strings.Contains(s, "remote rejected"), strings.Contains(s, "protected branch"),
		strings.Contains(s, "gh006"), strings.Contains(s, "gh013"), strings.Contains(s, "declined"),
		strings.Contains(s, "pre-receive"):
		return pushProtected
	}
	return pushOther
}

func (w *Writer) fetchBase(ctx context.Context, r *Repo) (string, error) {
	r.mu.Lock()
	err := w.M.fetch(ctx, r)
	r.mu.Unlock()
	if err != nil {
		return "", err
	}
	b, err := w.M.Git.Run(ctx, r.Dir, nil, "rev-parse", "--verify", "refs/remotes/origin/"+r.Branch+"^{commit}")
	return strings.TrimSpace(b), err
}

// conflicts: between two attempts somebody else pushed. A path we touch that
// changed upstream to something other than what we want is a conflict.
func (w *Writer) conflicts(ctx context.Context, r *Repo, old, now string, changes []change) error {
	out, err := w.M.Git.Run(ctx, r.Dir, nil, "diff", "--name-only", "-z", old, now)
	if err != nil {
		return err
	}
	up := map[string]bool{}
	for _, p := range strings.Split(out, "\x00") {
		if p != "" {
			up[p] = true
		}
	}
	var bad []string
	for _, ch := range changes {
		if !up[ch.rel] {
			continue
		}
		cur, err := w.M.Git.Run(ctx, r.Dir, nil, "cat-file", "blob", now+":"+ch.rel)
		exists := err == nil
		if ch.del && !exists {
			continue
		}
		if !ch.del && exists && cur == string(ch.content) {
			continue
		}
		bad = append(bad, ch.full)
	}
	if len(bad) > 0 {
		return uerr("conflict: somebody changed these paths while you were writing: %s. Nothing was written. Read the current files (run cat), merge your change and write again.", strings.Join(bad, ", "))
	}
	return nil
}

// build creates the commit for changes on top of base without touching the
// working copy: temporary index and tree, `brain check`, plumbing commit.
// Returns "" when the result equals base.
func (w *Writer) build(ctx context.Context, r *Repo, base string, changes []change, msg string, c Caller) (string, error) {
	tmp, err := os.MkdirTemp(w.M.Cfg.WorkDir, "brain-write-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	wt := filepath.Join(tmp, "tree")
	if err := os.Mkdir(wt, 0o755); err != nil {
		return "", err
	}
	env := []string{"GIT_DIR=" + filepath.Join(r.Dir, ".git"), "GIT_WORK_TREE=" + wt, "GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}
	g := w.M.Git
	nosparse := []string{"-c", "core.sparseCheckout=false"}
	run := func(args ...string) (string, error) {
		return g.Run(ctx, wt, env, append(append([]string{}, nosparse...), args...)...)
	}
	if _, err := run("read-tree", base); err != nil {
		return "", err
	}
	if _, err := run("checkout-index", "-a", "-f"); err != nil {
		return "", err
	}
	for _, ch := range changes {
		if err := checkNoSymlink(wt, ch.rel); err != nil {
			return "", err
		}
		p := filepath.Join(wt, filepath.FromSlash(ch.rel))
		if ch.del {
			st, err := os.Lstat(p)
			if err != nil {
				continue // already gone
			}
			if st.IsDir() {
				return "", uerr("%q is a directory: delete files, not directories", ch.full)
			}
			if err := os.Remove(p); err != nil {
				return "", err
			}
			continue
		}
		if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() {
			return "", uerr("%q exists and is not a regular file", ch.full)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", uerr("%q: a parent of this path is a file", ch.full)
		}
		if err := os.WriteFile(p, ch.content, 0o644); err != nil {
			return "", err
		}
	}
	if err := w.check(ctx, r, wt, filepath.Join(tmp, "base"), env, nosparse); err != nil {
		return "", err
	}
	args := []string{"--literal-pathspecs", "add", "-f", "-A", "--"}
	for _, ch := range changes {
		args = append(args, ch.rel)
	}
	if _, err := run(args...); err != nil {
		return "", err
	}
	tree, err := run("write-tree")
	if err != nil {
		return "", err
	}
	tree = strings.TrimSpace(tree)
	bt, err := g.Run(ctx, r.Dir, nil, "rev-parse", base+"^{tree}")
	if err != nil {
		return "", err
	}
	if tree == strings.TrimSpace(bt) {
		return "", nil
	}
	label := c.AgentLabel()
	sub := strings.NewReplacer("\n", "", "\r", "").Replace(c.Sub)
	cenv := []string{
		"GIT_AUTHOR_NAME=" + label + " via Brain", "GIT_AUTHOR_EMAIL=brain@servas.ai",
		"GIT_COMMITTER_NAME=" + label + " via Brain", "GIT_COMMITTER_EMAIL=brain@servas.ai",
	}
	out, err := g.Run(ctx, r.Dir, cenv, "commit-tree", tree, "-p", base, "-m", msg, "-m", "Brain-Caller: "+sub)
	return strings.TrimSpace(out), err
}

func checkNoSymlink(root, rel string) error {
	cur := root
	for _, c := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, c)
		st, err := os.Lstat(cur)
		if err != nil {
			return nil // the rest does not exist yet
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return uerr("%q goes through a symlink: not allowed", rel)
		}
	}
	return nil
}

// check runs `brain check` on the changed tree and fails only on problems
// that the change introduced (older violations do not block a write).
func (w *Writer) check(ctx context.Context, r *Repo, wt, baseDir string, env, nosparse []string) error {
	after, code, err := w.brainCheck(ctx, wt)
	if err != nil {
		return err
	}
	if code == 0 {
		return nil
	}
	if err := os.Mkdir(baseDir, 0o755); err != nil {
		return err
	}
	if _, err := w.M.Git.Run(ctx, wt, env, append(append([]string{}, nosparse...), "checkout-index", "-a", "-f", "--prefix="+baseDir+"/")...); err != nil {
		return err
	}
	before, _, err := w.brainCheck(ctx, baseDir)
	if err != nil {
		return err
	}
	was := map[string]bool{}
	for _, l := range before {
		was[l] = true
	}
	var fresh []string
	for _, l := range after {
		if !was[l] {
			fresh = append(fresh, l)
		}
	}
	if len(fresh) > 0 {
		return uerr("rejected by brain check (nothing was written). Fix and write again:\n- %s", strings.Join(fresh, "\n- "))
	}
	return nil
}

// brainCheck returns the violation lines and the exit code (0 ok, 1 violations).
func (w *Writer) brainCheck(ctx context.Context, root string) ([]string, int, error) {
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, w.M.Cfg.BrainBin, "check", "--root", root)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	cmd.Env = append(os.Environ(), "HOME="+w.M.Git.Home)
	err := cmd.Run()
	if err == nil {
		return nil, 0, nil
	}
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
		var lines []string
		for _, l := range strings.Split(strings.TrimSpace(so.String()), "\n") {
			if l != "" {
				lines = append(lines, strings.ReplaceAll(l, root+"/", ""))
			}
		}
		return lines, 1, nil
	}
	return nil, 2, fmt.Errorf("brain check could not run: %v: %s", err, strings.TrimSpace(se.String()))
}

// propose pushes commit to proposal/<agent>/<slug> and opens a pull request.
func (w *Writer) propose(ctx context.Context, r *Repo, c Caller, commit, base, msg string, paths []string, why string) (*WriteResult, error) {
	slug := slugify(strings.SplitN(msg, "\n", 2)[0], 40)
	if slug == "" {
		slug = "change"
	}
	branch := fmt.Sprintf("proposal/%s/%s-%s", c.agentSlug(), slug, commit[:7])
	if _, err := w.M.Git.Run(ctx, r.Dir, nil, "push", "origin", commit+":refs/heads/"+branch); err != nil {
		return nil, fmt.Errorf("%s: push of proposal branch failed: %w", why, err)
	}
	res := &WriteResult{Status: "proposal", Repo: r.Full, Commit: commit, Branch: branch, Paths: paths}
	title := strings.SplitN(msg, "\n", 2)[0]
	body := msg + "\n\n" + strings.Join(paths, "\n") + "\n\nProposed by " + c.AgentLabel() + " through Brain (" + why + "). A human has to review and merge."
	url, err := w.openPR(ctx, r, branch, title, body)
	if err != nil {
		res.Message = fmt.Sprintf("Your change was NOT merged (%s). It is on branch %s of %s, but the pull request could not be opened (%v). A human must open the PR and merge it.", why, branch, r.Full, err)
		return res, nil
	}
	res.PullRequest = url
	res.Message = fmt.Sprintf("Your change was NOT merged (%s). Pull request opened: %s. A human must review and merge it.", why, url)
	return res, nil
}

func (w *Writer) openPR(ctx context.Context, r *Repo, head, title, body string) (string, error) {
	tok, err := w.Tokens.Get(ctx)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(map[string]any{"title": title, "head": head, "base": r.Branch, "body": body})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, w.M.Cfg.APIBase+"/repos/"+r.Full+"/pulls", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := w.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 201 {
		return "", fmt.Errorf("GitHub answered %d", res.StatusCode)
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
	}
	if json.Unmarshal(rb, &pr) != nil || pr.HTMLURL == "" {
		return "", fmt.Errorf("GitHub answer has no pull request URL")
	}
	return pr.HTMLURL, nil
}
