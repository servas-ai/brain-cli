package pod

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Repo is one local working copy: the main repo (Cell == "") or a cell.
type Repo struct {
	Cell     string // "" = main
	Full     string // owner/name
	Dir      string
	Branch   string
	Head     string
	Updated  time.Time
	Err      string
	Gone     bool // cell no longer listed by GitHub (kept locally)
	mu       sync.Mutex
	cloneURL string
}

// Manager keeps the working copies up to date.
type Manager struct {
	Cfg    Config
	Git    *Git
	Disc   Discoverer
	Tokens *TokenProvider

	mu          sync.RWMutex
	repos       map[string]*Repo // "" = main
	lastRefresh time.Time
	lastErrs    []string
	ready       bool
	regen       sync.Mutex // serialises regeneration of the generated files
}

func NewManager(cfg Config, git *Git, disc Discoverer, tok *TokenProvider) *Manager {
	return &Manager{Cfg: cfg, Git: git, Disc: disc, Tokens: tok, repos: map[string]*Repo{}}
}

func (m *Manager) Ready() bool { m.mu.RLock(); defer m.mu.RUnlock(); return m.ready }

func (m *Manager) cloneURL(full string) string { return m.Cfg.GitBase + "/" + full + ".git" }

// Repo returns the working copy for a cell name ("" = main).
func (m *Manager) Repo(cell string) *Repo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.repos[cell]
}

func (m *Manager) setRepo(r *Repo) { m.mu.Lock(); m.repos[r.Cell] = r; m.mu.Unlock() }

// Init clones everything and generates; after it returns nil /readyz is 200.
func (m *Manager) Init(ctx context.Context) error {
	if err := os.MkdirAll(m.Git.Home, 0o700); err != nil {
		return err
	}
	if err := m.initMain(ctx); err != nil {
		return err
	}
	errs := m.syncCells(ctx, true)
	if err := m.Regenerate(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	m.mu.Lock()
	m.ready = true
	m.lastRefresh = time.Now()
	m.lastErrs = errs
	m.mu.Unlock()
	return nil
}

func (m *Manager) initMain(ctx context.Context) error {
	dir := m.Cfg.Root
	r := &Repo{Full: m.Cfg.MainRepo, Dir: dir, cloneURL: m.cloneURL(m.Cfg.MainRepo)}
	if !isDirPath(filepath.Join(dir, ".git")) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if _, err := m.Git.Run(ctx, "", nil, "clone", r.cloneURL, dir); err != nil {
			return fmt.Errorf("clone main repo: %w", err)
		}
	}
	b, err := m.Git.Run(ctx, dir, nil, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return err
	}
	r.Branch = strings.TrimSpace(b)
	// .rgignore (written by writeRgignore) never shows up in git status.
	ex := filepath.Join(dir, ".git", "info", "exclude")
	_ = os.MkdirAll(filepath.Dir(ex), 0o755)
	cur, _ := os.ReadFile(ex)
	if !strings.Contains(string(cur), "/.rgignore\n") {
		_ = os.WriteFile(ex, append(cur, []byte("/.rgignore\n")...), 0o644)
	}
	r.Head = m.head(ctx, r)
	r.Updated = time.Now()
	m.setRepo(r)
	return nil
}

// rgignore makes plain `rg` from the Brain root search the cells and the
// generated files even when the repo's .gitignore/.ignore hide them. It has
// precedence over both. .git stays excluded, personal/ is simply not there.
const rgignore = "# written by brain-pod, never committed\n" +
	"/.git/\n**/.git/\n" +
	"!/workspaces/\n!/workspaces/*/\n" +
	"!/_kinder.md\n!**/_kinder.md\n!/_katalog/\n!/_workspaces.md\n!/_perspektive.md\n"

func (m *Manager) writeRgignore() error {
	return os.WriteFile(filepath.Join(m.Cfg.Root, ".rgignore"), []byte(rgignore), 0o644)
}

func (m *Manager) head(ctx context.Context, r *Repo) string {
	b, err := m.Git.Run(ctx, r.Dir, nil, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(b)
}

// fetch runs git fetch and retries when a concurrent push (which also updates
// the remote-tracking ref) holds the ref lock.
func (m *Manager) fetch(ctx context.Context, r *Repo) error {
	var err error
	for i := 0; i < 6; i++ {
		if _, err = m.Git.Run(ctx, r.Dir, nil, "fetch", "--prune", "origin"); err == nil {
			return nil
		}
		s := err.Error()
		if !strings.Contains(s, "cannot lock ref") && !strings.Contains(s, "unable to update local ref") && !strings.Contains(s, ".lock") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(30*(i+1)) * time.Millisecond):
		}
	}
	return err
}

// fetchFF fetches origin and moves the working copy to origin/<branch>.
// Returns whether HEAD changed. The pod never commits in a working copy, so
// the reset fallback only repairs an unexpected state.
func (m *Manager) fetchFF(ctx context.Context, r *Repo) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	before := m.head(ctx, r)
	if err := m.fetch(ctx, r); err != nil {
		return false, err
	}
	if _, err := m.Git.Run(ctx, r.Dir, nil, "merge", "--ff-only", "origin/"+r.Branch); err != nil {
		if _, err2 := m.Git.Run(ctx, r.Dir, nil, "reset", "--hard", "origin/"+r.Branch); err2 != nil {
			return false, err
		}
	}
	after := m.head(ctx, r)
	m.mu.Lock()
	r.Head, r.Updated, r.Err = after, time.Now(), ""
	m.mu.Unlock()
	return before != after, nil
}

// cloneCell clones like `brain clone-cell`: sparse checkout without the files
// that must not live in cells.
func (m *Manager) cloneCell(ctx context.Context, c CellInfo) error {
	if !validSlug(c.Name) {
		return fmt.Errorf("invalid cell name %q", c.Name)
	}
	dir := filepath.Join(m.Cfg.Root, "workspaces", c.Name)
	url := m.cloneURL(c.FullName)
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	_ = os.RemoveAll(dir) // a half-finished earlier clone
	steps := [][]string{
		{"clone", "--no-checkout", url, dir},
		{"-C", dir, "sparse-checkout", "set", "--no-cone", "/*", "!AGENTS.md", "!CLAUDE.md", "!.claude/", "!.codex/", "!**/AGENTS.md", "!**/CLAUDE.md"},
		{"-C", dir, "checkout"},
	}
	for _, s := range steps {
		if _, err := m.Git.Run(ctx, "", nil, s...); err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
	}
	b, err := m.Git.Run(ctx, dir, nil, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return err
	}
	r := &Repo{Cell: c.Name, Full: c.FullName, Dir: dir, Branch: strings.TrimSpace(b), cloneURL: url}
	r.Head, r.Updated = m.head(ctx, r), time.Now()
	m.setRepo(r)
	return nil
}

// syncCells discovers cells, clones new ones and (unless first) fast-forwards
// the existing ones. Returns error strings for status.
func (m *Manager) syncCells(ctx context.Context, first bool) (errs []string) {
	cells, err := m.Disc.Cells(ctx, m.Cfg.MainRepo)
	if err != nil {
		errs = append(errs, "cell discovery: "+err.Error())
		cells = nil
		// fall back to the cells we already have
		m.mu.RLock()
		for n, r := range m.repos {
			if n != "" {
				cells = append(cells, CellInfo{Name: n, FullName: r.Full})
			}
		}
		m.mu.RUnlock()
	}
	// cells already on disk (pod restart with the same volume)
	seen := map[string]bool{}
	for _, c := range cells {
		seen[c.Name] = true
		if r := m.Repo(c.Name); r != nil {
			r.Gone = false
			if first {
				continue
			}
			if _, err := m.fetchFF(ctx, r); err != nil {
				m.noteErr(r, err)
				errs = append(errs, fmt.Sprintf("cell %s: %v", c.Name, err))
			}
			continue
		}
		dir := filepath.Join(m.Cfg.Root, "workspaces", c.Name)
		if isDirPath(filepath.Join(dir, ".git")) {
			b, _ := m.Git.Run(ctx, dir, nil, "rev-parse", "--abbrev-ref", "HEAD")
			r := &Repo{Cell: c.Name, Full: c.FullName, Dir: dir, Branch: strings.TrimSpace(b), cloneURL: m.cloneURL(c.FullName)}
			m.setRepo(r)
			if _, err := m.fetchFF(ctx, r); err != nil {
				m.noteErr(r, err)
				errs = append(errs, fmt.Sprintf("cell %s: %v", c.Name, err))
			}
			continue
		}
		if err := m.cloneCell(ctx, c); err != nil {
			errs = append(errs, fmt.Sprintf("cell %s: clone: %v", c.Name, err))
		}
	}
	if err == nil {
		m.mu.RLock()
		for n, r := range m.repos {
			if n != "" && !seen[n] {
				r.Gone = true // like `brain sync`: only reported, never deleted
			}
		}
		m.mu.RUnlock()
	}
	return errs
}

func (m *Manager) noteErr(r *Repo, err error) {
	m.mu.Lock()
	r.Err = err.Error()
	m.mu.Unlock()
}

// Refresh is one 60 s cycle: fetch + fast-forward main and cells, new cells,
// regenerate when something changed.
func (m *Manager) Refresh(ctx context.Context) {
	var errs []string
	changed := false
	if r := m.Repo(""); r != nil {
		c, err := m.fetchFF(ctx, r)
		if err != nil {
			m.noteErr(r, err)
			errs = append(errs, "main: "+err.Error())
		}
		changed = changed || c
	}
	before := m.headsKey()
	errs = append(errs, m.syncCells(ctx, false)...)
	if m.headsKey() != before {
		changed = true
	}
	if changed {
		if err := m.Regenerate(ctx); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if err := m.writeRgignore(); err != nil {
		errs = append(errs, err.Error())
	}
	m.mu.Lock()
	m.lastRefresh, m.lastErrs = time.Now(), errs
	m.mu.Unlock()
}

func (m *Manager) headsKey() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var p []string
	for n, r := range m.repos {
		p = append(p, n+"="+r.Head)
	}
	sort.Strings(p)
	return strings.Join(p, ",")
}

// Regenerate rebuilds _kinder.md, _katalog/, _workspaces.md (like
// `brain sync --no-pull --no-discover`) by running the brain binary.
func (m *Manager) Regenerate(ctx context.Context) error {
	m.regen.Lock()
	defer m.regen.Unlock()
	if err := m.writeRgignore(); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, m.Cfg.BrainBin, "sync", "--no-pull", "--no-discover", "--no-update-check", "--root", m.Cfg.Root)
	cmd.Env = append(os.Environ(), "HOME="+m.Git.Home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("brain sync (generate): %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Loop runs Init (retrying until the main repo is there) and then Refresh.
func (m *Manager) Loop(ctx context.Context) {
	for !m.Ready() {
		if err := m.Init(ctx); err != nil {
			log.Printf("init: %v", err)
			m.mu.Lock()
			m.lastErrs = []string{"init: " + err.Error()}
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
	t := time.NewTicker(m.Cfg.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Refresh(ctx)
		}
	}
}

// AfterMerge fast-forwards the working copy of repo r right after a push and
// regenerates, so `run` finds the change immediately.
func (m *Manager) AfterMerge(ctx context.Context, r *Repo) error {
	if _, err := m.fetchFF(ctx, r); err != nil {
		return err
	}
	return m.Regenerate(ctx)
}

// RepoStatus is the status tool's view of one repo.
type RepoStatus struct {
	Path        string `json:"path"`
	Repo        string `json:"repo"`
	Branch      string `json:"branch"`
	Head        string `json:"head"`
	LastRefresh string `json:"updated"`
	Gone        bool   `json:"gone,omitempty"`
	Error       string `json:"error,omitempty"`
}

type Status struct {
	Ready       bool         `json:"ready"`
	LastRefresh string       `json:"last_refresh"`
	Repos       []RepoStatus `json:"repos"`
	Errors      []string     `json:"errors"`
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := Status{Ready: m.ready, Errors: append([]string{}, m.lastErrs...)}
	if !m.lastRefresh.IsZero() {
		s.LastRefresh = m.lastRefresh.UTC().Format(time.RFC3339)
	}
	names := make([]string, 0, len(m.repos))
	for n := range m.repos {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		r := m.repos[n]
		p := "."
		if n != "" {
			p = "workspaces/" + n
		}
		s.Repos = append(s.Repos, RepoStatus{Path: p, Repo: r.Full, Branch: r.Branch, Head: r.Head,
			LastRefresh: r.Updated.UTC().Format(time.RFC3339), Gone: r.Gone, Error: r.Err})
	}
	return s
}

func isDirPath(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }
