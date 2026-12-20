package pod

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

// UserError is an error whose text is meant for the agent.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func uerr(f string, a ...any) error { return &UserError{Msg: fmt.Sprintf(f, a...)} }

const (
	MaxFiles        = 50
	MaxFileBytes    = 1 << 20
	MaxCallBytes    = 5 << 20
	MaxDeleteNoAsk  = 5
	maxMessageBytes = 2000
)

var forbiddenComponents = map[string]bool{".git": true, ".github": true, ".claude": true, ".codex": true}

// CleanPath validates a path as given by the agent (relative to the Brain
// root) and returns it in clean slash form.
func CleanPath(p string) (string, error) {
	if p == "" {
		return "", uerr("empty path")
	}
	if !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\\") || len(p) > 400 {
		return "", uerr("path %q is not allowed (invalid characters)", clip(p))
	}
	if strings.HasPrefix(p, "/") {
		return "", uerr("path %q must be relative to the Brain root", p)
	}
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return "", uerr("path %q must not contain ..", p)
		}
		if forbiddenComponents[strings.ToLower(c)] {
			return "", uerr("path %q: %s is not writable", p, c)
		}
	}
	if q := path.Clean(p); q != p {
		return "", uerr("path %q is not in clean form (use %q)", p, q)
	}
	if e := path.Ext(p); e != ".md" && e != ".yml" {
		return "", uerr("path %q: only .md and .yml files can be written", p)
	}
	if isGenerated(p) {
		return "", uerr("path %q is generated (_kinder.md, _katalog/, _workspaces.md, _perspektive.md) and cannot be written", p)
	}
	return p, nil
}

func isGenerated(p string) bool {
	if path.Base(p) == "_kinder.md" || p == "_workspaces.md" || p == "_perspektive.md" {
		return true
	}
	return strings.SplitN(p, "/", 2)[0] == "_katalog"
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// Target is where a path goes: the repo (cell name, "" = main) and the path inside it.
type Target struct {
	Cell string
	Rel  string
	Full string // path as the agent gave it
}

// MapPath maps a Brain path to its repo. workspaces/<cell>/… goes to the cell
// repo, personal/… is rejected, everything else to the main repo.
func MapPath(p string) (Target, error) {
	first, rest, _ := strings.Cut(p, "/")
	switch first {
	case "personal":
		return Target{}, uerr("path %q: personal/ cannot be written through the pod", p)
	case "workspaces":
		cell, rel, ok := strings.Cut(rest, "/")
		if !ok || cell == "" || rel == "" {
			return Target{}, uerr("path %q: expected workspaces/<cell>/<file>", p)
		}
		if err := checkInRepo(rel, true); err != nil {
			return Target{}, uerr("path %q: %v", p, err)
		}
		return Target{Cell: cell, Rel: rel, Full: p}, nil
	}
	if err := checkInRepo(p, false); err != nil {
		return Target{}, err
	}
	return Target{Rel: p, Full: p}, nil
}

// checkInRepo re-applies the generated-file rules to the in-repo path and the
// cell rules (no AGENTS.md/CLAUDE.md in cells: `brain check` forbids them).
func checkInRepo(rel string, cell bool) error {
	if isGenerated(rel) {
		return fmt.Errorf("generated file")
	}
	if cell {
		if b := path.Base(rel); b == "AGENTS.md" || b == "CLAUDE.md" {
			return fmt.Errorf("%s is not allowed in cells", b)
		}
	}
	return nil
}

// NeedsProposal: root AGENTS.md/CLAUDE.md of the main repo are never changed
// directly.
func (t Target) NeedsProposal() bool {
	return t.Cell == "" && (t.Rel == "AGENTS.md" || t.Rel == "CLAUDE.md")
}
