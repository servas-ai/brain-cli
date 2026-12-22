package pod

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Git runs git with a fixed, locked-down configuration. The credential helper
// is given per command (-c), so no token is ever in .git/config or a URL.
type Git struct {
	Exe    string // path of brain-pod, used as credential helper
	Home   string
	Prefix []string
}

func NewGit(exe, home string) *Git {
	g := &Git{Exe: exe, Home: home}
	g.Prefix = []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=always",
		"-c", "advice.detachedHead=false",
		"-c", "gc.auto=0",
		// git >= 2.46 ends every fetch with "git maintenance run --auto --detach":
		// a daemon whose parent exits at once. brain-pod was PID 1 of its
		// container and never reaped it, so each refresh left a zombie under the
		// pod's UID until RLIMIT_NPROC (512) was full and the sandbox could not
		// fork any more ("sh: 1: Cannot fork", prod2 22.12.2026). No automatic
		// maintenance at all; tini as PID 1 (hub/starter.go) reaps anything else.
		"-c", "maintenance.auto=false",
		"-c", "maintenance.autoDetach=false",
		"-c", "credential.helper=",
		// /brain is an emptyDir owned by root while the pod runs as 65532:
		// without this git refuses every command ("dubious ownership").
		// GIT_CONFIG_GLOBAL=/dev/null and GIT_CONFIG_NOSYSTEM rule out other places for it.
		"-c", "safe.directory=*",
	}
	if exe != "" {
		g.Prefix = append(g.Prefix, "-c", "credential.helper=!"+shellQuote(exe)+" git-credential")
	}
	return g
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// GitError carries git's stderr (never contains tokens: they only travel
// through the credential helper).
type GitError struct {
	Args   []string
	Stderr string
	Err    error
}

func (e *GitError) Error() string {
	return fmt.Sprintf("git %s: %v: %s", strings.Join(e.Args, " "), e.Err, strings.TrimSpace(e.Stderr))
}

// Run executes git in dir (may be empty) with extra environment entries.
func (g *Git) Run(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	return g.RunTimeout(ctx, 120*time.Second, dir, env, args...)
}

func (g *Git) RunTimeout(ctx context.Context, d time.Duration, dir string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	full := append(append([]string{}, g.Prefix...), args...)
	c := exec.CommandContext(ctx, "git", full...)
	c.Dir = dir
	c.Env = append(os.Environ(),
		"HOME="+g.Home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"LC_ALL=C", "GIT_ASKPASS=true")
	c.Env = append(c.Env, env...)
	var so, se bytes.Buffer
	c.Stdout, c.Stderr = &so, &se
	if err := c.Run(); err != nil {
		return so.String(), &GitError{Args: args, Stderr: se.String(), Err: err}
	}
	return so.String(), nil
}
