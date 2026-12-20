// Package pod is the per-person Brain pod: it keeps a working copy of the
// person's Brain (main repo plus cells), serves it to agents over MCP (run,
// write, status) and writes notes back to GitHub.
package pod

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config comes from the environment (DESIGN, "Pod (brain-pod)").
type Config struct {
	ID            string        // BRAIN_ID
	Secret        string        // BRAIN_POD_SECRET
	HubURL        string        // BRAIN_HUB_INTERNAL
	MainRepo      string        // BRAIN_MAIN_REPO (owner/name)
	Login         string        // BRAIN_GITHUB_LOGIN
	Root          string        // BRAIN_ROOT
	SandboxSocket string        // BRAIN_SANDBOX_SOCKET
	Refresh       time.Duration // BRAIN_REFRESH
	GitBase       string        // BRAIN_GIT_BASE, default https://github.com
	APIBase       string        // BRAIN_GITHUB_API, default https://api.github.com
	BrainBin      string        // BRAIN_BIN, default "brain"
	CredCache     string        // BRAIN_CRED_CACHE, token cache of the git credential helper
	Listen        string        // BRAIN_LISTEN, default :8080
	WorkDir       string        // BRAIN_WORKDIR, temp trees of the writer (default os.TempDir())
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// ConfigFromEnv reads and validates the environment.
func ConfigFromEnv() (Config, error) {
	c := Config{
		ID:            os.Getenv("BRAIN_ID"),
		Secret:        os.Getenv("BRAIN_POD_SECRET"),
		HubURL:        strings.TrimRight(getenv("BRAIN_HUB_INTERNAL", "http://brain-hub.brain.svc.cluster.local:8081"), "/"),
		MainRepo:      getenv("BRAIN_MAIN_REPO", ""),
		Login:         getenv("BRAIN_GITHUB_LOGIN", ""),
		Root:          getenv("BRAIN_ROOT", "/brain"),
		SandboxSocket: getenv("BRAIN_SANDBOX_SOCKET", "/run/brain/sandbox.sock"),
		GitBase:       strings.TrimRight(getenv("BRAIN_GIT_BASE", "https://github.com"), "/"),
		APIBase:       strings.TrimRight(getenv("BRAIN_GITHUB_API", "https://api.github.com"), "/"),
		BrainBin:      getenv("BRAIN_BIN", "brain"),
		CredCache:     getenv("BRAIN_CRED_CACHE", ""),
		Listen:        getenv("BRAIN_LISTEN", ":8080"),
		WorkDir:       getenv("BRAIN_WORKDIR", ""),
	}
	d, err := time.ParseDuration(getenv("BRAIN_REFRESH", "60s"))
	if err != nil || d < time.Second {
		return c, fmt.Errorf("BRAIN_REFRESH: invalid duration")
	}
	c.Refresh = d
	return c, c.Validate()
}

// Validate checks what every mode needs.
func (c Config) Validate() error {
	var missing []string
	if c.ID == "" {
		missing = append(missing, "BRAIN_ID")
	}
	if c.Secret == "" {
		missing = append(missing, "BRAIN_POD_SECRET")
	}
	if c.MainRepo == "" || strings.Count(c.MainRepo, "/") != 1 {
		missing = append(missing, "BRAIN_MAIN_REPO (owner/name)")
	}
	if len(missing) > 0 {
		return errors.New("missing or invalid: " + strings.Join(missing, ", "))
	}
	return nil
}
