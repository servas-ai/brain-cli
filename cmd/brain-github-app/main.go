// Command brain-github-app gives brain-adapter a GitHub App identity instead of
// a person's token.
//
//	brain-github-app setup  --dir DIR [--name NAME] [--port 8765]
//	    One-time. Serves a local page; the owner of the repository clicks
//	    "Create GitHub App" on GitHub (manifest flow). The private key is stored
//	    in DIR/app.pem (0600) and the App ID/slug in DIR/app.json. Nothing else
//	    is kept (no client secret, no webhook secret).
//	brain-github-app token  [--once]
//	    Mints a GitHub App installation token (JWT of the App -> installation
//	    access token), limited to the served repositories and to Contents
//	    read/write, Pull requests read/write, Metadata read, and writes it
//	    atomically (0600) to the file brain-adapter reads on every request.
//	    Without --once it refreshes before the one-hour expiry until stopped.
//
// Environment of `token` (no secrets in values):
//
//	BRAIN_GITHUB_APP_ID           numeric App ID (or client ID)
//	BRAIN_GITHUB_APP_KEY_FILE     App private key PEM (0600)
//	BRAIN_GITHUB_APP_REPOS        owner/repo[,owner/repo] (one owner; the installation is looked up from the first)
//	BRAIN_GITHUB_APP_INSTALLATION installation ID (optional; default: looked up for the first repository)
//	BRAIN_GITHUB_APP_TOKEN_FILE   output file (0600)
//	BRAIN_GITHUB_APP_REFRESH      refresh interval, 1m-45m (default 30m)
//	BRAIN_GITHUB_API              API origin (default https://api.github.com; tests)
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: brain-github-app setup|token [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "token":
		err = runToken(ctx, os.Args[2:])
	case "setup":
		err = runSetup(ctx, os.Args[2:])
	default:
		err = errors.New("unknown command " + os.Args[1])
	}
	if err != nil {
		log.Print("brain-github-app: ", err)
		os.Exit(1)
	}
}

// ---- token ----

type tokenConfig struct {
	AppID, KeyFile, TokenFile, API string
	Installation                   string
	Repos                          []string
	Refresh                        time.Duration
	HTTP                           *http.Client
	Now                            func() time.Time
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func runToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	once := fs.Bool("once", false, "write one token and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	refresh, err := time.ParseDuration(envOr("BRAIN_GITHUB_APP_REFRESH", "30m"))
	if err != nil || refresh < time.Minute || refresh > 45*time.Minute {
		return errors.New("BRAIN_GITHUB_APP_REFRESH must be between 1m and 45m")
	}
	cfg := tokenConfig{
		AppID: os.Getenv("BRAIN_GITHUB_APP_ID"), KeyFile: os.Getenv("BRAIN_GITHUB_APP_KEY_FILE"),
		TokenFile: os.Getenv("BRAIN_GITHUB_APP_TOKEN_FILE"), API: envOr("BRAIN_GITHUB_API", "https://api.github.com"),
		Installation: os.Getenv("BRAIN_GITHUB_APP_INSTALLATION"), Refresh: refresh,
		HTTP: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Now:  time.Now,
	}
	for _, r := range strings.Split(os.Getenv("BRAIN_GITHUB_APP_REPOS"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			cfg.Repos = append(cfg.Repos, r)
		}
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if *once {
		return cfg.refreshOnce(ctx)
	}
	return cfg.loop(ctx)
}

func (c *tokenConfig) validate() error {
	if c.AppID == "" || c.KeyFile == "" || c.TokenFile == "" || len(c.Repos) == 0 {
		return errors.New("BRAIN_GITHUB_APP_ID, _KEY_FILE, _TOKEN_FILE and _REPOS are required")
	}
	owner := ""
	for _, r := range c.Repos {
		if !repoRe.MatchString(r) {
			return errors.New("invalid repository in BRAIN_GITHUB_APP_REPOS")
		}
		if o := strings.ToLower(strings.SplitN(r, "/", 2)[0]); owner == "" {
			owner = o
		} else if o != owner {
			return errors.New("all repositories must have the same owner")
		}
	}
	u, err := url.Parse(c.API)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"))) {
		return errors.New("invalid BRAIN_GITHUB_API")
	}
	return nil
}

// loop refreshes until ctx ends. A failure keeps the previous token (valid for
// up to an hour) and retries quickly; it only returns an error if no token was
// ever written.
func (c *tokenConfig) loop(ctx context.Context) error {
	wrote := false
	wait := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if err := c.refreshOnce(ctx); err != nil {
			log.Print("refresh failed: ", err)
			wait = 30 * time.Second
			if !wrote {
				if _, e := os.Stat(c.TokenFile); e != nil {
					wait = 10 * time.Second
				}
			}
			continue
		}
		wrote = true
		wait = c.Refresh
	}
}

func (c *tokenConfig) appJWT() (string, error) {
	b, err := readPrivate(c.KeyFile, 16384)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("app key is not PEM")
	}
	var key *rsa.PrivateKey
	if k, e := x509.ParsePKCS1PrivateKey(blk.Bytes); e == nil {
		key = k
	} else if k8, e := x509.ParsePKCS8PrivateKey(blk.Bytes); e == nil {
		if rk, ok := k8.(*rsa.PrivateKey); ok {
			key = rk
		}
	}
	if key == nil {
		return "", errors.New("app key is not an RSA private key")
	}
	now := c.Now()
	return jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: c.AppID, IssuedAt: jwt.NewNumericDate(now.Add(-60 * time.Second)), ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
	}).SignedString(key)
}

func (c *tokenConfig) call(ctx context.Context, method, path, bearer string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.API, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "brain-github-app")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, errors.Unwrap(err))
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		// Status only: GitHub error bodies can echo request details.
		return fmt.Errorf("%s %s: HTTP %d", method, path, res.StatusCode)
	}
	return json.Unmarshal(data, out)
}

func (c *tokenConfig) refreshOnce(ctx context.Context) error {
	appJWT, err := c.appJWT()
	if err != nil {
		return err
	}
	inst := c.Installation
	if inst == "" {
		var r struct {
			ID int64 `json:"id"`
		}
		if err := c.call(ctx, "GET", "/repos/"+c.Repos[0]+"/installation", appJWT, nil, &r); err != nil {
			return fmt.Errorf("installation lookup (is the App installed on the repository?): %w", err)
		}
		inst = fmt.Sprint(r.ID)
	}
	if !regexp.MustCompile(`^[0-9]{1,20}$`).MatchString(inst) {
		return errors.New("invalid installation ID")
	}
	names := make([]string, len(c.Repos))
	for i, r := range c.Repos {
		names[i] = strings.SplitN(r, "/", 2)[1]
	}
	var out struct {
		Token       string            `json:"token"`
		ExpiresAt   time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
		Repos       []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	req := map[string]any{"repositories": names, "permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}
	if err := c.call(ctx, "POST", "/app/installations/"+inst+"/access_tokens", appJWT, req, &out); err != nil {
		return err
	}
	if out.Token == "" || len(out.Token) > 2048 || strings.ContainsAny(out.Token, " \t\r\n") {
		return errors.New("invalid token in answer")
	}
	// Refuse a token that is broader than requested.
	for k, v := range out.Permissions {
		if want := map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}[k]; want == "" || (v != want && !(want == "write" && v == "read")) {
			return fmt.Errorf("token carries unexpected permission %s=%s", k, v)
		}
	}
	if len(out.Repos) != len(c.Repos) {
		return errors.New("token covers a different set of repositories than requested")
	}
	if err := writeAtomic(c.TokenFile, out.Token); err != nil {
		return err
	}
	log.Printf("token written, expires %s, %d repositories", out.ExpiresAt.UTC().Format(time.RFC3339), len(out.Repos))
	return nil
}

func writeAtomic(path, content string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func readPrivate(p string, max int64) ([]byte, error) {
	st, err := os.Lstat(p)
	// 0640/0440 is allowed: Kubernetes Secret volumes are group-readable via fsGroup. World access and group write are not.
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o037 != 0 {
		return nil, errors.New("key file must be a regular file, not world-accessible and not group-writable")
	}
	if st.Size() > max {
		return nil, errors.New("key file too large")
	}
	return os.ReadFile(p)
}

// ---- setup (GitHub App manifest flow) ----

func manifest(name, redirect string) map[string]any {
	return map[string]any{
		"name": name, "url": "https://github.com/servas-ai/brain-cli", "redirect_url": redirect,
		"public":              false,
		"hook_attributes":     map[string]any{"url": "https://example.invalid/unused", "active": false},
		"default_permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
		"default_events":      []string{},
	}
}

func runSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	dir := fs.String("dir", "", "directory for app.pem and app.json (created 0700)")
	name := fs.String("name", "brain-adapter", "GitHub App name (globally unique)")
	port := fs.Int("port", 8765, "local port (127.0.0.1)")
	api := fs.String("api", "https://api.github.com", "GitHub API origin (tests)")
	web := fs.String("github", "https://github.com", "GitHub web origin (tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--dir is required")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Join(*dir, "app.pem")); err == nil && st.Size() > 0 {
		return errors.New("app.pem already exists; refusing to overwrite")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	return serveSetup(ctx, ln, *dir, *name, *api, *web, os.Stdout)
}

func serveSetup(ctx context.Context, ln net.Listener, dir, name, api, web string, out io.Writer) error {
	sb := make([]byte, 16)
	_, _ = rand.Read(sb)
	state := hex.EncodeToString(sb)
	base := "http://" + ln.Addr().String()
	mj, _ := json.Marshal(manifest(name, base+"/callback"))
	done := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Referrer-Policy", "no-referrer")
		fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><title>brain-adapter GitHub App</title>
<h1>Create the GitHub App "%s"</h1>
<p>Permissions: Contents read/write, Pull requests read/write, Metadata read. No webhook, private app.</p>
<p>Create it while logged in as the owner of the Brain repository (not an organisation), then install it on the Brain repository only.</p>
<form method=post action="%s/settings/apps/new?state=%s"><input type=hidden name=manifest value="%s"><button>Continue to GitHub</button></form>`,
			html.EscapeString(name), html.EscapeString(web), state, html.EscapeString(string(mj)))
	})
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if r.URL.Query().Get("state") != state || !regexp.MustCompile(`^[A-Za-z0-9]{10,100}$`).MatchString(code) {
			http.Error(w, "bad state or code", http.StatusBadRequest)
			return
		}
		slug, id, err := convert(r.Context(), api, code, dir)
		if err != nil {
			http.Error(w, "conversion failed; see terminal", http.StatusBadGateway)
			done <- err
			return
		}
		inst := fmt.Sprintf("%s/apps/%s/installations/new", web, url.PathEscape(slug))
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><h1>App created (ID %d)</h1><p>Now install it on the Brain repository only:</p><p><a href=\"%s\">%s</a></p>", id, html.EscapeString(inst), html.EscapeString(inst))
		fmt.Fprintf(out, "App %q created (ID %d). Install it, choosing 'Only select repositories' and the Brain repository:\n  %s\n", slug, id, inst)
		done <- nil
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	fmt.Fprintf(out, "Open %s in your normal browser (logged in to GitHub as the repository owner) and click through.\n", base+"/")
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(30 * time.Minute):
		return errors.New("timed out")
	}
}

// convert exchanges the manifest code for the App credentials and keeps only
// the private key and the App ID/slug.
func convert(ctx context.Context, api, code, dir string) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(api, "/")+"/app-manifests/"+code+"/conversions", nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "brain-github-app")
	res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", 0, errors.New("conversion request failed")
	}
	defer res.Body.Close()
	var a struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
		PEM  string `json:"pem"`
	}
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 201 || json.Unmarshal(data, &a) != nil || a.ID == 0 || a.Slug == "" || !strings.Contains(a.PEM, "PRIVATE KEY") {
		return "", 0, fmt.Errorf("conversion: HTTP %d", res.StatusCode)
	}
	if err := writeAtomic(filepath.Join(dir, "app.pem"), a.PEM); err != nil {
		return "", 0, err
	}
	meta, _ := json.Marshal(map[string]any{"id": a.ID, "slug": a.Slug, "bot_login": a.Slug + "[bot]"})
	if err := writeAtomic(filepath.Join(dir, "app.json"), string(meta)+"\n"); err != nil {
		return "", 0, err
	}
	return a.Slug, a.ID, nil
}
