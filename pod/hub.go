package pod

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Token is the answer of the hub's /internal/github-token (Interface 2).
type Token struct {
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Repositories []string  `json:"repositories"`
}

// tokenMargin: a cached token is used until 5 minutes before it expires.
const tokenMargin = 5 * time.Minute

// TokenProvider fetches installation tokens from the hub and caches them in
// memory and (for the git credential helper, a separate process per git call)
// in a 0600 file.
type TokenProvider struct {
	HubURL    string
	ID        string
	Secret    string
	CacheFile string
	HTTP      *http.Client
	Now       func() time.Time

	mu  sync.Mutex
	tok Token
}

func NewTokenProvider(c Config) *TokenProvider {
	return &TokenProvider{HubURL: c.HubURL, ID: c.ID, Secret: c.Secret, CacheFile: c.CredCache,
		HTTP: &http.Client{Timeout: 20 * time.Second}, Now: time.Now}
}

func (p *TokenProvider) valid(t Token) bool {
	return t.Token != "" && p.Now().Add(tokenMargin).Before(t.ExpiresAt)
}

// Get returns a token that is valid for at least 5 more minutes.
func (p *TokenProvider) Get(ctx context.Context) (Token, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.valid(p.tok) {
		return p.tok, nil
	}
	if t, ok := p.readFile(); ok && p.valid(t) {
		p.tok = t
		return t, nil
	}
	t, err := p.fetch(ctx)
	if err != nil {
		return Token{}, err
	}
	p.tok = t
	p.writeFile(t)
	return t, nil
}

func (p *TokenProvider) fetch(ctx context.Context) (Token, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.HubURL+"/internal/github-token", nil)
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Secret)
	req.Header.Set("X-Brain-Id", p.ID)
	res, err := p.HTTP.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("hub: %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	switch res.StatusCode {
	case 200:
	case 401:
		return Token{}, fmt.Errorf("hub refused the pod secret (401)")
	case 404:
		return Token{}, fmt.Errorf("hub does not know this Brain (404)")
	case 502:
		return Token{}, fmt.Errorf("hub could not get a GitHub token (502)")
	default:
		return Token{}, fmt.Errorf("hub answered %d", res.StatusCode)
	}
	var t Token
	if err := json.Unmarshal(body, &t); err != nil || t.Token == "" || t.ExpiresAt.IsZero() {
		return Token{}, fmt.Errorf("hub answer is not a token")
	}
	return t, nil
}

func (p *TokenProvider) readFile() (Token, bool) {
	if p.CacheFile == "" {
		return Token{}, false
	}
	b, err := os.ReadFile(p.CacheFile)
	if err != nil {
		return Token{}, false
	}
	var t Token
	if json.Unmarshal(b, &t) != nil {
		return Token{}, false
	}
	return t, true
}

func (p *TokenProvider) writeFile(t Token) {
	if p.CacheFile == "" {
		return
	}
	b, _ := json.Marshal(t)
	tmp, err := os.CreateTemp(filepath.Dir(p.CacheFile), ".cred-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return
	}
	tmp.Close()
	_ = os.Rename(tmp.Name(), p.CacheFile)
}

// GitCredential implements `brain-pod git-credential <get|store|erase>`.
// It only answers for https requests to the configured git host, so the token
// never goes to another host that a repo might point to.
func GitCredential(ctx context.Context, p *TokenProvider, gitBase string, op string, in io.Reader, out io.Writer) error {
	if op != "get" {
		_, _ = io.Copy(io.Discard, in)
		return nil // store/erase: nothing to remember, the hub is the source
	}
	b, _ := io.ReadAll(io.LimitReader(in, 64<<10))
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), "="); ok {
			kv[k] = v
		}
	}
	allowed := strings.TrimPrefix(strings.TrimPrefix(gitBase, "https://"), "http://")
	if kv["protocol"] != "https" || kv["host"] != allowed {
		return nil // not ours: print nothing, git falls through
	}
	t, err := p.Get(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "username=x-access-token\npassword=%s\n", t.Token)
	return err
}
