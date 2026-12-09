package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func writeKey(t *testing.T, dir string) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(filepath.Join(dir, "app.pem"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return k
}

type fakeGitHub struct {
	t      *testing.T
	pub    *rsa.PublicKey
	perms  map[string]string
	nrepos int
	posts  []map[string]any
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims := jwt.RegisteredClaims{}
	if _, err := jwt.ParseWithClaims(auth, &claims, func(*jwt.Token) (any, error) { return f.pub, nil }, jwt.WithValidMethods([]string{"RS256"})); err != nil || claims.Issuer != "12345" {
		w.WriteHeader(401)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/repos/DalexKraus/davids-brain/installation":
		_, _ = io.WriteString(w, `{"id":777}`)
	case r.Method == "POST" && r.URL.Path == "/app/installations/777/access_tokens":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.posts = append(f.posts, body)
		repos := []map[string]string{}
		for i := 0; i < f.nrepos; i++ {
			repos = append(repos, map[string]string{"full_name": "DalexKraus/davids-brain"})
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_testtoken", "expires_at": "2026-12-09T13:00:00Z", "permissions": f.perms, "repositories": repos})
	default:
		w.WriteHeader(404)
	}
}

func cfgFor(t *testing.T, dir, api string) *tokenConfig {
	return &tokenConfig{AppID: "12345", KeyFile: filepath.Join(dir, "app.pem"), TokenFile: filepath.Join(dir, "token"), API: api,
		Repos: []string{"DalexKraus/davids-brain"}, Refresh: time.Minute, HTTP: http.DefaultClient, Now: time.Now}
}

func TestTokenWrittenAtomicallyWithLimitedScope(t *testing.T) {
	dir := t.TempDir()
	k := writeKey(t, dir)
	f := &fakeGitHub{t: t, pub: &k.PublicKey, nrepos: 1, perms: map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := cfgFor(t, dir, srv.URL)
	if err := c.refreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.TokenFile)
	st, _ := os.Stat(c.TokenFile)
	if string(b) != "ghs_testtoken" || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file %q mode %v", b, st.Mode())
	}
	body := f.posts[0]
	if r, _ := body["repositories"].([]any); len(r) != 1 || r[0] != "davids-brain" {
		t.Fatalf("scope %v", body)
	}
	if p, _ := body["permissions"].(map[string]any); len(p) != 3 || p["contents"] != "write" || p["pull_requests"] != "write" || p["metadata"] != "read" {
		t.Fatalf("permissions %v", body)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".token-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestBroaderTokenAndLooseKeyAreRefused(t *testing.T) {
	dir := t.TempDir()
	k := writeKey(t, dir)
	f := &fakeGitHub{t: t, pub: &k.PublicKey, nrepos: 1, perms: map[string]string{"contents": "write", "administration": "write"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := cfgFor(t, dir, srv.URL)
	if err := c.refreshOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "unexpected permission") {
		t.Fatalf("broader token accepted: %v", err)
	}
	if _, err := os.Stat(c.TokenFile); err == nil {
		t.Fatal("token written despite refusal")
	}
	f.perms = map[string]string{"contents": "write"}
	f.nrepos = 2
	if err := c.refreshOnce(context.Background()); err == nil {
		t.Fatal("wider repository set accepted")
	}
	f.nrepos = 1
	if err := os.Chmod(c.KeyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.refreshOnce(context.Background()); err == nil {
		t.Fatal("world-readable key accepted")
	}
	if err := os.Chmod(c.KeyFile, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := c.refreshOnce(context.Background()); err == nil {
		t.Fatal("group-writable key accepted")
	}
	if err := os.Chmod(c.KeyFile, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := c.refreshOnce(context.Background()); err != nil {
		t.Fatalf("group-readable key (Kubernetes fsGroup) refused: %v", err)
	}
}

func TestValidate(t *testing.T) {
	c := &tokenConfig{AppID: "1", KeyFile: "k", TokenFile: "t", API: "https://api.github.com", Repos: []string{"a/b", "c/d"}}
	if c.validate() == nil {
		t.Fatal("two owners accepted")
	}
	c.Repos = []string{"a/b"}
	c.API = "http://evil.example"
	if c.validate() == nil {
		t.Fatal("plain http API accepted")
	}
	c.API = "https://api.github.com"
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSetupManifestFlow(t *testing.T) {
	dir := t.TempDir()
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/app-manifests/abcdef123456/conversions" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"id":42,"slug":"brain-adapter-x","pem":"-----BEGIN RSA PRIVATE KEY-----\nAA\n-----END RSA PRIVATE KEY-----\n","client_secret":"nope","webhook_secret":"nope"}`)
	}))
	defer gh.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	out := &syncBuf{}
	errc := make(chan error, 1)
	go func() {
		errc <- serveSetup(context.Background(), ln, dir, "brain-adapter-x", gh.URL, "https://github.com", out)
	}()
	base := "http://" + ln.Addr().String()
	res, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(page), "settings/apps/new?state=") || !strings.Contains(string(page), "contents") {
		t.Fatalf("page: %s", page)
	}
	state := string(page)[strings.Index(string(page), "state=")+6:]
	state = state[:strings.Index(state, "\"")]
	if r, _ := http.Get(base + "/callback?code=abcdef123456&state=wrong"); r.StatusCode != 400 {
		t.Fatal("wrong state accepted")
	}
	r, err := http.Get(base + "/callback?" + url.Values{"code": {"abcdef123456"}, "state": {state}}.Encode())
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("callback: %v %v", err, r)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "app.pem"))
	meta, _ := os.ReadFile(filepath.Join(dir, "app.json"))
	if st.Mode().Perm() != 0o600 || strings.Contains(string(meta), "nope") || !strings.Contains(string(meta), "brain-adapter-x[bot]") {
		t.Fatalf("stored %v %s", st.Mode(), meta)
	}
	if !strings.Contains(out.String(), "/apps/brain-adapter-x/installations/new") {
		t.Fatalf("no install link: %s", out.String())
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
