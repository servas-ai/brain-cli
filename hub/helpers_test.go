package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"k8s.io/apimachinery/pkg/runtime"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	testIssuer   = "https://access.servas.ai"
	testResource = "https://brain.servas.ai/mcp"
	testSub      = "usr_ALICE"
	testTenant   = "tnt_ORG"
	testConn     = "ogr_01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

// ---- fake token issuer ---------------------------------------------------------

type fakeIssuer struct {
	priv ed25519.PrivateKey
	srv  *httptest.Server
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeIssuer{priv: priv}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub)}}})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) mint(over map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": testIssuer, "aud": testResource, "sub": testSub, "client_id": "https://claude.ai/client.json",
		"scope": "brain", "tnt": testTenant, "gid": testConn, "rid": "res_X", "jti": "j" + strconv.FormatInt(now, 36) + strconv.Itoa(int(time.Now().UnixNano()%1000)),
		"iat": now, "exp": now + 300}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	in := enc(map[string]string{"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"}) + "." + enc(c)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.priv, []byte(in)))
}

// ---- fake GitHub ---------------------------------------------------------------

type fakeGitHub struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	mu        sync.Mutex
	userInst  []int64
	repos     map[int64][]Repo
	listInTok bool // installation token answer carries "repositories"
	failToken bool
	tokenReqs int
	// userRepos, when set for an installation, is what the USER token sees there
	// (with its permissions). Otherwise the user sees repos[id], all with push.
	userRepos map[int64][]Repo
	// accounts: who owns an installation (GET /app/installations/{id}).
	accounts map[int64]fakeAccount
	// tokenBodies are the decoded POST bodies of the access_tokens calls.
	tokenBodies []fakeTokenBody
}

type fakeAccount struct{ Login, Type string }

type fakeTokenBody struct {
	InstallationID int64
	Repositories   []string
	Permissions    map[string]string
	hasRepos       bool
}

// pushRepo / pullRepo build a repo with the user's permission on it.
func pushRepo(full string, topics ...string) Repo {
	r := Repo{FullName: full, Topics: topics}
	r.Permissions.Push, r.Permissions.Pull = true, true
	return r
}

func pullRepo(full string, topics ...string) Repo {
	r := Repo{FullName: full, Topics: topics}
	r.Permissions.Pull = true
	return r
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGitHub{key: key, userInst: []int64{777}, repos: map[int64][]Repo{777: {{FullName: "alice/brain"}}},
		userRepos: map[int64][]Repo{}, accounts: map[int64]fakeAccount{777: {"alice", "User"}}}
	m := http.NewServeMux()
	m.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostFormValue("client_id") != "Iv1.client" || r.PostFormValue("client_secret") != "shh" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.PostFormValue("code") == "good":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "ghu_access", "refresh_token": "ghr_refresh", "expires_in": 28800, "refresh_token_expires_in": 15897600})
		case r.PostFormValue("grant_type") == "refresh_token" && r.PostFormValue("refresh_token") == "ghr_refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "ghu_access2", "refresh_token": "ghr_refresh2", "expires_in": 28800, "refresh_token_expires_in": 15897600})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "bad_verification_code", "error_description": "nope"})
		}
	})
	m.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghu_access" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "alice", "id": 4242})
	})
	m.HandleFunc("GET /user/installations", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghu_access" {
			w.WriteHeader(401)
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		var l []map[string]any
		for _, id := range g.userInst {
			l = append(l, map[string]any{"id": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(l), "installations": l})
	})
	m.HandleFunc("GET /user/installations/{id}/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghu_access" {
			w.WriteHeader(401)
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		g.mu.Lock()
		defer g.mu.Unlock()
		listed := false
		for _, i := range g.userInst {
			listed = listed || i == id
		}
		if !listed {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		list, ok := g.userRepos[id]
		if !ok {
			for _, rp := range g.repos[id] {
				list = append(list, pushRepo(rp.FullName, rp.Topics...))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(list), "repositories": list})
	})
	m.HandleFunc("GET /app/installations/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, err := jwt.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), func(*jwt.Token) (any, error) { return &g.key.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("12345"), jwt.WithExpirationRequired())
		if err != nil {
			w.WriteHeader(401)
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		g.mu.Lock()
		acc, ok := g.accounts[id]
		g.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "account": map[string]any{"login": acc.Login, "type": acc.Type}})
	})
	m.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.tokenReqs++
		fail := g.failToken
		g.mu.Unlock()
		_, err := jwt.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), func(*jwt.Token) (any, error) { return &g.key.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("12345"), jwt.WithExpirationRequired())
		if err != nil {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"bad jwt"}`))
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		g.mu.Lock()
		repos, ok := g.repos[id]
		withRepos := g.listInTok
		g.mu.Unlock()
		if !ok || fail {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		var body struct {
			Permissions  map[string]string `json:"permissions"`
			Repositories *[]string         `json:"repositories"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Permissions["contents"] != "write" || body.Permissions["pull_requests"] != "write" || body.Permissions["metadata"] != "read" {
			w.WriteHeader(422)
			return
		}
		rec := fakeTokenBody{InstallationID: id, Permissions: body.Permissions}
		if body.Repositories != nil {
			rec.hasRepos, rec.Repositories = true, *body.Repositories
		}
		g.mu.Lock()
		g.tokenBodies = append(g.tokenBodies, rec)
		g.mu.Unlock()
		out := map[string]any{"token": "ghs_inst_" + r.PathValue("id"), "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		if rec.hasRepos {
			// like GitHub: a restricted token lists exactly its repositories; a name
			// outside the installation is a 422
			var rs []map[string]string
			for _, name := range rec.Repositories {
				found := ""
				for _, rp := range repos {
					if _, n, _ := strings.Cut(rp.FullName, "/"); n == name {
						found = rp.FullName
					}
				}
				if found == "" {
					w.WriteHeader(422)
					_, _ = w.Write([]byte(`{"message":"repository not in installation"}`))
					return
				}
				rs = append(rs, map[string]string{"full_name": found})
			}
			out["repositories"] = rs
		} else if withRepos {
			var rs []map[string]string
			for _, rp := range repos {
				rs = append(rs, map[string]string{"full_name": rp.FullName})
			}
			out["repositories"] = rs
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(out)
	})
	m.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ghs_inst_")
		if !ok {
			w.WriteHeader(401)
			return
		}
		n, _ := strconv.ParseInt(id, 10, 64)
		g.mu.Lock()
		defer g.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(g.repos[n]), "repositories": g.repos[n]})
	})
	g.srv = httptest.NewServer(m)
	t.Cleanup(g.srv.Close)
	return g
}

// ---- fake pod (MCP echo with SSE) ------------------------------------------------

type fakePod struct {
	srv     *httptest.Server
	mu      sync.Mutex
	headers http.Header
	body    string
	query   string
	release chan struct{}
}

func newFakePod(t *testing.T) *fakePod {
	p := &fakePod{release: make(chan struct{})}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.headers, p.body, p.query = r.Header.Clone(), string(b), r.URL.RawQuery
		p.mu.Unlock()
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			fl := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: one\n\n")
			fl.Flush()
			select {
			case <-p.release:
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, "data: two\n\n")
			fl.Flush()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "pod-session-1")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"echo": string(b), "session_seen": r.Header.Get("Mcp-Session-Id")}})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakePod) lastHeaders() http.Header {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.headers
}

// ---- environment -----------------------------------------------------------------

type testEnv struct {
	t     *testing.T
	srv   *Server
	pub   *httptest.Server
	intl  *httptest.Server
	gh    *fakeGitHub
	pod   *fakePod
	iss   *fakeIssuer
	cs    *fake.Clientset
	log   *bytes.Buffer
	nowMu sync.Mutex
	now   time.Time
}

type envOpt struct{ notReady bool }

func newEnv(t *testing.T, opts ...envOpt) *testEnv {
	e := &testEnv{t: t, gh: newFakeGitHub(t), pod: newFakePod(t), iss: newFakeIssuer(t), cs: fake.NewSimpleClientset(), log: &bytes.Buffer{}, now: time.Now()}
	notReady := len(opts) > 0 && opts[0].notReady
	if !notReady {
		e.cs.PrependReactor("*", "deployments", func(a k8stesting.Action) (bool, runtime.Object, error) {
			switch act := a.(type) {
			case k8stesting.CreateAction:
				act.GetObject().(*appsv1.Deployment).Status.ReadyReplicas = 1
			case k8stesting.UpdateAction:
				act.GetObject().(*appsv1.Deployment).Status.ReadyReplicas = 1
			}
			return false, nil, nil
		})
	}
	cfg := &Config{PublicBase: "https://brain.servas.ai", ResourceURI: testResource, Scope: "brain", TokenIssuer: testIssuer, AuthServer: testIssuer,
		JWKSURL: e.iss.srv.URL, AppID: "12345", AppSlug: "fintaro-brain", ClientID: "Iv1.client", ClientSecret: "shh",
		PodImage: "harbor.servas.ai/brain/brain-server:abc1234", Namespace: "brain", HubInternalURL: "http://brain-hub.brain.svc.cluster.local:8081",
		GitHubAPI: e.gh.srv.URL, GitHubWeb: e.gh.srv.URL, ReadyTimeout: 25 * time.Second}
	gh := &GitHub{AppID: "12345", ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Key: e.gh.key, API: cfg.GitHubAPI, Web: cfg.GitHubWeb}
	store := NewStore(e.cs, "brain")
	starter := NewStarter(e.cs, "brain", cfg.PodImage, cfg.HubInternalURL)
	starter.ReadyTimeout, starter.Poll = 300*time.Millisecond, 10*time.Millisecond
	e.srv = New(cfg, gh, store, starter, log.New(e.log, "", 0))
	e.srv.Now = func() time.Time { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.now }
	e.srv.PodURL = func(string) *url.URL { u, _ := url.Parse(e.pod.srv.URL + "/mcp"); return u }
	e.pub = httptest.NewServer(e.srv.PublicHandler())
	e.intl = httptest.NewServer(e.srv.InternalHandler())
	t.Cleanup(e.pub.Close)
	t.Cleanup(e.intl.Close)
	return e
}

func (e *testEnv) advance(d time.Duration) { e.nowMu.Lock(); e.now = e.now.Add(d); e.nowMu.Unlock() }

// register stores a registration and ensures the pod objects.
func (e *testEnv) register() (*Registration, string) {
	e.t.Helper()
	r := &Registration{Sub: testSub, Tenant: testTenant, InstallationID: 777, GitHubLogin: "alice", GitHubUserID: 4242, MainRepo: "alice/brain", CreatedAt: time.Now().UTC(), RefreshToken: "ghr_refresh"}
	r.ID = PersonID(r.Tenant, r.Sub)
	if err := e.srv.Store.Save(bg(), r); err != nil {
		e.t.Fatal(err)
	}
	if err := e.srv.Starter.Ensure(bg(), r); err != nil {
		e.t.Fatal(err)
	}
	sec, err := e.srv.Starter.PodSecret(bg(), r.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return r, sec
}

// registerScoped is register with an explicit repo scope (a registration made
// after the repo scope fix).
func (e *testEnv) registerScoped(repos ...string) (*Registration, string) {
	e.t.Helper()
	r := &Registration{Sub: testSub, Tenant: testTenant, InstallationID: 777, GitHubLogin: "alice", GitHubUserID: 4242, MainRepo: repos[0], Repos: repos, CreatedAt: time.Now().UTC(), RefreshToken: "ghr_refresh"}
	r.ID = PersonID(r.Tenant, r.Sub)
	if err := e.srv.Store.Save(bg(), r); err != nil {
		e.t.Fatal(err)
	}
	if err := e.srv.Starter.Ensure(bg(), r); err != nil {
		e.t.Fatal(err)
	}
	sec, err := e.srv.Starter.PodSecret(bg(), r.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return r, sec
}

// githubToken calls the internal /internal/github-token as the pod does.
func (e *testEnv) githubToken(id, secret string) (*http.Response, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.intl.URL+"/internal/github-token", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Brain-Id", id)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

// rpc posts one JSON-RPC request to /mcp.
func (e *testEnv) rpc(token string, hdr map[string]string, method string, params any) (*http.Response, []byte) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest("POST", e.pub.URL+"/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

func (e *testEnv) get(path string) (*http.Response, string) {
	e.t.Helper()
	res, err := http.Get(e.pub.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

// connectLinkToken asks for the connect tool and returns the one-time token.
func (e *testEnv) connectLinkToken() string {
	e.t.Helper()
	_, b := e.rpc(e.iss.mint(nil), nil, "tools/call", map[string]any{"name": "connect", "arguments": map[string]any{}})
	i := strings.Index(string(b), "https://brain.servas.ai/connect/")
	if i < 0 {
		e.t.Fatalf("no connect link in %s", b)
	}
	rest := string(b)[i+len("https://brain.servas.ai/connect/"):]
	end := strings.IndexAny(rest, " \"\\")
	return rest[:end]
}

func setupURL(state, inst, code string) string {
	return "/github/setup?installation_id=" + inst + "&setup_action=install&state=" + url.QueryEscape(state) + "&code=" + code
}

func readLine(t *testing.T, br *bufio.Reader, within time.Duration) string {
	t.Helper()
	type r struct {
		s   string
		err error
	}
	c := make(chan r, 1)
	go func() { s, err := br.ReadString('\n'); c <- r{s, err} }()
	select {
	case x := <-c:
		if x.err != nil {
			t.Fatalf("read: %v", x.err)
		}
		return strings.TrimRight(x.s, "\r\n")
	case <-time.After(within):
		t.Fatal("timeout waiting for line")
		return ""
	}
}

func bg() context.Context { return context.Background() }

func mustJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("json %q: %v", b, err)
	}
}

var _ = fmt.Sprint

func decodeSeg(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
