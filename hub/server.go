package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/servas-ai/accessone/sdk/go/aogrant"
	"github.com/servas-ai/accessone/sdk/go/aoresource"
)

const brainCellTopic = "brain-cell"

// Server is the hub: public handler (port 8080) and internal handler (8081).
type Server struct {
	Cfg      *Config
	Verifier *aoresource.Verifier
	GH       *GitHub
	Store    *Store
	Starter  *Starter
	Log      *log.Logger
	// PodURL returns the MCP endpoint of a person's pod.
	PodURL func(id string) *url.URL
	// Transport is used for the proxy to pods (nil: a tuned default).
	Transport http.RoundTripper
	Now       func() time.Time

	connect *tokenStore[connectToken]
	pending *tokenStore[pendingMain]
	proxy   *proxy
}

// pendingMain is a finished GitHub authorisation waiting for the repo choice.
type pendingMain struct {
	Reg   Registration
	Repos []string
}

// New wires a server. now may be nil.
func New(cfg *Config, gh *GitHub, store *Store, starter *Starter, logger *log.Logger) *Server {
	v := aoresource.NewVerifier(cfg.TokenIssuer, cfg.ResourceURI, cfg.Scope, nil)
	v.AcceptedIssuers = cfg.AcceptedIssuers
	if cfg.JWKSURL != "" {
		v.Keys = &aogrant.KeyCache{Fetch: aoresource.JWKSFetcher(nil, cfg.JWKSURL)}
	}
	if logger == nil {
		logger = log.Default()
	}
	s := &Server{Cfg: cfg, Verifier: v, GH: gh, Store: store, Starter: starter, Log: logger, Now: time.Now}
	s.PodURL = func(id string) *url.URL {
		return &url.URL{Scheme: "http", Host: podName(id) + "." + cfg.Namespace + ".svc.cluster.local:8080", Path: "/mcp"}
	}
	s.connect = newTokenStore[connectToken](func() time.Time { return s.Now() })
	s.pending = newTokenStore[pendingMain](func() time.Time { return s.Now() })
	s.proxy = newProxy(s)
	return s
}

// PublicHandler serves port 8080.
func (s *Server) PublicHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/mcp", s.handleMCP)
	m.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleMetadata)
	m.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleMetadata)
	m.HandleFunc("GET /connect/{token}", s.handleConnect)
	m.HandleFunc("GET /github/setup", s.handleSetup)
	m.HandleFunc("POST /github/main", s.handleMain)
	m.HandleFunc("GET /icon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write([]byte(iconSVG))
	})
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		writePage(w, 200, page{Title: "Brain", Lines: []string{"Das Brain für deine Agenten. Verbinde es in Macro über „Brain verbinden“."}})
	})
	return s.accessLog(m)
}

// InternalHandler serves port 8081 (cluster internal only).
func (s *Server) InternalHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /internal/github-token", s.handleGitHubToken)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	return s.accessLog(m)
}

func (s *Server) handleMetadata(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 s.Cfg.ResourceURI,
		"authorization_servers":    []string{s.Cfg.AuthServer},
		"scopes_supported":         []string{s.Cfg.Scope},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "Brain",
	})
}

// ---- Interface 2: pod -> hub -------------------------------------------------

func (s *Server) handleGitHubToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.Header.Get("X-Brain-Id")
	secret, err := s.Starter.PodSecret(r.Context(), id)
	if errors.Is(err, ErrNotRegistered) {
		jsonError(w, 404, "unknown id")
		return
	}
	if err != nil {
		s.Log.Printf("internal token: pod secret %s: %v", id, err)
		jsonError(w, 502, "cluster error")
		return
	}
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if bearer == "" || subtle.ConstantTimeCompare([]byte(bearer), []byte(secret)) != 1 {
		jsonError(w, 401, "unauthorized")
		return
	}
	reg, err := s.Store.GetByID(r.Context(), id)
	if errors.Is(err, ErrNotRegistered) {
		jsonError(w, 404, "unknown id")
		return
	}
	if err != nil {
		s.Log.Printf("internal token: registration %s: %v", id, err)
		jsonError(w, 502, "cluster error")
		return
	}
	scope := reg.Repos
	if len(scope) == 0 {
		// Legacy registration (made before the repo scope existed): its token would
		// cover every repository of the installation. That is only safe when the
		// installation belongs to the person's own user account.
		acc, err := s.GH.InstallationAccount(r.Context(), reg.InstallationID)
		if errors.Is(err, ErrGitHubNotConfigured) {
			jsonError(w, 503, "github app not configured")
			return
		}
		if err != nil {
			s.Log.Printf("internal token: installation account for %s: %v", id, err)
			jsonError(w, 502, "github error")
			return
		}
		if acc.Type != "User" || !strings.EqualFold(acc.Login, reg.GitHubLogin) {
			s.Log.Printf("internal token: legacy registration %s (%s) on installation %d of %s %s: reconnect required", id, reg.GitHubLogin, reg.InstallationID, acc.Type, acc.Login)
			jsonError(w, 403, "reconnect required")
			return
		}
	}
	tok, err := s.GH.InstallationToken(r.Context(), reg.InstallationID, scope)
	if errors.Is(err, ErrGitHubNotConfigured) {
		jsonError(w, 503, "github app not configured")
		return
	}
	if err != nil {
		s.Log.Printf("internal token: github for %s: %v", id, err)
		jsonError(w, 502, "github error")
		return
	}
	repos := tok.Repositories
	if repos == nil {
		repos = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token": tok.Token, "expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339), "repositories": repos})
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ---- connect flow ------------------------------------------------------------

func (s *Server) newConnectLink(tnt, sub string) string {
	return s.Cfg.PublicBase + "/connect/" + s.connect.put(connectToken{Tenant: tnt, Sub: sub})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	if !s.GH.Configured() {
		notConfiguredPage(w)
		return
	}
	if _, ok := s.connect.peek(tok); !ok {
		writePage(w, http.StatusGone, page{Title: "Link abgelaufen", Lines: []string{"Dieser Link ist abgelaufen oder wurde schon benutzt.", "Frag deinen Agenten nochmal nach dem Brain, dann bekommst du einen neuen Link."}})
		return
	}
	writePage(w, 200, page{
		Title:  "Brain verbinden",
		Lines:  []string{"Verbinde dein Brain-Repo auf GitHub. Die App sieht nur die Repos, die du bei der Installation auswählst."},
		Button: &pageLink{URL: "https://github.com/apps/" + url.PathEscape(s.Cfg.AppSlug) + "/installations/new?state=" + url.QueryEscape(tok), Label: "Mit GitHub verbinden"},
		Link:   &pageLink{URL: "https://github.com/new?template_owner=servas-ai&template_name=brain", Label: "Noch kein Brain? Aus der Vorlage anlegen"},
	})
}

// notConfiguredPage answers a human while the GitHub App is not set up. 200 on
// purpose: the edge replaces every 5xx body with its maintenance page.
func notConfiguredPage(w http.ResponseWriter) {
	writePage(w, 200, page{Title: "Brain ist noch nicht bereit", Lines: []string{"Brain ist noch nicht fertig eingerichtet: Die Verbindung zu GitHub fehlt noch. Versuch es später noch einmal."}})
}

func failPage(w http.ResponseWriter, status int, msg string) {
	writePage(w, status, page{Title: "Das hat nicht geklappt", Lines: []string{msg, "Frag deinen Agenten nochmal nach dem Brain, dann bekommst du einen neuen Link."}})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state, code, action := q.Get("state"), q.Get("code"), q.Get("setup_action")
	if action == "request" {
		writePage(w, 200, page{Title: "Anfrage gesendet", Lines: []string{"Die Organisation muss die Installation noch freigeben.", "Danach öffnest du den Link aus deinem Agenten nochmal."}})
		return
	}
	if !s.GH.Configured() {
		notConfiguredPage(w)
		return
	}
	inst, err := strconv.ParseInt(q.Get("installation_id"), 10, 64)
	if err != nil || inst <= 0 || code == "" || state == "" {
		failPage(w, 400, "Die Antwort von GitHub war unvollständig.")
		return
	}
	ct, ok := s.connect.take(state)
	if !ok {
		failPage(w, http.StatusGone, "Der Link ist abgelaufen oder wurde schon benutzt.")
		return
	}
	ctx := r.Context()
	ut, err := s.GH.ExchangeCode(ctx, code)
	if err != nil {
		s.Log.Printf("setup: code exchange: %v", err)
		failPage(w, http.StatusBadGateway, "GitHub hat die Anmeldung nicht bestätigt.")
		return
	}
	user, err := s.GH.User(ctx, ut.Access)
	if err != nil {
		s.Log.Printf("setup: user: %v", err)
		failPage(w, http.StatusBadGateway, "GitHub hat dein Konto nicht herausgegeben.")
		return
	}
	insts, err := s.GH.UserInstallations(ctx, ut.Access)
	if err != nil {
		s.Log.Printf("setup: installations: %v", err)
		failPage(w, http.StatusBadGateway, "GitHub hat deine Installationen nicht herausgegeben.")
		return
	}
	owns := false
	for _, id := range insts {
		if id == inst {
			owns = true
		}
	}
	if !owns {
		s.Log.Printf("setup: installation %d is not accessible for %s (%s)", inst, user.Login, ct.Sub)
		failPage(w, http.StatusForbidden, "Diese Installation gehört nicht zu deinem GitHub-Konto.")
		return
	}
	// Only what the person may use themself: the repos of the installation the
	// user token can see, with push access. Never the installation token's view
	// (that is every repo of the installation, also those of other people).
	repos, err := s.GH.UserInstallationRepos(ctx, ut.Access, inst)
	if err != nil {
		s.Log.Printf("setup: repos: %v", err)
		failPage(w, http.StatusBadGateway, "GitHub hat die Repos nicht herausgegeben.")
		return
	}
	var allowed, candidates []string
	for _, rp := range repos {
		if !rp.Permissions.Push {
			continue
		}
		allowed = append(allowed, rp.FullName)
		if !rp.HasTopic(brainCellTopic) {
			candidates = append(candidates, rp.FullName)
		}
	}
	reg := Registration{Sub: ct.Sub, Tenant: ct.Tenant, InstallationID: inst, GitHubLogin: user.Login, GitHubUserID: user.ID, Repos: allowed,
		CreatedAt: s.Now().UTC(), RefreshToken: ut.Refresh}
	switch len(candidates) {
	case 0:
		writePage(w, 200, page{Title: "Kein Brain gefunden", Lines: []string{"In dieser Installation gibt es kein Repo für dein Brain, auf das du Schreibzugriff hast.", "Lege eines aus der Vorlage an, gib der App Zugriff darauf und stell sicher, dass du Schreibrechte darauf hast."},
			Link: &pageLink{URL: "https://github.com/new?template_owner=servas-ai&template_name=brain", Label: "Aus der Vorlage anlegen"}})
	case 1:
		reg.MainRepo = candidates[0]
		s.finish(w, r, &reg)
	default:
		p := page{Title: "Brain wählen", Choose: &struct {
			Pending string
			Repos   []string
		}{Pending: s.pending.put(pendingMain{Reg: reg, Repos: candidates}), Repos: candidates}}
		writePage(w, 200, p)
	}
}

func (s *Server) handleMain(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		failPage(w, 400, "Die Eingabe war ungültig.")
		return
	}
	pm, ok := s.pending.take(r.PostFormValue("pending"))
	if !ok {
		failPage(w, http.StatusGone, "Die Auswahl ist abgelaufen oder wurde schon benutzt.")
		return
	}
	repo := r.PostFormValue("repo")
	found := false
	for _, c := range pm.Repos {
		if c == repo {
			found = true
		}
	}
	if !found {
		failPage(w, 400, "Dieses Repo gehört nicht zur Installation.")
		return
	}
	pm.Reg.MainRepo = repo
	s.finish(w, r, &pm.Reg)
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, reg *Registration) {
	reg.ID = PersonID(reg.Tenant, reg.Sub)
	if err := s.Store.Save(r.Context(), reg); err != nil {
		s.Log.Printf("setup: save registration %s: %v", reg.ID, err)
		failPage(w, http.StatusInternalServerError, "Die Verbindung konnte nicht gespeichert werden.")
		return
	}
	if err := s.Starter.Ensure(r.Context(), reg); err != nil {
		// Registration is stored; the next call (or the periodic ensure) retries.
		s.Log.Printf("setup: ensure pod %s: %v", reg.ID, err)
	}
	s.Log.Printf("registered %s (%s) installation %d repo %s", reg.ID, reg.GitHubLogin, reg.InstallationID, reg.MainRepo)
	writePage(w, 200, page{Title: "Fertig", Lines: []string{"Fertig. Du kannst dieses Fenster schließen."}})
}

// RunEnsureAll ensures pods for every registration (hub start, periodic).
func (s *Server) RunEnsureAll(ctx context.Context) {
	regs, err := s.Store.List(ctx)
	if err != nil {
		s.Log.Printf("ensure-all: list: %v", err)
		return
	}
	for id, err := range s.Starter.EnsureAll(ctx, regs) {
		s.Log.Printf("ensure-all: %s: %v", id, err)
	}
	s.Log.Printf("ensure-all: %d registration(s) checked", len(regs))
}
