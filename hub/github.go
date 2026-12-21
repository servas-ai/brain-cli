package hub

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// GitHub is a small hand-written client for the parts of the GitHub App API
// the hub needs. It never logs or returns tokens in errors.
type GitHub struct {
	AppID, ClientID, ClientSecret string
	Key                           *rsa.PrivateKey
	API, Web                      string
	HTTP                          *http.Client
	Now                           func() time.Time
	// Err is set when the App configuration is unusable (placeholder key, missing
	// file). Every GitHub call then fails with ErrGitHubNotConfigured.
	Err error
}

// ErrGitHubNotConfigured is returned by every GitHub call while the App
// private key is missing or invalid.
var ErrGitHubNotConfigured = errors.New("github: App is not configured (private key missing or invalid)")

// Configured reports whether GitHub calls can work.
func (g *GitHub) Configured() bool { return g.Err == nil && g.Key != nil }

func (g *GitHub) ready() error {
	if !g.Configured() {
		return ErrGitHubNotConfigured
	}
	return nil
}

// NewGitHubOrStub is NewGitHub, but an unusable key yields a client whose calls
// fail with ErrGitHubNotConfigured, plus the reason for one log line.
func NewGitHubOrStub(c *Config) (*GitHub, error) {
	g, err := NewGitHub(c)
	if err != nil {
		return &GitHub{AppID: c.AppID, ClientID: c.ClientID, ClientSecret: c.ClientSecret, API: c.GitHubAPI, Web: c.GitHubWeb, Err: err}, err
	}
	return g, nil
}

// NewGitHub builds the client from the config and the App private key file.
func NewGitHub(c *Config) (*GitHub, error) {
	b, err := os.ReadFile(c.AppKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read GitHub App key: %w", err)
	}
	key, err := ParseRSAKey(b)
	if err != nil {
		return nil, err
	}
	return &GitHub{AppID: c.AppID, ClientID: c.ClientID, ClientSecret: c.ClientSecret, Key: key, API: c.GitHubAPI, Web: c.GitHubWeb}, nil
}

// ParseRSAKey reads a PKCS#1 or PKCS#8 PEM private key.
func ParseRSAKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("GitHub App key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("GitHub App key is neither PKCS#1 nor PKCS#8")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("GitHub App key is not RSA")
	}
	return rk, nil
}

func (g *GitHub) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *GitHub) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// AppJWT signs the short-lived JWT that authenticates as the App.
func (g *GitHub) AppJWT() (string, error) {
	now := g.now()
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    g.AppID,
		IssuedAt:  jwt.NewNumericDate(now.Add(-60 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
	})
	return t.SignedString(g.Key)
}

// APIError is a GitHub answer that was not a success.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("github: HTTP %d: %s", e.Status, e.Message) }

func (g *GitHub) do(ctx context.Context, method, base, path string, bearer string, form url.Values, out any) error {
	if err := g.ready(); err != nil {
		return err
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "brain-hub")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := g.client().Do(req)
	if err != nil {
		return errors.New("github: request failed")
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode/100 != 2 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &m)
		return &APIError{Status: res.StatusCode, Message: m.Message}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("github: malformed answer")
		}
	}
	return nil
}

// InstallationToken is a GitHub App installation access token.
type InstallationToken struct {
	Token        string
	ExpiresAt    time.Time
	Repositories []string // owner/name
}

// InstallationToken mints a one hour token for the installation, limited to
// contents:write, pull_requests:write and metadata:read. A non-empty repos
// (owner/name) restricts the token to exactly those repositories; nil or empty
// means every repository of the installation.
func (g *GitHub) InstallationToken(ctx context.Context, installationID int64, repos []string) (*InstallationToken, error) {
	if err := g.ready(); err != nil {
		return nil, err
	}
	jw, err := g.AppJWT()
	if err != nil {
		return nil, errors.New("github: cannot sign App JWT")
	}
	body := map[string]any{"permissions": map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}}
	if len(repos) > 0 {
		names := make([]string, 0, len(repos))
		for _, r := range repos {
			_, name, ok := strings.Cut(r, "/")
			if !ok || name == "" {
				return nil, errors.New("github: malformed repository name")
			}
			names = append(names, name)
		}
		body["repositories"] = names
	}
	reqBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.API+"/app/installations/"+strconv.FormatInt(installationID, 10)+"/access_tokens", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "brain-hub")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+jw)
	res, err := g.client().Do(req)
	if err != nil {
		return nil, errors.New("github: request failed")
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode/100 != 2 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &m)
		return nil, &APIError{Status: res.StatusCode, Message: m.Message}
	}
	var out struct {
		Token        string    `json:"token"`
		ExpiresAt    time.Time `json:"expires_at"`
		Repositories []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	if json.Unmarshal(data, &out) != nil || out.Token == "" {
		return nil, errors.New("github: malformed installation token answer")
	}
	t := &InstallationToken{Token: out.Token, ExpiresAt: out.ExpiresAt}
	switch {
	case len(out.Repositories) > 0:
		for _, r := range out.Repositories {
			t.Repositories = append(t.Repositories, r.FullName)
		}
	case len(repos) > 0:
		// restricted token: it covers exactly what was asked for
		t.Repositories = append(t.Repositories, repos...)
	default:
		all, err := g.InstallationRepos(ctx, out.Token)
		if err != nil {
			return nil, err
		}
		for _, r := range all {
			t.Repositories = append(t.Repositories, r.FullName)
		}
	}
	return t, nil
}

// InstallationAccount is the account an installation belongs to.
type InstallationAccount struct {
	Login string
	Type  string // "User" or "Organization"
}

// InstallationAccount asks GitHub (as the App) whom an installation belongs to.
func (g *GitHub) InstallationAccount(ctx context.Context, installationID int64) (*InstallationAccount, error) {
	if err := g.ready(); err != nil {
		return nil, err
	}
	jw, err := g.AppJWT()
	if err != nil {
		return nil, errors.New("github: cannot sign App JWT")
	}
	var out struct {
		Account struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
	}
	if err := g.do(ctx, http.MethodGet, g.API, "/app/installations/"+strconv.FormatInt(installationID, 10), jw, nil, &out); err != nil {
		return nil, err
	}
	if out.Account.Login == "" || out.Account.Type == "" {
		return nil, errors.New("github: malformed installation answer")
	}
	return &InstallationAccount{Login: out.Account.Login, Type: out.Account.Type}, nil
}

// Repo is a repository of an installation.
type Repo struct {
	FullName    string   `json:"full_name"`
	Topics      []string `json:"topics"`
	Permissions struct {
		Admin bool `json:"admin"`
		Push  bool `json:"push"`
		Pull  bool `json:"pull"`
	} `json:"permissions"`
}

// HasTopic reports whether the repository carries the GitHub topic.
func (r Repo) HasTopic(t string) bool {
	for _, x := range r.Topics {
		if x == t {
			return true
		}
	}
	return false
}

// InstallationRepos lists the repositories an installation token can see.
func (g *GitHub) InstallationRepos(ctx context.Context, installationToken string) ([]Repo, error) {
	var all []Repo
	for page := 1; page <= 20; page++ {
		var out struct {
			Repositories []Repo `json:"repositories"`
		}
		if err := g.do(ctx, http.MethodGet, g.API, "/installation/repositories?per_page=100&page="+strconv.Itoa(page), installationToken, nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Repositories...)
		if len(out.Repositories) < 100 {
			break
		}
	}
	return all, nil
}

// UserInstallationRepos lists the repositories of an installation the user
// themself can access (GET /user/installations/{id}/repositories). GitHub
// answers with the intersection of the installation's repositories and the
// user's own access, including the user's permissions per repository.
func (g *GitHub) UserInstallationRepos(ctx context.Context, userToken string, installationID int64) ([]Repo, error) {
	var all []Repo
	for page := 1; page <= 20; page++ {
		var out struct {
			Repositories []Repo `json:"repositories"`
		}
		path := "/user/installations/" + strconv.FormatInt(installationID, 10) + "/repositories?per_page=100&page=" + strconv.Itoa(page)
		if err := g.do(ctx, http.MethodGet, g.API, path, userToken, nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Repositories...)
		if len(out.Repositories) < 100 {
			break
		}
	}
	return all, nil
}

// UserToken is the answer of the OAuth code exchange / refresh (expiring tokens).
type UserToken struct {
	Access       string
	Refresh      string
	ExpiresIn    time.Duration
	RefreshUntil time.Duration
}

type tokenAnswer struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshExpiresIn int64  `json:"refresh_token_expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (g *GitHub) tokenCall(ctx context.Context, form url.Values) (*UserToken, error) {
	if err := g.ready(); err != nil {
		return nil, err
	}
	form.Set("client_id", g.ClientID)
	form.Set("client_secret", g.ClientSecret)
	var a tokenAnswer
	if err := g.do(ctx, http.MethodPost, g.Web, "/login/oauth/access_token", "", form, &a); err != nil {
		return nil, err
	}
	if a.Error != "" {
		return nil, &APIError{Status: 400, Message: a.Error}
	}
	if a.AccessToken == "" {
		return nil, errors.New("github: no access token in answer")
	}
	return &UserToken{Access: a.AccessToken, Refresh: a.RefreshToken,
		ExpiresIn: time.Duration(a.ExpiresIn) * time.Second, RefreshUntil: time.Duration(a.RefreshExpiresIn) * time.Second}, nil
}

// ExchangeCode turns the OAuth code of the installation redirect into a user token.
func (g *GitHub) ExchangeCode(ctx context.Context, code string) (*UserToken, error) {
	return g.tokenCall(ctx, url.Values{"code": {code}})
}

// RefreshUser exchanges a refresh token for a new user token (the refresh
// token rotates; the caller must store the new one).
func (g *GitHub) RefreshUser(ctx context.Context, refresh string) (*UserToken, error) {
	return g.tokenCall(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
}

// User is the GitHub account behind a user token.
type User struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

// User fetches the authenticated user.
func (g *GitHub) User(ctx context.Context, userToken string) (*User, error) {
	var u User
	if err := g.do(ctx, http.MethodGet, g.API, "/user", userToken, nil, &u); err != nil {
		return nil, err
	}
	if u.Login == "" || u.ID == 0 {
		return nil, errors.New("github: malformed user answer")
	}
	return &u, nil
}

// UserInstallations lists the installations of this App the user can access.
func (g *GitHub) UserInstallations(ctx context.Context, userToken string) ([]int64, error) {
	var ids []int64
	for page := 1; page <= 20; page++ {
		var out struct {
			Installations []struct {
				ID int64 `json:"id"`
			} `json:"installations"`
		}
		if err := g.do(ctx, http.MethodGet, g.API, "/user/installations?per_page=100&page="+strconv.Itoa(page), userToken, nil, &out); err != nil {
			return nil, err
		}
		for _, i := range out.Installations {
			ids = append(ids, i.ID)
		}
		if len(out.Installations) < 100 {
			break
		}
	}
	return ids, nil
}
