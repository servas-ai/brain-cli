// Package hub is the public entry point of "Brain for agents": it verifies
// SyncLogin resource tokens, lets people connect their GitHub Brain, starts one
// pod per person and reverse-proxies MCP to it. See bau/DESIGN.md.
package hub

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config is the hub configuration (environment, see LoadConfig).
type Config struct {
	PublicBase  string // https://brain.servas.ai
	ResourceURI string // exact registered resource URI, the token audience
	Scope       string // required token scope
	// TokenIssuer is the exact "iss" SyncLogin puts into resource tokens.
	// Live today: https://access.servas.ai (docs/oauth-resources.md in accessone,
	// pinned by ACCESSONE_RESOURCE_TOKEN_ISSUER, identical on every SyncLogin host).
	TokenIssuer     string
	AcceptedIssuers []string // further exact issuers (dual acceptance during a move)
	AuthServer      string   // authorization server URL published in the RFC 9728 metadata
	JWKSURL         string   // optional override (default TokenIssuer/.well-known/jwks.json)

	AppID, AppSlug, ClientID, ClientSecret, AppKeyFile string

	PodImage       string
	Namespace      string
	HubInternalURL string // how pods reach the internal port

	Listen         string
	InternalListen string
	GitHubAPI      string // https://api.github.com
	GitHubWeb      string // https://github.com

	ReadyTimeout time.Duration
}

// LoadConfig reads the environment (getenv is os.Getenv in production).
func LoadConfig(getenv func(string) string) (*Config, error) {
	def := func(k, d string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return d
	}
	c := &Config{
		PublicBase:     strings.TrimRight(def("PUBLIC_BASE", "https://brain.servas.ai"), "/"),
		Scope:          def("RESOURCE_SCOPE", "brain"),
		TokenIssuer:    strings.TrimRight(def("TOKEN_ISSUER", "https://access.servas.ai"), "/"),
		JWKSURL:        getenv("TOKEN_JWKS_URL"),
		AppID:          getenv("GITHUB_APP_ID"),
		AppSlug:        getenv("GITHUB_APP_SLUG"),
		ClientID:       getenv("GITHUB_CLIENT_ID"),
		ClientSecret:   getenv("GITHUB_CLIENT_SECRET"),
		AppKeyFile:     getenv("GITHUB_APP_KEY_FILE"),
		PodImage:       getenv("BRAIN_POD_IMAGE"),
		Namespace:      def("NAMESPACE", readNamespace()),
		Listen:         def("LISTEN", ":8080"),
		InternalListen: def("INTERNAL_LISTEN", ":8081"),
		GitHubAPI:      strings.TrimRight(def("GITHUB_API_URL", "https://api.github.com"), "/"),
		GitHubWeb:      strings.TrimRight(def("GITHUB_WEB_URL", "https://github.com"), "/"),
		ReadyTimeout:   25 * time.Second,
	}
	c.ResourceURI = def("RESOURCE_URI", c.PublicBase+"/mcp")
	c.AuthServer = strings.TrimRight(def("AUTH_SERVER", c.TokenIssuer), "/")
	c.HubInternalURL = strings.TrimRight(def("HUB_INTERNAL_URL", "http://brain-hub."+c.Namespace+".svc.cluster.local:8081"), "/")
	for _, s := range strings.Split(getenv("TOKEN_ISSUERS_ACCEPTED"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.AcceptedIssuers = append(c.AcceptedIssuers, s)
		}
	}
	return c, c.Validate()
}

// Validate reports the first missing or malformed setting.
func (c *Config) Validate() error {
	for k, v := range map[string]string{
		"GITHUB_APP_ID": c.AppID, "GITHUB_APP_SLUG": c.AppSlug, "GITHUB_CLIENT_ID": c.ClientID,
		"GITHUB_CLIENT_SECRET": c.ClientSecret, "GITHUB_APP_KEY_FILE": c.AppKeyFile, "BRAIN_POD_IMAGE": c.PodImage,
	} {
		if v == "" {
			return fmt.Errorf("%s is required", k)
		}
	}
	for k, v := range map[string]string{"PUBLIC_BASE": c.PublicBase, "RESOURCE_URI": c.ResourceURI, "TOKEN_ISSUER": c.TokenIssuer, "AUTH_SERVER": c.AuthServer} {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("%s is not a URL", k)
		}
	}
	if c.Namespace == "" {
		return errors.New("NAMESPACE is required")
	}
	return nil
}

func readNamespace() string {
	if b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	return "brain"
}

// MetadataURL is the RFC 9728 document announced in the 401 challenge.
func (c *Config) MetadataURL() string {
	return c.PublicBase + "/.well-known/oauth-protected-resource/mcp"
}
