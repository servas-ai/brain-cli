// Command brain-adapter runs the SyncLogin adapter in front of a Brain Forge.
//
// Configuration (environment, no secrets in values):
//
//	BRAIN_ADAPTER_LISTEN               listen address (default 127.0.0.1:8088)
//	ACCESSONE_URL                      SyncLogin API origin (default https://api.synclog.in)
//	ACCESSONE_TENANT                   tnt_... the adapter's tenant
//	BRAIN_ADAPTER_SERVICE_ID           svc_... registered "brain" service
//	BRAIN_ADAPTER_KEY_ID               kid of the registered native machine key
//	BRAIN_ADAPTER_KEY_FILE             protected PKCS8 Ed25519 private key (0600)
//	BRAIN_ADAPTER_KEY_GENERATION       current machine-credential generation (>= 1)
//	BRAIN_ADAPTER_FORGE                forgejo (default) or github
//	BRAIN_ADAPTER_UPSTREAM             Forge Git origin (github: default https://github.com)
//	BRAIN_ADAPTER_UPSTREAM_API         Forge API origin (default: forgejo = upstream, github = https://api.github.com)
//	BRAIN_ADAPTER_PUBLIC_URL           the adapter's own public HTTPS origin (clone URLs)
//	BRAIN_ADAPTER_REPOS                served repositories, comma-separated owner/repo
//	BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE  the adapter's own Forge token (0600, owned by the adapter user)
//	BRAIN_ADAPTER_UPSTREAM_ACCOUNT     Forge login that authors proposals (GitHub App: <slug>[bot]; default: asked from /user)
//	BRAIN_ADAPTER_RECONCILE_INTERVAL   open-proposal quota report interval (default 5m)
//	BRAIN_ADAPTER_REGISTER_ONLY=1      register the manifest and exit
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	accessone "github.com/servas-ai/accessone/sdk/go"
	"github.com/servas-ai/brain-cli/adapter"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func readSecretFile(p string) (string, error) {
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || !ownedByProcessUser(st) {
		return "", errors.New("upstream token file must be a regular 0600 file owned by the adapter user")
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) > 4096 {
		return "", errors.New("cannot read upstream token file")
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("invalid upstream token file")
	}
	return t, nil
}

func origin(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid origin")
	}
	return u, nil
}

func run() error {
	base := env("ACCESSONE_URL", "https://api.synclog.in")
	tenant, service := os.Getenv("ACCESSONE_TENANT"), os.Getenv("BRAIN_ADAPTER_SERVICE_ID")
	gen, err := strconv.ParseInt(env("BRAIN_ADAPTER_KEY_GENERATION", "0"), 10, 64)
	if err != nil {
		return errors.New("invalid BRAIN_ADAPTER_KEY_GENERATION")
	}
	provider, err := accessone.NewServiceTokenProvider(accessone.ServiceTokenConfig{
		BaseURL: base, Tenant: tenant, ServiceID: service,
		KeyID: os.Getenv("BRAIN_ADAPTER_KEY_ID"), KeyFile: os.Getenv("BRAIN_ADAPTER_KEY_FILE"), Generation: gen,
	})
	if err != nil {
		return fmt.Errorf("native machine credential: %w", err)
	}
	client, err := accessone.NewClient(accessone.Config{MachineChannel: "native", BaseURL: base, Tenant: tenant, Audience: service, Token: provider.Token})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if os.Getenv("BRAIN_ADAPTER_REGISTER_ONLY") == "1" {
		m, err := adapter.Manifest(service)
		if err != nil {
			return err
		}
		if err := client.RegisterManifest(ctx, m); err != nil {
			return fmt.Errorf("manifest registration: %w", err)
		}
		log.Print("brain manifest registered; review: synclogin cap review (human administrator)")
		return nil
	}
	forge := env("BRAIN_ADAPTER_FORGE", adapter.ForgeForgejo)
	defUpstream := ""
	if forge == adapter.ForgeGitHub {
		defUpstream = "https://github.com"
	}
	up, err := origin(env("BRAIN_ADAPTER_UPSTREAM", defUpstream))
	if err != nil {
		return errors.New("invalid BRAIN_ADAPTER_UPSTREAM")
	}
	var api *url.URL
	if v := os.Getenv("BRAIN_ADAPTER_UPSTREAM_API"); v != "" {
		if api, err = origin(v); err != nil {
			return errors.New("invalid BRAIN_ADAPTER_UPSTREAM_API")
		}
	}
	public, err := origin(os.Getenv("BRAIN_ADAPTER_PUBLIC_URL"))
	if err != nil {
		return errors.New("invalid BRAIN_ADAPTER_PUBLIC_URL")
	}
	var repos []string
	for _, r := range strings.Split(os.Getenv("BRAIN_ADAPTER_REPOS"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			repos = append(repos, r)
		}
	}
	interval, err := time.ParseDuration(env("BRAIN_ADAPTER_RECONCILE_INTERVAL", "5m"))
	if err != nil || interval < 30*time.Second || interval > time.Hour {
		return errors.New("BRAIN_ADAPTER_RECONCILE_INTERVAL must be between 30s and 1h")
	}
	tokenFile := os.Getenv("BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE")
	if _, err := readSecretFile(tokenFile); err != nil {
		return err
	}
	a, err := adapter.Start(ctx, adapter.Config{
		Tenant: tenant, ServiceID: service, Authority: client, Forge: forge, Upstream: up, API: api, PublicURL: public, Repos: repos,
		UpstreamToken:     func() (string, error) { return readSecretFile(tokenFile) },
		UpstreamAccount:   os.Getenv("BRAIN_ADAPTER_UPSTREAM_ACCOUNT"),
		ReconcileInterval: interval,
		Logf:              log.Printf,
	})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: env("BRAIN_ADAPTER_LISTEN", "127.0.0.1:8088"), Handler: a, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("brain-adapter listening on %s, forwarding to %s (%s, %d repositories)", srv.Addr, up.Host, forge, len(repos))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := run(); err != nil {
		log.Print("brain-adapter: ", err)
		os.Exit(1)
	}
}
