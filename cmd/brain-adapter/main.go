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
//	BRAIN_ADAPTER_UPSTREAM             Forge origin, e.g. https://git.example
//	BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE  the adapter's own Forge token (0600)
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
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return "", errors.New("upstream token file must be a regular 0600 file")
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
	up, err := url.Parse(os.Getenv("BRAIN_ADAPTER_UPSTREAM"))
	if err != nil || up.Host == "" || up.Path != "" && up.Path != "/" {
		return errors.New("invalid BRAIN_ADAPTER_UPSTREAM")
	}
	tokenFile := os.Getenv("BRAIN_ADAPTER_UPSTREAM_TOKEN_FILE")
	a, err := adapter.Start(ctx, adapter.Config{
		Tenant: tenant, ServiceID: service, Authority: client, Upstream: up,
		UpstreamToken: func() (string, error) { return readSecretFile(tokenFile) },
		Logf:          log.Printf,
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
	log.Printf("brain-adapter listening on %s, forwarding to %s", srv.Addr, up.Host)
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
