// Command brain-hub is the public entry of "Brain for agents": OAuth-protected
// MCP endpoint, GitHub connect flow and per-person pod starter.
// Configuration is read from the environment, see hub.LoadConfig.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/servas-ai/brain-cli/hub"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg, err := hub.LoadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	gh, err := hub.NewGitHubOrStub(cfg)
	if err != nil {
		log.Printf("WARNING: GitHub App not usable (%v); the hub serves /healthz, metadata, the 401 challenge and connect, but GitHub-dependent requests fail until the key is fixed", err)
	}
	rc, err := rest.InClusterConfig()
	if err != nil {
		rc, err = clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	}
	if err != nil {
		log.Fatalf("kubernetes: %v", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		log.Fatalf("kubernetes: %v", err)
	}
	store := hub.NewStore(cs, cfg.Namespace)
	starter := hub.NewStarter(cs, cfg.Namespace, cfg.PodImage, cfg.HubInternalURL)
	starter.ReadyTimeout = cfg.ReadyTimeout
	srv := hub.New(cfg, gh, store, starter, log.Default())

	pub := &http.Server{Addr: cfg.Listen, Handler: srv.PublicHandler(), ReadHeaderTimeout: 10 * time.Second}
	internal := &http.Server{Addr: cfg.InternalListen, Handler: srv.InternalHandler(), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		srv.RunEnsureAll(ctx)
		t := time.NewTicker(15 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.RunEnsureAll(ctx)
			}
		}
	}()
	errc := make(chan error, 2)
	go func() { errc <- pub.ListenAndServe() }()
	go func() { errc <- internal.ListenAndServe() }()
	log.Printf("brain-hub: public %s, internal %s, resource %s, issuer %s", cfg.Listen, cfg.InternalListen, cfg.ResourceURI, cfg.TokenIssuer)
	select {
	case err := <-errc:
		log.Fatalf("server: %v", err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = pub.Shutdown(sctx)
	_ = internal.Shutdown(sctx)
}
