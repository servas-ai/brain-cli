// Command brain-pod is the per-person Brain pod (MCP server plus git
// credential helper). See pod/.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/servas-ai/brain-cli/pod"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("brain-pod")
		return
	}
	cfg, err := pod.ConfigFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "brain-pod:", err)
		os.Exit(2)
	}
	tok := pod.NewTokenProvider(cfg)
	if tok.CacheFile == "" {
		tok.CacheFile = filepath.Join(os.TempDir(), "brain-pod-cred.json")
		cfg.CredCache = tok.CacheFile
	}
	if len(args) > 0 && args[0] == "git-credential" {
		op := "get"
		if len(args) > 1 {
			op = args[1]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := pod.GitCredential(ctx, tok, cfg.GitBase, op, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "brain-pod git-credential:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: brain-pod [git-credential get|store|erase | version]")
		os.Exit(2)
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	g := pod.NewGit(exe, filepath.Join(os.TempDir(), "brain-pod-home"))
	disc := &pod.GitHubDiscoverer{APIBase: cfg.APIBase, Tokens: tok, HTTP: &http.Client{Timeout: 30 * time.Second}}
	m := pod.NewManager(cfg, g, disc, tok)
	s := &pod.Server{Cfg: cfg, Manager: m, Writer: pod.NewWriter(m, tok), Sandbox: pod.Sandbox{Socket: cfg.SandboxSocket}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go m.Loop(ctx)
	hs := &http.Server{Addr: cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sc, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		hs.Shutdown(sc)
	}()
	log.Printf("brain-pod %s listening on %s", cfg.ID, cfg.Listen)
	if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
