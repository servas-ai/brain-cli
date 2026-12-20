// brain-sandbox runs read-only shell commands for the Brain pod.
//
//	brain-sandbox serve --socket /run/brain/sandbox.sock --root /brain
//	brain-sandbox call  --socket S [--timeout-ms N] [--max-output N] 'cmd'   (test client / probe)
//	brain-sandbox exec  --root R --tmp T -- 'cmd'                             (internal child)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/servas-ai/brain-cli/sandbox"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		sock := fs.String("socket", "/run/brain/sandbox.sock", "unix socket path")
		root := fs.String("root", "/brain", "directory commands run in")
		par := fs.Int("parallel", 16, "max concurrent commands")
		fs.Parse(os.Args[2:])
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		s := &sandbox.Server{Root: *root, SocketPath: *sock, MaxParallel: *par}
		if err := s.Serve(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "brain-sandbox:", err)
			os.Exit(1)
		}
	case "exec":
		fs := flag.NewFlagSet("exec", flag.ExitOnError)
		root := fs.String("root", "/brain", "")
		tmp := fs.String("tmp", "/tmp", "")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			usage()
		}
		err := sandbox.ChildExec(*root, *tmp, fs.Arg(0))
		fmt.Fprintln(os.Stderr, "brain-sandbox: exec failed:", err)
		os.Exit(126)
	case "call":
		fs := flag.NewFlagSet("call", flag.ExitOnError)
		sock := fs.String("socket", "/run/brain/sandbox.sock", "")
		to := fs.Int("timeout-ms", 0, "")
		mo := fs.Int("max-output", 0, "")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			usage()
		}
		resp, err := sandbox.Call(*sock, sandbox.Request{Command: fs.Arg(0), TimeoutMS: *to, MaxOutput: *mo}, 90*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, "brain-sandbox:", err)
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(resp)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: brain-sandbox serve [--socket P] [--root DIR] | call [--socket P] CMD")
	os.Exit(2)
}
