package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/servas-ai/brain-cli/pod"
)

// The pod's client talks to the real server over the socket. Until 21.12.2026
// the client half-closed after the request; the server took that EOF for a
// client that went away and killed every command (exit 137), on prod2 even
// `echo hi`. The unit tests above call Server.Run directly and missed it.
func TestPodClientOverSocket(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.md"), []byte("lynx ist ein Laptop\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "sandbox.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{Root: root, SocketPath: sock, MaxParallel: 4, Logf: t.Logf}
	go func() { _ = s.Serve(ctx) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, c := range []struct{ cmd, want string }{
		{"echo hi", "hi\n"},
		{"sleep 0.3; grep -c lynx a.md", "1\n"},
	} {
		res, err := pod.Sandbox{Socket: sock}.Run(context.Background(), c.cmd)
		if err != nil {
			t.Fatalf("%q: %v", c.cmd, err)
		}
		if res.ExitCode != 0 || res.Stdout != c.want {
			t.Fatalf("%q: exit %d stdout %q stderr %q", c.cmd, res.ExitCode, res.Stdout, strings.TrimSpace(res.Stderr))
		}
	}
}
