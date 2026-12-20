package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests re-exec the test binary as the sandbox child.
func TestMain(m *testing.M) {
	if len(os.Args) >= 8 && os.Args[1] == "exec" {
		err := ChildExec(os.Args[3], os.Args[5], os.Args[7])
		fmt.Fprintln(os.Stderr, "exec failed:", err)
		os.Exit(126)
	}
	os.Exit(m.Run())
}

func newServer(t *testing.T) *Server {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.md"), []byte("hello x\nline x two\nx three\nx four\n"), 0o644)
	s := &Server{Root: root, MaxParallel: 16, Logf: t.Logf}
	s.sem = make(chan struct{}, 16)
	return s
}

func run(s *Server, cmd string, to, mo int) Response {
	return s.Run(context.Background(), Request{Command: cmd, TimeoutMS: to, MaxOutput: mo})
}

func TestPipes(t *testing.T) {
	s := newServer(t)
	r := run(s, "rg -n x . | head -3", 0, 0)
	if r.ExitCode != 0 || strings.Count(r.Stdout, "\n") != 3 {
		t.Fatalf("%+v", r)
	}
	r = run(s, "pwd; echo $HOME $LANG; env | wc -l", 0, 0)
	t.Logf("%q", r.Stdout)
}

func TestTruncation(t *testing.T) {
	s := newServer(t)
	r := run(s, "yes aaaaaaaaaaaaaaaaaaaa", 0, 1000)
	if !r.Truncated || len(r.Stdout) != 1000 || r.TimedOut {
		t.Fatalf("%+v", len(r.Stdout))
	}
}

func TestTimeoutKillsChildren(t *testing.T) {
	s := newServer(t)
	t0 := time.Now()
	r := run(s, "sleep 100 & sleep 100; echo done", 500, 0)
	if !r.TimedOut || r.ExitCode != 124 || time.Since(t0) > 3*time.Second {
		t.Fatalf("%+v", r)
	}
	out, _ := execOut("pgrep -x sleep")
	if strings.TrimSpace(out) != "" {
		t.Fatalf("sleep survived: %s", out)
	}
}

func TestOutsideReadDenied(t *testing.T) {
	if LandlockABI() == 0 {
		t.Skip("no landlock")
	}
	s := newServer(t)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("topsecret"), 0o644)
	r := run(s, "cat "+secret, 0, 0)
	if r.ExitCode == 0 || strings.Contains(r.Stdout, "topsecret") {
		t.Fatalf("%+v", r)
	}
	r = run(s, fmt.Sprintf("cat /proc/%d/environ", os.Getpid()), 0, 0)
	if r.ExitCode == 0 {
		t.Fatalf("proc readable: %+v", r)
	}
}

func TestWriteDenied(t *testing.T) {
	s := newServer(t)
	r := run(s, "echo x > new.md", 0, 0)
	if r.ExitCode == 0 && LandlockABI() > 0 {
		t.Fatalf("%+v", r)
	}
	r = run(s, "echo x > $TMPDIR/ok && cat $TMPDIR/ok", 0, 0)
	if r.ExitCode != 0 || r.Stdout != "x\n" {
		t.Fatalf("private tmp: %+v", r)
	}
}

func TestNoSockets(t *testing.T) {
	s := newServer(t)
	r := run(s, "bash -c 'echo > /dev/tcp/1.1.1.1/80' 2>&1; echo rc=$?", 5000, 0)
	if !strings.Contains(r.Stdout, "rc=1") {
		t.Fatalf("%+v", r)
	}
	t.Logf("%s", r.Stdout)
	r = run(s, "python3 -c 'import socket; socket.socket()' 2>&1 | tail -1", 5000, 0)
	t.Logf("%s", r.Stdout)
}

func TestConcurrent(t *testing.T) {
	s := newServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := run(s, fmt.Sprintf("echo %d; rg -c x .", i), 0, 0)
			if !strings.HasPrefix(r.Stdout, fmt.Sprintf("%d\n", i)) || r.ExitCode != 0 {
				t.Errorf("%d: %+v", i, r)
			}
		}(i)
	}
	wg.Wait()
}

func execOut(c string) (string, error) {
	b, err := osexec("sh", "-c", c)
	return string(b), err
}

func TestNoEscapeFromGroup(t *testing.T) {
	s := newServer(t)
	for _, c := range []string{"sh -c 'setsid sleep 100 &'; sleep 0.3; echo done", "(sleep 100 &) & sleep 0.3", "sleep 100 & sleep 100"} {
		r := run(s, c, 700, 0)
		time.Sleep(200 * time.Millisecond)
		out, _ := execOut("pgrep -x sleep")
		if strings.TrimSpace(out) != "" {
			t.Fatalf("%q: sleep survived: %s (%+v)", c, out, r)
		}
	}
}
