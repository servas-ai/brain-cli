//go:build linux

package pod

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A refresh must not leave orphans behind. In the pod an orphan is re-parented
// to PID 1; before tini, brain-pod never reaped it and every 60 s refresh left
// one zombie until RLIMIT_NPROC was full (prod2 22.12.2026, "Cannot fork").
// The test makes itself a subreaper, so orphans of its git calls become its
// children: after all fetches have returned, it must have none.
func TestFetchLeavesNoOrphans(t *testing.T) {
	dir := t.TempDir()
	bare := filepath.Join(dir, "src.git")
	seedBare(t, bare, map[string]string{"README.md": "# seed\n"})
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Skipf("subreaper not available: %v", err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)

	g := NewGit("", filepath.Join(dir, "home"))
	ctx := context.Background()
	clone := filepath.Join(dir, "clone")
	if out, err := g.Run(ctx, "", nil, "clone", "-q", bare, clone); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for i := 0; i < 20; i++ {
		if out, err := g.Run(ctx, clone, nil, "fetch", "-q", "origin"); err != nil {
			t.Fatalf("fetch %d: %v: %s", i, err, out)
		}
	}
	time.Sleep(1500 * time.Millisecond) // a detached daemon would still run or be a zombie now
	if n := ownChildren(t); len(n) > 0 {
		t.Fatalf("%d orphaned process(es) after 20 fetches: %v", len(n), n)
	}
}

// ownChildren lists "pid comm state" of every process whose parent is this
// test process.
func ownChildren(t *testing.T) []string {
	t.Helper()
	me := "PPid:\t" + strconv.Itoa(os.Getpid())
	ents, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		var name, state string
		mine := false
		for _, l := range strings.Split(string(b), "\n") {
			switch {
			case strings.HasPrefix(l, "Name:\t"):
				name = l[6:]
			case strings.HasPrefix(l, "State:\t"):
				state = l[7:]
			case l == me:
				mine = true
			}
		}
		if mine {
			out = append(out, e.Name()+" "+name+" "+state)
		}
	}
	return out
}
