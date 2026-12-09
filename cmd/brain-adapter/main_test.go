//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpstreamTokenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "forge-token")
	if err := os.WriteFile(p, []byte("github_pat_x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if tok, err := readSecretFile(p); err != nil || tok != "github_pat_x" {
		t.Fatalf("token %q err %v", tok, err)
	}
	_ = os.Chmod(p, 0640)
	if _, err := readSecretFile(p); err == nil {
		t.Fatal("group-readable token file accepted")
	}
	_ = os.Chmod(p, 0600)
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(p, link)
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if os.Geteuid() != 0 {
		t.Skip("foreign owner needs root to chown")
	}
	if err := os.Chown(p, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(p); err == nil {
		t.Fatal("token file of another user accepted")
	}
}

func TestOrigin(t *testing.T) {
	for raw, ok := range map[string]bool{"https://github.com": true, "https://brain.example/": true, "https://x/y": false, "https://u:p@x": false, "": false, "https://x?a=1": false} {
		if _, err := origin(raw); (err == nil) != ok {
			t.Fatalf("%q: %v", raw, err)
		}
	}
}
