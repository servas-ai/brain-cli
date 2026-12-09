//go:build unix

package main

import (
	"os"
	"testing"
)

func TestSyncLoginTokenFileMustBeOwnedByCurrentUser(t *testing.T) {
	syncLoginHome(t)
	if code := cmdAuth([]string{"configure", "--url", "https://forge.example", "--service", testService}); code != 0 {
		t.Fatal("configure")
	}
	p := writeToken(t, agentJWT([]string{testService}), 0600)
	t.Setenv("ACCESSONE_TOKEN_FILE", p)
	if _, err := currentAccess("https://forge.example"); err != nil {
		t.Fatalf("own token file refused: %v", err)
	}
	if os.Getuid() != 0 {
		t.Skip("foreign owner needs root to chown")
	}
	if err := os.Chown(p, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if _, err := currentAccess("https://forge.example"); err == nil {
		t.Fatal("token file of another user accepted")
	}
}
