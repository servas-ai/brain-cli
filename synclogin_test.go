package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	accessone "github.com/servas-ai/accessone/sdk/go"
)

const testService = "svc_01JZ0000000000000000000000"

func syncLoginHome(t *testing.T) {
	t.Helper()
	isolatedGit(t)
	t.Setenv("BRAIN_LEGACY_ZITADEL", "")
	t.Setenv("ACCESSONE_TOKEN_FILE", "")
	t.Setenv("ACCESSONE_HUMAN_TOKEN_FILE", "")
	t.Setenv("ACCESSONE_TENANT", "")
}

// agentJWT is an unsigned agent-token-shaped JWT (brain only reads aud).
func agentJWT(aud any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]string{"alg": "EdDSA", "typ": "ao-agent+jwt"}) + "." + enc(map[string]any{"sub": "usr_1", "act": map[string]string{"sub": "agt_1"}, "aud": aud}) + ".sig"
}

func writeToken(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p
}

func TestLegacyZitadelIsOffByDefault(t *testing.T) {
	syncLoginHome(t)
	if code := cmdAuth([]string{"configure", "--client-id", "c", "--audience", "a", "--url", "https://forge.example"}); code != 2 {
		t.Fatalf("legacy configure without gate: exit %d", code)
	}
	if _, err := currentAccess("https://forge.example"); err != errLegacyDisabled {
		t.Fatalf("unconfigured access: %v", err)
	}
	if _, err := savedProfile(); err != errLegacyDisabled {
		t.Fatalf("saved profile: %v", err)
	}
}

func TestSyncLoginProfileValidation(t *testing.T) {
	syncLoginHome(t)
	for _, c := range [][]string{
		{"--url", "https://forge.example", "--service", "svc_short"},
		{"--url", "http://forge.example", "--service", testService},
		{"--url", "https://forge.example", "--service", testService, "--accessone-url", "https://synclog.in"},
		{"--url", "https://forge.example", "--service", testService, "--accessone-url", "https://auth.synclog.in"},
		{"--url", "https://forge.example", "--service", testService, "--tenant", "x y"},
	} {
		if code := cmdAuth(append([]string{"configure"}, c...)); code != 2 {
			t.Fatalf("%v accepted", c)
		}
	}
	if code := cmdAuth([]string{"configure", "--url", "https://forge.example/", "--service", testService}); code != 0 {
		t.Fatal("valid SyncLogin profile refused")
	}
	p, err := savedSyncLoginProfile()
	if err != nil || p.ForgeURL != "https://forge.example" || p.AccessOne != "https://api.synclog.in" {
		t.Fatalf("profile %+v %v", p, err)
	}
	if prof, err := savedProfile(); err != nil || prof.ForgeURL != "https://forge.example" {
		t.Fatalf("savedProfile %+v %v", prof, err)
	}
}

func TestSyncLoginAgentTokenFile(t *testing.T) {
	syncLoginHome(t)
	if code := cmdAuth([]string{"configure", "--url", "https://forge.example", "--service", testService}); code != 0 {
		t.Fatal("configure")
	}
	if _, err := currentAccess("https://forge.example"); err == nil || !strings.Contains(err.Error(), "synclogin sdk run") {
		t.Fatalf("missing session must name the SyncLogin step: %v", err)
	}
	agent := agentJWT([]string{"https://access.servas.ai", testService})
	t.Setenv("ACCESSONE_TOKEN_FILE", writeToken(t, agent+"\n", 0644))
	if _, err := currentAccess("https://forge.example"); err == nil {
		t.Fatal("public token file accepted")
	}
	t.Setenv("ACCESSONE_TOKEN_FILE", writeToken(t, agent+"\n", 0600))
	tok, err := currentAccess("https://forge.example")
	if err != nil || tok != agent {
		t.Fatalf("token %q err %v", tok, err)
	}
	// A token without the brain service in aud never leaves the machine.
	for _, other := range []string{agentJWT([]string{"https://access.servas.ai", "svc_01JZ0000000000000000000001"}), agentJWT(testService + "x"), agentJWT(nil), "opaque.token", "a.%%%.c"} {
		t.Setenv("ACCESSONE_TOKEN_FILE", writeToken(t, other, 0600))
		if _, err := currentAccess("https://forge.example"); err == nil {
			t.Fatalf("token for another audience released: %s", other)
		}
	}
	t.Setenv("ACCESSONE_TOKEN_FILE", writeToken(t, agentJWT(testService), 0600))
	if _, err := currentAccess("https://forge.example"); err != nil {
		t.Fatalf("single-string aud refused: %v", err)
	}
	if _, err := currentAccess("https://other.example"); err == nil {
		t.Fatal("token released for another Forge origin")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(os.Getenv("ACCESSONE_TOKEN_FILE"), link)
	t.Setenv("ACCESSONE_TOKEN_FILE", link)
	if _, err := currentAccess("https://forge.example"); err == nil {
		t.Fatal("symlinked token file accepted")
	}
}

func TestSyncLoginHumanExchangesForServiceCallerToken(t *testing.T) {
	syncLoginHome(t)
	if code := cmdAuth([]string{"configure", "--url", "https://forge.example", "--service", testService}); code != 0 {
		t.Fatal("configure")
	}
	var got accessone.HumanCallerTokenConfig
	old := exchangeHumanCaller
	exchangeHumanCaller = func(_ context.Context, cfg accessone.HumanCallerTokenConfig) (*accessone.HumanCallerToken, error) {
		got = cfg
		return &accessone.HumanCallerToken{AccessToken: "caller.token"}, nil
	}
	t.Cleanup(func() { exchangeHumanCaller = old })
	t.Setenv("ACCESSONE_HUMAN_TOKEN_FILE", writeToken(t, `{"access_token":"human.admin.token","tenant":"tnt_1","expires_at":"2999-01-01T00:00:00Z"}`, 0600))
	tok, err := currentAccess("https://forge.example")
	if err != nil || tok != "caller.token" {
		t.Fatalf("token %q err %v", tok, err)
	}
	if got.HumanToken != "human.admin.token" || got.ServiceID != testService || got.Tenant != "tnt_1" || got.BaseURL != "https://api.synclog.in" {
		t.Fatalf("exchange %+v", got)
	}
	t.Setenv("ACCESSONE_HUMAN_TOKEN_FILE", writeToken(t, `{"access_token":"h","tenant":"tnt_1","expires_at":"2000-01-01T00:00:00Z"}`, 0600))
	if _, err := currentAccess("https://forge.example"); err == nil {
		t.Fatal("expired human session used")
	}
}

func TestSyncLoginLoginAndLogoutNeverStoreCredentials(t *testing.T) {
	syncLoginHome(t)
	if code := cmdAuth([]string{"configure", "--url", "https://forge.example", "--service", testService}); code != 0 {
		t.Fatal("configure")
	}
	if code := cmdLogin(nil); code != 1 {
		t.Fatalf("login without SyncLogin session: exit %d", code)
	}
	t.Setenv("ACCESSONE_TOKEN_FILE", writeToken(t, agentJWT([]string{testService}), 0600))
	if code := cmdLogin(nil); code != 0 {
		t.Fatalf("login with agent session: exit %d", code)
	}
	if code := cmdAuth([]string{"logout"}); code != 0 {
		t.Fatal("logout")
	}
	d, _ := authDir()
	if isFile(filepath.Join(d, "session.json")) {
		t.Fatal("brain stored a session")
	}
}
