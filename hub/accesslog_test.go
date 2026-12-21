package hub

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHumanPagesNever5xx(t *testing.T) {
	for _, st := range []int{500, 502, 503, 504} {
		rec := httptest.NewRecorder()
		writePage(rec, st, page{Title: "x"})
		if rec.Code >= 500 {
			t.Fatalf("writePage(%d) answered %d", st, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	writePage(rec, 410, page{Title: "x"})
	if rec.Code != 410 {
		t.Fatalf("4xx must stay: %d", rec.Code)
	}
}

func TestHumanPagesWhenGitHubFails(t *testing.T) {
	e := newEnv(t)
	tok := e.connectLinkToken()
	e.gh.srv.Close() // every GitHub call now fails
	res, body := e.get(setupURL(tok, "777", "good"))
	if res.StatusCode >= 500 || !strings.Contains(body, "Das hat nicht geklappt") {
		t.Fatalf("setup with broken github: %d %s", res.StatusCode, body)
	}
	if res.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("content type %q", res.Header.Get("Content-Type"))
	}
}

func TestPanicInPageIsNot5xx(t *testing.T) {
	e := newEnv(t)
	h := e.srv.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/connect/abc", nil))
	if rec.Code >= 500 || !strings.Contains(rec.Body.String(), "Brain hatte einen Fehler") {
		t.Fatalf("panic page: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", nil))
	if rec.Code != 500 {
		t.Fatalf("mcp panic keeps 500, got %d", rec.Code)
	}
}

func TestChallengeUnchanged(t *testing.T) {
	e := newEnv(t)
	res, _ := e.get("/mcp")
	want := `Bearer resource_metadata="` + e.srv.Cfg.MetadataURL() + `", scope="brain"`
	if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != want {
		t.Fatalf("%d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
}

func TestAccessLog(t *testing.T) {
	e := newEnv(t)
	tok := e.iss.mint(nil)
	link := e.connectLinkToken()
	e.register()

	req, _ := http.NewRequest("GET", e.pub.URL+"/connect/"+link+"?secret=querysecret", nil)
	req.Header.Set("Cookie", "sid=cookiesecret")
	req.Header.Set("X-Brain-Agent", "claude-code")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	e.get("/healthz")
	e.get("/mcp")
	e.rpc(tok, map[string]string{"X-Brain-Agent": "macro"}, "tools/call", map[string]any{"name": "run", "arguments": map[string]any{"cmd": "argsecret"}})
	e.rpc(tok, map[string]string{"X-Brain-Agent": "bad agent!"}, "tools/list", nil)

	log := e.log.String()
	for _, want := range []string{
		"access: GET /connect/… 200 ", "agent=claude-code",
		"access: GET /mcp 401 ",
		"access: POST /mcp 200 ", "agent=macro tool=run",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	for _, bad := range []string{link, "querysecret", "cookiesecret", "argsecret", tok, "bad agent", "/healthz", "Authorization", "Bearer"} {
		if strings.Contains(log, bad) {
			t.Errorf("log contains %q:\n%s", bad, log)
		}
	}
	if strings.Count(log, "tool=") != 2 {
		t.Errorf("tool only for tools/call:\n%s", log)
	}
}

func TestToolNames(t *testing.T) {
	got := toolNames([]byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"a":1}}},{"id":2,"method":"ping"},{"id":3,"method":"tools/call","params":{"name":"x y\nz"}}]`))
	if len(got) != 2 || got[0] != "run" || got[1] != "?" {
		t.Fatalf("%v", got)
	}
	if toolNames([]byte("garbage")) != nil {
		t.Fatal("garbage")
	}
}
