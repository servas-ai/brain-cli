package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/servas-ai/brain-cli/pod"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const wantChallenge = `Bearer resource_metadata="https://brain.servas.ai/.well-known/oauth-protected-resource/mcp", scope="brain"`

func TestNoTokenGets401WithResourceMetadata(t *testing.T) {
	e := newEnv(t)
	res, _ := e.rpc("", nil, "tools/list", nil)
	if res.StatusCode != 401 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if got := res.Header.Get("WWW-Authenticate"); got != wantChallenge {
		t.Fatalf("challenge %q", got)
	}
}

func TestBadTokensGet401(t *testing.T) {
	e := newEnv(t)
	cases := map[string]string{
		"wrong audience": e.iss.mint(map[string]any{"aud": "https://evil.example/mcp"}),
		"wrong issuer":   e.iss.mint(map[string]any{"iss": "https://evil.example"}),
		"expired":        e.iss.mint(map[string]any{"iat": time.Now().Unix() - 900, "exp": time.Now().Unix() - 600}),
		"wrong scope":    e.iss.mint(map[string]any{"scope": "other"}),
		"garbage":        "not.a.jwt",
	}
	for name, tok := range cases {
		res, _ := e.rpc(tok, nil, "tools/list", nil)
		want := 401
		if name == "wrong scope" {
			want = 403
		}
		if res.StatusCode != want {
			t.Errorf("%s: status %d, want %d", name, res.StatusCode, want)
		}
		if !strings.Contains(res.Header.Get("WWW-Authenticate"), `resource_metadata="https://brain.servas.ai/.well-known/oauth-protected-resource/mcp"`) {
			t.Errorf("%s: challenge %q", name, res.Header.Get("WWW-Authenticate"))
		}
	}
	// a token signed by an unknown key is refused too
	other := newFakeIssuer(t)
	if res, _ := e.rpc(other.mint(nil), nil, "tools/list", nil); res.StatusCode != 401 {
		t.Errorf("foreign key: status %d", res.StatusCode)
	}
}

func TestAcceptedIssuerDualAcceptance(t *testing.T) {
	e := newEnv(t)
	e.srv.Verifier.AcceptedIssuers = []string{"https://synclog.in"}
	if res, _ := e.rpc(e.iss.mint(map[string]any{"iss": "https://synclog.in"}), nil, "tools/list", nil); res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestMetadata(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		res, body := e.get(p)
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", p, res.StatusCode)
		}
		var m struct {
			Resource string   `json:"resource"`
			AS       []string `json:"authorization_servers"`
			Scopes   []string `json:"scopes_supported"`
			Name     string   `json:"resource_name"`
		}
		mustJSON(t, []byte(body), &m)
		if m.Resource != testResource || len(m.AS) != 1 || m.AS[0] != testIssuer || len(m.Scopes) != 1 || m.Scopes[0] != "brain" || m.Name != "Brain" {
			t.Fatalf("%s: %s", p, body)
		}
	}
}

func TestUnregisteredSeesPodToolsAndConnect(t *testing.T) {
	e := newEnv(t)
	tok := e.iss.mint(nil)
	_, b := e.rpc(tok, nil, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "x", "version": "1"}})
	if !strings.Contains(string(b), `"protocolVersion":"2025-06-18"`) || !strings.Contains(string(b), `"tools"`) {
		t.Fatalf("initialize: %s", b)
	}
	_, b = e.rpc(tok, nil, "tools/list", nil)
	var l struct {
		Result struct {
			Tools []struct {
				Name        string
				Description string
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	mustJSON(t, b, &l)
	var names []string
	for _, tl := range l.Result.Tools {
		names = append(names, tl.Name)
	}
	if strings.Join(names, ",") != "run,write,status,connect" {
		t.Fatalf("tools: %s", b)
	}
	// run/write/status are the pod's own definitions (same description and schema)
	for i, pt := range pod.Tools() {
		want, _ := json.Marshal(pt.InputSchema)
		var a, c any
		_ = json.Unmarshal(want, &a)
		_ = json.Unmarshal(l.Result.Tools[i].InputSchema, &c)
		if !reflect.DeepEqual(a, c) || l.Result.Tools[i].Description != pt.Description {
			t.Fatalf("tool %s differs from the pod's: %s", pt.Name, b)
		}
	}
	// calling them while unregistered returns the connect text with a fresh link, not an error
	for _, n := range []string{"run", "write", "status"} {
		_, b = e.rpc(tok, nil, "tools/call", map[string]any{"name": n, "arguments": map[string]any{"command": "ls"}})
		if strings.Contains(string(b), `"error"`) || !strings.Contains(string(b), "Öffne diesen Link: https://brain.servas.ai/connect/") {
			t.Fatalf("%s while unregistered: %s", n, b)
		}
	}
	_, b = e.rpc(tok, nil, "tools/call", map[string]any{"name": "nope"})
	if !strings.Contains(string(b), `"error"`) {
		t.Fatalf("unknown tool must be an error: %s", b)
	}
	_, b = e.rpc(tok, nil, "tools/call", map[string]any{"name": "connect"})
	if !strings.Contains(string(b), "Dein Brain ist noch nicht verbunden. Öffne diesen Link: https://brain.servas.ai/connect/") {
		t.Fatalf("connect: %s", b)
	}
	// the pod was never contacted
	if e.pod.lastHeaders() != nil {
		t.Fatal("unregistered caller reached a pod")
	}
}

func TestConnectTokenSingleUseAndExpiry(t *testing.T) {
	e := newEnv(t)
	tok := e.connectLinkToken()
	tok2 := e.connectLinkToken() // second link, minted while still unregistered
	if len(tok) < 43 {           // 32 random bytes, base64url
		t.Fatalf("token too short: %d", len(tok))
	}
	// page can be viewed repeatedly
	for i := 0; i < 2; i++ {
		res, body := e.get("/connect/" + tok)
		if res.StatusCode != 200 || !strings.Contains(body, "https://github.com/apps/fintaro-brain/installations/new?state="+tok) ||
			!strings.Contains(body, "template_owner=servas-ai&amp;template_name=brain") || !strings.Contains(body, "Noch kein Brain? Aus der Vorlage anlegen") {
			t.Fatalf("connect page: %d %s", res.StatusCode, body)
		}
		if res.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("missing referrer policy")
		}
	}
	// setup consumes it once
	if res, body := e.get(setupURL(tok, "777", "good")); res.StatusCode != 200 || !strings.Contains(body, "Fertig. Du kannst dieses Fenster schließen.") {
		t.Fatalf("setup: %d %s", res.StatusCode, body)
	}
	if res, _ := e.get(setupURL(tok, "777", "good")); res.StatusCode != http.StatusGone {
		t.Fatalf("reuse: %d", res.StatusCode)
	}
	if res, _ := e.get("/connect/" + tok); res.StatusCode != http.StatusGone {
		t.Fatalf("page after use: %d", res.StatusCode)
	}
	// expiry
	e.advance(ConnectTTL + time.Second)
	if res, _ := e.get("/connect/" + tok2); res.StatusCode != http.StatusGone {
		t.Fatalf("expired page: %d", res.StatusCode)
	}
	if res, _ := e.get(setupURL(tok2, "777", "good")); res.StatusCode != http.StatusGone {
		t.Fatalf("expired setup: %d", res.StatusCode)
	}
	if res, _ := e.get("/connect/unknown"); res.StatusCode != http.StatusGone {
		t.Fatalf("unknown: %d", res.StatusCode)
	}
}

func TestSetupRefusesForeignInstallation(t *testing.T) {
	e := newEnv(t)
	e.gh.repos[999] = []Repo{{FullName: "victim/brain"}} // exists, but the user does not own it
	tok := e.connectLinkToken()
	res, body := e.get(setupURL(tok, "999", "good"))
	if res.StatusCode != 403 || !strings.Contains(body, "gehört nicht zu deinem GitHub-Konto") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if _, err := e.srv.Store.Get(bg(), testTenant, testSub); err != ErrNotRegistered {
		t.Fatalf("registration must not exist: %v", err)
	}
	if e.gh.tokenReqs != 0 {
		t.Fatal("no installation token may be minted for a foreign installation")
	}
	// a bad code is refused as well
	tok = e.connectLinkToken()
	if res, _ := e.get(setupURL(tok, "777", "bad")); res.StatusCode >= 500 {
		t.Fatalf("bad code: %d (humans never get 5xx)", res.StatusCode)
	}
}

func TestSetupStoresRegistrationAndEnsuresPod(t *testing.T) {
	e := newEnv(t)
	tok := e.connectLinkToken()
	if res, body := e.get(setupURL(tok, "777", "good")); res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	id := PersonID(testTenant, testSub)
	sec, err := e.cs.CoreV1().Secrets("brain").Get(bg(), "brain-reg-"+id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"sub": testSub, "tnt": testTenant, "installation_id": "777", "github_login": "alice", "github_user_id": "4242", "main_repo": "alice/brain", "refresh_token": "ghr_refresh"}
	for k, v := range want {
		if string(sec.Data[k]) != v {
			t.Errorf("%s = %q, want %q", k, sec.Data[k], v)
		}
	}
	if _, err := time.Parse(time.RFC3339, string(sec.Data["created_at"])); err != nil {
		t.Errorf("created_at: %v", err)
	}
	// pod objects
	ps, err := e.cs.CoreV1().Secrets("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{})
	if err != nil || len(ps.Data["pod-secret"]) < 32 {
		t.Fatalf("pod secret: %v", err)
	}
	if _, err := e.cs.CoreV1().Services("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	d, err := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec := d.Spec.Template.Spec
	if d.Labels["app.kubernetes.io/name"] != "brain-pod" || d.Labels["brain.servas.ai/id"] != id {
		t.Errorf("labels %v", d.Labels)
	}
	if *d.Spec.Replicas != 1 || len(spec.Containers) != 2 || spec.Containers[0].Name != "brain" || spec.Containers[1].Name != "sandbox" {
		t.Fatalf("containers %+v", spec.Containers)
	}
	if len(spec.ImagePullSecrets) != 1 || spec.ImagePullSecrets[0].Name != "regcred" {
		t.Error("imagePullSecrets regcred missing")
	}
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Error("service account token must not be mounted")
	}
	if !*spec.SecurityContext.RunAsNonRoot || spec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Error("pod security context")
	}
	if u := personUID(id); *spec.SecurityContext.RunAsUser != u || *spec.SecurityContext.RunAsGroup != u || *spec.SecurityContext.FSGroup != u || u == 65532 {
		t.Errorf("pod must run as its own UID %d: user %d group %d fsGroup %d", u, *spec.SecurityContext.RunAsUser, *spec.SecurityContext.RunAsGroup, *spec.SecurityContext.FSGroup)
	}
	for _, c := range spec.Containers {
		sc := c.SecurityContext
		if *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem || !*sc.RunAsNonRoot || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" {
			t.Errorf("%s: PSA restricted violated: %+v", c.Name, sc)
		}
		if c.Resources.Requests.Cpu().String() != "20m" || c.Resources.Requests.Memory().String() != "64Mi" || c.Resources.Limits.Cpu().String() != "1" || c.Resources.Limits.Memory().String() != "512Mi" {
			t.Errorf("%s: resources %+v", c.Name, c.Resources)
		}
		if c.Image != "harbor.servas.ai/brain/brain-server:abc1234" {
			t.Errorf("%s: image %s", c.Name, c.Image)
		}
	}
	for _, m := range spec.Containers[1].VolumeMounts {
		if m.MountPath == "/brain" && !m.ReadOnly {
			t.Error("sandbox must mount /brain read-only")
		}
	}
	for _, m := range spec.Containers[0].VolumeMounts {
		if m.MountPath == "/brain" && m.ReadOnly {
			t.Error("brain container needs /brain writable")
		}
	}
	for _, v := range spec.Volumes {
		if v.EmptyDir == nil {
			t.Errorf("volume %s is not an emptyDir", v.Name)
		}
	}
	env := map[string]string{}
	for _, v := range spec.Containers[0].Env {
		env[v.Name] = v.Value
		if v.Name == "BRAIN_POD_SECRET" && (v.ValueFrom == nil || v.ValueFrom.SecretKeyRef.Name != "brain-u-"+id || v.ValueFrom.SecretKeyRef.Key != "pod-secret" || v.Value != "") {
			t.Error("pod secret must come from the Secret")
		}
	}
	for k, v := range map[string]string{"BRAIN_ID": id, "BRAIN_HUB_INTERNAL": "http://brain-hub.brain.svc.cluster.local:8081", "BRAIN_MAIN_REPO": "alice/brain",
		"BRAIN_GITHUB_LOGIN": "alice", "BRAIN_ROOT": "/brain", "BRAIN_SANDBOX_SOCKET": "/run/brain/sandbox.sock", "BRAIN_REFRESH": "60s"} {
		if env[k] != v {
			t.Errorf("env %s = %q, want %q", k, env[k], v)
		}
	}
	// registered now: tools/list no longer answered by the hub stub but by the pod
	e.rpc(e.iss.mint(nil), nil, "tools/list", nil)
	if e.pod.lastHeaders() == nil {
		t.Fatal("registered caller did not reach the pod")
	}
}

func TestSetupRepoChooser(t *testing.T) {
	e := newEnv(t)
	e.gh.repos[777] = []Repo{{FullName: "alice/brain"}, {FullName: "alice/cell-a", Topics: []string{"brain-cell"}}, {FullName: "alice/brain-b"}}
	tok := e.connectLinkToken()
	res, body := e.get(setupURL(tok, "777", "good"))
	if res.StatusCode != 200 || !strings.Contains(body, `value="alice/brain"`) || !strings.Contains(body, `value="alice/brain-b"`) || strings.Contains(body, "alice/cell-a") {
		t.Fatalf("chooser: %d %s", res.StatusCode, body)
	}
	i := strings.Index(body, `name="pending" value="`)
	pending := body[i+len(`name="pending" value="`):]
	pending = pending[:strings.Index(pending, `"`)]
	if _, err := e.srv.Store.Get(bg(), testTenant, testSub); err != ErrNotRegistered {
		t.Fatal("must not register before the choice")
	}
	post := func(pending, repo string) (*http.Response, string) {
		r, err := http.PostForm(e.pub.URL+"/github/main", url.Values{"pending": {pending}, "repo": {repo}})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, string(b)
	}
	if r, _ := post(pending, "alice/cell-a"); r.StatusCode != 400 { // a cell is not offered
		t.Fatalf("cell choice: %d", r.StatusCode)
	}
	// that attempt consumed the pending choice (single use)
	if r, _ := post(pending, "alice/brain-b"); r.StatusCode != http.StatusGone {
		t.Fatalf("reuse after failure: %d", r.StatusCode)
	}
	tok = e.connectLinkToken()
	_, body = e.get(setupURL(tok, "777", "good"))
	i = strings.Index(body, `name="pending" value="`)
	pending = body[i+len(`name="pending" value="`):]
	pending = pending[:strings.Index(pending, `"`)]
	if r, b := post(pending, "alice/brain-b"); r.StatusCode != 200 || !strings.Contains(b, "Fertig") {
		t.Fatalf("choice: %d %s", r.StatusCode, b)
	}
	reg, err := e.srv.Store.Get(bg(), testTenant, testSub)
	if err != nil || reg.MainRepo != "alice/brain-b" {
		t.Fatalf("registration %+v %v", reg, err)
	}
	if r, _ := post(pending, "alice/brain-b"); r.StatusCode != http.StatusGone {
		t.Fatalf("second use: %d", r.StatusCode)
	}
}

func TestSetupWithoutBrainRepoAndOrgRequest(t *testing.T) {
	e := newEnv(t)
	e.gh.repos[777] = []Repo{{FullName: "alice/cell-a", Topics: []string{"brain-cell"}}}
	tok := e.connectLinkToken()
	res, body := e.get(setupURL(tok, "777", "good"))
	if res.StatusCode != 200 || !strings.Contains(body, "Kein Brain gefunden") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if _, err := e.srv.Store.Get(bg(), testTenant, testSub); err != ErrNotRegistered {
		t.Fatal("must not register without a main repo")
	}
	res, body = e.get("/github/setup?setup_action=request&state=x")
	if res.StatusCode != 200 || !strings.Contains(body, "Anfrage gesendet") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

func TestProxyHeadersSessionAndNoUserToken(t *testing.T) {
	e := newEnv(t)
	_, secret := e.register()
	user := e.iss.mint(map[string]any{"client_id": "https://chatgpt.com/oauth/client.json"})
	res, body := e.rpc(user, map[string]string{"Mcp-Session-Id": "client-sess", "X-Brain-Sub": "usr_EVIL", "X-Brain-Tenant": "tnt_EVIL",
		"X-Brain-Agent": "claude-code", "Cookie": "a=b", "X-Forwarded-For": "6.6.6.6"}, "tools/list", nil)
	if res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if res.Header.Get("Mcp-Session-Id") != "pod-session-1" {
		t.Errorf("session id from pod lost: %q", res.Header.Get("Mcp-Session-Id"))
	}
	if !strings.Contains(string(body), `\"method\":\"tools/list\"`) || !strings.Contains(string(body), `"session_seen":"client-sess"`) {
		t.Errorf("body/session did not reach the pod: %s", body)
	}
	h := e.pod.lastHeaders()
	if h.Get("Authorization") != "Bearer "+secret {
		t.Errorf("Authorization %q", h.Get("Authorization"))
	}
	if strings.Contains(strings.Join(h.Values("Authorization"), ","), user) {
		t.Error("user token leaked")
	}
	for k, want := range map[string]string{"X-Brain-Sub": testSub, "X-Brain-Tenant": testTenant, "X-Brain-Client": "https://chatgpt.com/oauth/client.json", "X-Brain-Agent": "claude-code"} {
		if got := h.Values(k); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, want %s", k, got, want)
		}
	}
	for k, vs := range h {
		for _, v := range vs {
			if strings.Contains(v, user) {
				t.Errorf("user token in header %s", k)
			}
		}
	}
	if h.Get("Cookie") != "" || h.Get("X-Forwarded-For") == "6.6.6.6" {
		t.Errorf("client-supplied Cookie/X-Forwarded-For forwarded: %v", h)
	}
	// default agent label and invalid labels
	e.rpc(user, map[string]string{"X-Brain-Agent": "bad label;"}, "tools/list", nil)
	if got := e.pod.lastHeaders().Get("X-Brain-Agent"); got != "agent" {
		t.Errorf("agent label %q", got)
	}
}

func TestProxyStreamsSSE(t *testing.T) {
	e := newEnv(t)
	e.register()
	req, _ := http.NewRequest("GET", e.pub.URL+"/mcp?x=1", nil)
	req.Header.Set("Authorization", "Bearer "+e.iss.mint(nil))
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", "client-sess")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(res.Body)
	// the first event must arrive while the pod is still holding the stream open
	if l := readLine(t, br, 2*time.Second); l != "data: one" {
		t.Fatalf("first line %q", l)
	}
	readLine(t, br, time.Second) // blank
	close(e.pod.release)
	if l := readLine(t, br, 2*time.Second); l != "data: two" {
		t.Fatalf("second line %q", l)
	}
	if e.pod.query != "x=1" || e.pod.lastHeaders().Get("Mcp-Session-Id") != "client-sess" {
		t.Errorf("query/session not forwarded: %q %v", e.pod.query, e.pod.lastHeaders())
	}
}

func TestPodStartingMessage(t *testing.T) {
	e := newEnv(t, envOpt{notReady: true})
	e.register()
	res, body := e.rpc(e.iss.mint(nil), nil, "tools/call", map[string]any{"name": "status"})
	if res.StatusCode != 200 || !strings.Contains(string(body), "Dein Brain startet gerade, bitte in 30 Sekunden nochmal.") || !strings.Contains(string(body), `"id":1`) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if e.pod.lastHeaders() != nil {
		t.Fatal("request must not reach a pod that is not ready")
	}
	// becomes ready within the wait window
	id := PersonID(testTenant, testSub)
	go func() {
		time.Sleep(100 * time.Millisecond)
		d, _ := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{})
		d.Status.ReadyReplicas = 1
		_, _ = e.cs.AppsV1().Deployments("brain").UpdateStatus(bg(), d, metav1.UpdateOptions{})
	}()
	if res, body := e.rpc(e.iss.mint(nil), nil, "tools/list", nil); res.StatusCode != 200 || strings.Contains(string(body), "startet gerade") {
		t.Fatalf("after ready: %d %s", res.StatusCode, body)
	}
}

func TestEnsureAllOnStartAndDrift(t *testing.T) {
	e := newEnv(t)
	for _, s := range []string{"usr_A", "usr_B"} {
		r := &Registration{Sub: s, Tenant: testTenant, InstallationID: 1, GitHubLogin: "x", MainRepo: "x/brain", CreatedAt: time.Now()}
		if err := e.srv.Store.Save(bg(), r); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.RunEnsureAll(bg())
	for _, s := range []string{"usr_A", "usr_B"} {
		id := PersonID(testTenant, s)
		if _, err := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{}); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	// idempotent: the pod secret is not rotated
	id := PersonID(testTenant, "usr_A")
	s1, _ := e.srv.Starter.PodSecret(bg(), id)
	e.srv.RunEnsureAll(bg())
	if s2, _ := e.srv.Starter.PodSecret(bg(), id); s1 != s2 {
		t.Error("pod secret rotated")
	}
	// a new image rolls the Deployments
	e.srv.Starter.image = "harbor.servas.ai/brain/brain-server:new"
	e.srv.RunEnsureAll(bg())
	d, _ := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{})
	if d.Spec.Template.Spec.Containers[0].Image != "harbor.servas.ai/brain/brain-server:new" {
		t.Errorf("image not updated: %s", d.Spec.Template.Spec.Containers[0].Image)
	}
	// deleted objects are healed on a call
	_ = e.cs.AppsV1().Deployments("brain").Delete(bg(), "brain-u-"+id, metav1.DeleteOptions{})
	e.srv.RunEnsureAll(bg())
	if _, err := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+id, metav1.GetOptions{}); err != nil {
		t.Errorf("deployment not recreated: %v", err)
	}
}

func TestInternalGitHubToken(t *testing.T) {
	e := newEnv(t)
	reg, secret := e.register()
	call := func(id, bearer string) (*http.Response, []byte) {
		req, _ := http.NewRequest("POST", e.intl.URL+"/internal/github-token", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if id != "" {
			req.Header.Set("X-Brain-Id", id)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	if res, _ := call(reg.ID, "wrong"); res.StatusCode != 401 {
		t.Errorf("wrong secret: %d", res.StatusCode)
	}
	if res, _ := call(reg.ID, ""); res.StatusCode != 401 {
		t.Errorf("no secret: %d", res.StatusCode)
	}
	if res, _ := call("0123456789abcdef", secret); res.StatusCode != 404 {
		t.Errorf("unknown id: %d", res.StatusCode)
	}
	if res, _ := call("../etc", secret); res.StatusCode != 404 {
		t.Errorf("bad id: %d", res.StatusCode)
	}
	if res, _ := call("", secret); res.StatusCode != 404 {
		t.Errorf("no id: %d", res.StatusCode)
	}
	// another person's secret does not open this id
	other := &Registration{Sub: "usr_B", Tenant: testTenant, InstallationID: 777, GitHubLogin: "bob", MainRepo: "bob/brain", CreatedAt: time.Now()}
	other.ID = PersonID(other.Tenant, other.Sub)
	_ = e.srv.Store.Save(bg(), other)
	_ = e.srv.Starter.Ensure(bg(), other)
	osec, _ := e.srv.Starter.PodSecret(bg(), other.ID)
	if res, _ := call(reg.ID, osec); res.StatusCode != 401 {
		t.Errorf("foreign secret: %d", res.StatusCode)
	}
	for _, withRepos := range []bool{false, true} {
		e.gh.listInTok = withRepos
		res, b := call(reg.ID, secret)
		if res.StatusCode != 200 {
			t.Fatalf("%d %s", res.StatusCode, b)
		}
		var out struct {
			Token        string   `json:"token"`
			ExpiresAt    string   `json:"expires_at"`
			Repositories []string `json:"repositories"`
		}
		mustJSON(t, b, &out)
		if out.Token != "ghs_inst_777" || len(out.Repositories) != 1 || out.Repositories[0] != "alice/brain" {
			t.Errorf("answer %s", b)
		}
		if exp, err := time.Parse(time.RFC3339, out.ExpiresAt); err != nil || time.Until(exp) < 50*time.Minute {
			t.Errorf("expires_at %q", out.ExpiresAt)
		}
	}
	e.gh.failToken = true
	if res, b := call(reg.ID, secret); res.StatusCode != 502 || strings.Contains(string(b), "ghs_") {
		t.Errorf("github error: %d %s", res.StatusCode, b)
	}
	// the internal listener does not expose the public surface
	res, err := http.Get(e.intl.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("internal /mcp: %d", res.StatusCode)
	}
}

func TestIconAndHealth(t *testing.T) {
	e := newEnv(t)
	res, body := e.get("/icon.svg")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(body, "<svg") || !strings.Contains(body, "viewBox") {
		t.Fatalf("icon %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if res, _ := e.get("/healthz"); res.StatusCode != 200 {
		t.Fatal("healthz")
	}
}

func TestPersonID(t *testing.T) {
	id := PersonID("tnt_ORG", "usr_ALICE")
	if !idRe.MatchString(id) || id == PersonID("tnt_ORG", "usr_BOB") || id == PersonID("tnt_ORG2", "usr_ALICE") {
		t.Fatal(id)
	}
	// "a/b"+"c" vs "a"+"b/c" are different inputs only by the separator; tnt/sub never contain "/"
	if PersonID("a", "b") != PersonID("a", "b") {
		t.Fatal("not deterministic")
	}
}

func TestLoadConfigDefaultsAndRequired(t *testing.T) {
	env := map[string]string{"GITHUB_APP_ID": "1", "GITHUB_APP_SLUG": "s", "GITHUB_CLIENT_ID": "c", "GITHUB_CLIENT_SECRET": "x", "GITHUB_APP_KEY_FILE": "/k", "BRAIN_POD_IMAGE": "img", "NAMESPACE": "brain"}
	get := func(k string) string { return env[k] }
	c, err := LoadConfig(get)
	if err != nil {
		t.Fatal(err)
	}
	if c.TokenIssuer != "https://access.servas.ai" || c.AuthServer != "https://access.servas.ai" || c.ResourceURI != "https://brain.servas.ai/mcp" ||
		c.Scope != "brain" || c.MetadataURL() != "https://brain.servas.ai/.well-known/oauth-protected-resource/mcp" ||
		c.HubInternalURL != "http://brain-hub.brain.svc.cluster.local:8081" {
		t.Fatalf("%+v", c)
	}
	env["AUTH_SERVER"] = "https://synclog.in/"
	env["TOKEN_ISSUERS_ACCEPTED"] = "https://synclog.in, https://api.synclog.in"
	c, _ = LoadConfig(get)
	if c.AuthServer != "https://synclog.in" || len(c.AcceptedIssuers) != 2 || c.TokenIssuer != "https://access.servas.ai" {
		t.Fatalf("%+v", c)
	}
	delete(env, "GITHUB_CLIENT_SECRET")
	if _, err := LoadConfig(get); err == nil || !strings.Contains(err.Error(), "GITHUB_CLIENT_SECRET") {
		t.Fatalf("err %v", err)
	}
}

func TestGitHubClient(t *testing.T) {
	g := newFakeGitHub(t)
	c := &GitHub{AppID: "12345", ClientID: "Iv1.client", ClientSecret: "shh", Key: g.key, API: g.srv.URL, Web: g.srv.URL}
	ctx := context.Background()
	ut, err := c.ExchangeCode(ctx, "good")
	if err != nil || ut.Access != "ghu_access" || ut.Refresh != "ghr_refresh" || ut.ExpiresIn != 8*time.Hour {
		t.Fatalf("exchange %+v %v", ut, err)
	}
	ut2, err := c.RefreshUser(ctx, "ghr_refresh")
	if err != nil || ut2.Refresh != "ghr_refresh2" {
		t.Fatalf("refresh %+v %v", ut2, err)
	}
	if _, err := c.ExchangeCode(ctx, "bad"); err == nil || strings.Contains(err.Error(), "shh") {
		t.Fatalf("bad code: %v", err)
	}
	if _, err := c.InstallationToken(ctx, 12, nil); err == nil {
		t.Fatal("unknown installation must fail")
	} else if ae, ok := err.(*APIError); !ok || ae.Status != 404 {
		t.Fatalf("%v", err)
	}
	// App JWT is RS256 with the App id as issuer and <= 10 minutes
	jw, _ := c.AppJWT()
	parts := strings.Split(jw, ".")
	var claims struct {
		Iss      string `json:"iss"`
		Iat, Exp int64
	}
	pb, _ := decodeSeg(parts[1])
	_ = json.Unmarshal(pb, &claims)
	if claims.Iss != "12345" || claims.Exp-claims.Iat > 600+60 || claims.Exp <= time.Now().Unix() {
		t.Fatalf("claims %+v", claims)
	}
}

func TestSecretsNeverLogged(t *testing.T) {
	e := newEnv(t)
	tok := e.connectLinkToken()
	e.get(setupURL(tok, "777", "good"))
	e.get(setupURL(tok, "999", "good"))
	_, secret := e.register()
	user := e.iss.mint(nil)
	e.rpc(user, nil, "tools/list", nil)
	for _, s := range []string{"ghu_access", "ghr_refresh", "ghs_inst", secret, user, "shh", tok} {
		if strings.Contains(e.log.String(), s) {
			t.Errorf("log contains a secret: %q", s)
		}
	}
}

var _ = corev1.SecretTypeOpaque

// Both containers run under tini (PID 1 reaps orphans, see tiniPath).
func TestSandboxContainerRunsServe(t *testing.T) {
	e := newEnv(t)
	r, _ := e.register()
	d, err := e.cs.AppsV1().Deployments("brain").Get(bg(), "brain-u-"+r.ID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == "sandbox" {
			if strings.Join(c.Command, " ") != "/usr/bin/tini -- /usr/local/bin/brain-sandbox" || len(c.Args) != 1 || c.Args[0] != "serve" {
				t.Fatalf("sandbox command %v args %v", c.Command, c.Args)
			}
			seen++
		}
		if c.Name == "brain" {
			if strings.Join(c.Command, " ") != "/usr/bin/tini -- /usr/local/bin/brain-pod" {
				t.Fatalf("brain command %v", c.Command)
			}
			seen++
		}
	}
	if seen != 2 {
		t.Fatalf("want brain and sandbox containers, saw %d", seen)
	}
}

// A placeholder App key must not stop the hub: it serves /healthz, the metadata,
// the 401 challenge and connect; only GitHub-dependent requests fail, clearly.
func TestPlaceholderGitHubConfig(t *testing.T) {
	dir := t.TempDir()
	kf := dir + "/app.pem"
	if err := os.WriteFile(kf, []byte("PLACEHOLDER not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGitHubOrStub(&Config{AppKeyFile: kf, AppID: "x"})
	if err == nil || g == nil || g.Configured() {
		t.Fatalf("want stub with error, got %v %v", g, err)
	}
	e := newEnv(t)
	e.srv.GH = g
	if res, _ := e.get("/healthz"); res.StatusCode != 200 {
		t.Fatalf("healthz %d", res.StatusCode)
	}
	if res, body := e.get("/.well-known/oauth-protected-resource/mcp"); res.StatusCode != 200 || !strings.Contains(body, testResource) {
		t.Fatalf("metadata %d %s", res.StatusCode, body)
	}
	if res, _ := e.get("/mcp"); res.StatusCode != 401 {
		t.Fatalf("challenge %d", res.StatusCode)
	}
	tok := e.iss.mint(nil)
	_, b := e.rpc(tok, nil, "tools/call", map[string]any{"name": "connect"})
	if !strings.Contains(string(b), "https://brain.servas.ai/connect/") {
		t.Fatalf("connect: %s", b)
	}
	link := e.connectLinkToken()
	if res, body := e.get("/connect/" + link); res.StatusCode >= 500 || !strings.Contains(body, "Brain ist noch nicht fertig eingerichtet: Die Verbindung zu GitHub fehlt noch. Versuch es später noch einmal.") {
		t.Fatalf("connect page %d %s", res.StatusCode, body)
	}
	if res, body := e.get(setupURL(link, "777", "code")); res.StatusCode >= 500 || !strings.Contains(body, "Brain ist noch nicht fertig eingerichtet: Die Verbindung zu GitHub fehlt noch. Versuch es später noch einmal.") {
		t.Fatalf("setup %d %s", res.StatusCode, body)
	}
	if _, err := g.InstallationToken(bg(), 1, nil); !errors.Is(err, ErrGitHubNotConfigured) {
		t.Fatalf("installation token: %v", err)
	}
}

// ---- repo scope (a person only ever gets the repos they may write) --------------

func pendingFrom(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `name="pending" value="`)
	if i < 0 {
		t.Fatalf("no chooser in %s", body)
	}
	p := body[i+len(`name="pending" value="`):]
	return p[:strings.Index(p, `"`)]
}

// A collaborator sees the installation in /user/installations, but the user token
// lists only the repos they can use. A foreign private main repo is neither
// offered nor registrable.
func TestSetupCollaboratorCannotRegisterForeignMainRepo(t *testing.T) {
	e := newEnv(t)
	e.gh.repos[777] = []Repo{{FullName: "alice/brain"}, {FullName: "alice/private-b"}, {FullName: "alice/cell-x", Topics: []string{"brain-cell"}}}
	// the user may write only a cell repo, and merely read the private main repo
	e.gh.userRepos[777] = []Repo{pushRepo("alice/cell-x", "brain-cell"), pullRepo("alice/brain")}
	tok := e.connectLinkToken()
	res, body := e.get(setupURL(tok, "777", "good"))
	if res.StatusCode != 200 || !strings.Contains(body, "Kein Brain gefunden") || !strings.Contains(body, "Schreibzugriff") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if strings.Contains(body, "alice/brain") || strings.Contains(body, "private-b") {
		t.Fatalf("foreign repo offered: %s", body)
	}
	if _, err := e.srv.Store.Get(bg(), testTenant, testSub); err != ErrNotRegistered {
		t.Fatalf("no registration on a foreign main repo: %v", err)
	}
	if e.gh.tokenReqs != 0 {
		t.Fatal("no installation token may be minted during setup")
	}

	// with one writable main repo among foreign ones: chooser offers only that one,
	// and a hand-crafted POST for the foreign repo is refused
	e.gh.userRepos[777] = []Repo{pushRepo("alice/shared"), pushRepo("alice/shared-2"), pullRepo("alice/brain"), pushRepo("alice/cell-x", "brain-cell")}
	e.gh.repos[777] = append(e.gh.repos[777], Repo{FullName: "alice/shared"}, Repo{FullName: "alice/shared-2"})
	tok = e.connectLinkToken()
	_, body = e.get(setupURL(tok, "777", "good"))
	if !strings.Contains(body, `value="alice/shared"`) || !strings.Contains(body, `value="alice/shared-2"`) || strings.Contains(body, "alice/brain") || strings.Contains(body, "alice/cell-x") {
		t.Fatalf("chooser: %s", body)
	}
	pending := pendingFrom(t, body)
	r, err := http.PostForm(e.pub.URL+"/github/main", url.Values{"pending": {pending}, "repo": {"alice/brain"}})
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 400 {
		t.Fatalf("foreign repo choice: %d", r.StatusCode)
	}
	if _, err := e.srv.Store.Get(bg(), testTenant, testSub); err != ErrNotRegistered {
		t.Fatalf("registered on a foreign repo: %v", err)
	}
}

// A repo with pull only is not offered, not stored and not in the token; the
// token request lists exactly the writable repo names and the pod gets only those.
func TestScopedRegistrationAndToken(t *testing.T) {
	e := newEnv(t)
	e.gh.repos[777] = []Repo{{FullName: "alice/brain"}, {FullName: "alice/cell-a", Topics: []string{"brain-cell"}},
		{FullName: "alice/cell-ro", Topics: []string{"brain-cell"}}, {FullName: "alice/secret"}}
	e.gh.userRepos[777] = []Repo{pushRepo("alice/brain"), pushRepo("alice/cell-a", "brain-cell"), pullRepo("alice/cell-ro", "brain-cell"), pullRepo("alice/secret")}
	tok := e.connectLinkToken()
	if res, body := e.get(setupURL(tok, "777", "good")); res.StatusCode != 200 || !strings.Contains(body, "Fertig") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	reg, err := e.srv.Store.Get(bg(), testTenant, testSub)
	if err != nil || reg.MainRepo != "alice/brain" {
		t.Fatalf("registration %+v %v", reg, err)
	}
	if strings.Join(reg.Repos, ",") != "alice/brain,alice/cell-a" {
		t.Fatalf("repos %v", reg.Repos)
	}
	sec, err := e.cs.CoreV1().Secrets("brain").Get(bg(), "brain-reg-"+reg.ID, metav1.GetOptions{})
	if err != nil || string(sec.Data["repos"]) != "alice/brain\nalice/cell-a" {
		t.Fatalf("secret repos %q %v", sec.Data["repos"], err)
	}
	// read back from the Secret (not the cache)
	got, err := fromSecret(sec)
	if err != nil || strings.Join(got.Repos, ",") != "alice/brain,alice/cell-a" {
		t.Fatalf("fromSecret %+v %v", got, err)
	}
	podSecret, err := e.srv.Starter.PodSecret(bg(), reg.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, withRepos := range []bool{false, true} { // the answer must not depend on the fake's listing mode
		e.gh.listInTok = withRepos
		e.gh.tokenBodies = nil
		res, b := e.githubToken(reg.ID, podSecret)
		if res.StatusCode != 200 {
			t.Fatalf("%d %s", res.StatusCode, b)
		}
		var out struct {
			Token        string   `json:"token"`
			Repositories []string `json:"repositories"`
		}
		mustJSON(t, b, &out)
		if out.Token != "ghs_inst_777" || strings.Join(out.Repositories, ",") != "alice/brain,alice/cell-a" {
			t.Fatalf("answer %s", b)
		}
		if len(e.gh.tokenBodies) != 1 || !e.gh.tokenBodies[0].hasRepos || strings.Join(e.gh.tokenBodies[0].Repositories, ",") != "brain,cell-a" {
			t.Fatalf("token request %+v", e.gh.tokenBodies)
		}
	}
}

func TestInstallationTokenRequestBody(t *testing.T) {
	g := newFakeGitHub(t)
	g.repos[777] = []Repo{{FullName: "alice/brain"}, {FullName: "alice/cell-a"}}
	c := &GitHub{AppID: "12345", ClientID: "Iv1.client", ClientSecret: "shh", Key: g.key, API: g.srv.URL, Web: g.srv.URL}
	tk, err := c.InstallationToken(bg(), 777, []string{"alice/cell-a"})
	if err != nil || len(tk.Repositories) != 1 || tk.Repositories[0] != "alice/cell-a" {
		t.Fatalf("%+v %v", tk, err)
	}
	if len(g.tokenBodies) != 1 || !g.tokenBodies[0].hasRepos || len(g.tokenBodies[0].Repositories) != 1 || g.tokenBodies[0].Repositories[0] != "cell-a" {
		t.Fatalf("body %+v", g.tokenBodies)
	}
	// unrestricted: no "repositories" key at all
	g.tokenBodies = nil
	tk, err = c.InstallationToken(bg(), 777, nil)
	if err != nil || len(tk.Repositories) != 2 || g.tokenBodies[0].hasRepos {
		t.Fatalf("%+v %v %+v", tk, err, g.tokenBodies)
	}
	// a repo outside the installation fails instead of widening the token
	if _, err := c.InstallationToken(bg(), 777, []string{"alice/nope"}); err == nil {
		t.Fatal("unknown repo must fail")
	}
	if _, err := c.InstallationToken(bg(), 777, []string{"noslash"}); err == nil {
		t.Fatal("malformed repo must fail")
	}
}

// A registration made before the repo scope existed keeps the old behaviour only
// on the person's own user installation.
func TestLegacyRegistration(t *testing.T) {
	// own user installation (also with other letter case): works, unrestricted
	for _, login := range []string{"alice", "Alice"} {
		e := newEnv(t)
		e.gh.accounts[777] = fakeAccount{login, "User"}
		reg, secret := e.register()
		res, b := e.githubToken(reg.ID, secret)
		if res.StatusCode != 200 {
			t.Fatalf("own installation (%s): %d %s", login, res.StatusCode, b)
		}
		if len(e.gh.tokenBodies) != 1 || e.gh.tokenBodies[0].hasRepos {
			t.Fatalf("legacy token must stay unrestricted: %+v", e.gh.tokenBodies)
		}
		var out struct {
			Repositories []string `json:"repositories"`
		}
		mustJSON(t, b, &out)
		if len(out.Repositories) != 1 || out.Repositories[0] != "alice/brain" {
			t.Fatalf("answer %s", b)
		}
	}
	// foreign user installation, an organisation with the same login, and an
	// organisation installation: reconnect required, no token minted
	for name, acc := range map[string]fakeAccount{"foreign": {"bob", "User"}, "org-same-login": {"alice", "Organization"}, "org": {"acme", "Organization"}} {
		e := newEnv(t)
		e.gh.accounts[777] = acc
		reg, secret := e.register()
		res, b := e.githubToken(reg.ID, secret)
		var out map[string]string
		mustJSON(t, b, &out)
		if res.StatusCode != 403 || out["error"] != "reconnect required" {
			t.Fatalf("%s: %d %s", name, res.StatusCode, b)
		}
		if e.gh.tokenReqs != 0 {
			t.Fatalf("%s: no token may be minted", name)
		}
		if !strings.Contains(e.log.String(), "reconnect required") || strings.Contains(e.log.String(), "ghs_") {
			t.Fatalf("%s: log %q", name, e.log.String())
		}
	}
	// the installation account cannot be read: a GitHub error, never an open token
	e := newEnv(t)
	delete(e.gh.accounts, 777)
	reg, secret := e.register()
	if res, _ := e.githubToken(reg.ID, secret); res.StatusCode != 502 || e.gh.tokenReqs != 0 {
		t.Fatalf("no account: %d", res.StatusCode)
	}
}

func TestStoreReposRoundTrip(t *testing.T) {
	e := newEnv(t)
	r := &Registration{Sub: testSub, Tenant: testTenant, InstallationID: 777, GitHubLogin: "alice", MainRepo: "alice/brain", Repos: []string{"alice/brain", "alice/cell"}, CreatedAt: time.Now()}
	if err := e.srv.Store.Save(bg(), r); err != nil {
		t.Fatal(err)
	}
	l, err := NewStore(e.cs, "brain").List(bg())
	if err != nil || len(l) != 1 || strings.Join(l[0].Repos, ",") != "alice/brain,alice/cell" {
		t.Fatalf("%+v %v", l, err)
	}
	// legacy secret: no "repos" key
	legacy := &Registration{Sub: "usr_L", Tenant: testTenant, InstallationID: 777, GitHubLogin: "alice", MainRepo: "alice/brain", CreatedAt: time.Now()}
	if err := e.srv.Store.Save(bg(), legacy); err != nil {
		t.Fatal(err)
	}
	sec, _ := e.cs.CoreV1().Secrets("brain").Get(bg(), "brain-reg-"+PersonID(testTenant, "usr_L"), metav1.GetOptions{})
	if _, has := sec.Data["repos"]; has {
		t.Fatal("legacy registration must not get a repos key")
	}
	if g, err := fromSecret(sec); err != nil || len(g.Repos) != 0 {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestPersonUID(t *testing.T) {
	a, b := PersonID("tnt_1", "usr_a"), PersonID("tnt_1", "usr_b")
	ua, ub := personUID(a), personUID(b)
	if ua != personUID(a) {
		t.Fatal("personUID must be deterministic")
	}
	if ua == ub {
		t.Errorf("two people share UID %d", ua)
	}
	for _, u := range []int64{ua, ub} {
		if u < personUIDBase || u >= personUIDBase+personUIDSpan || u > 1<<31-1 {
			t.Errorf("UID %d out of range", u)
		}
	}
}
