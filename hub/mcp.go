package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"

	"github.com/servas-ai/accessone/sdk/go/aoresource"
	"github.com/servas-ai/brain-cli/pod"
)

const maxProxyBody = 16 << 20

var toolNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

var agentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

type proxy struct {
	s  *Server
	rp *httputil.ReverseProxy
}

type ctxKey int

const (
	keyReg ctxKey = iota
	keyClaims
	keySecret
)

func newProxy(s *Server) *proxy {
	p := &proxy{s: s}
	p.rp = &httputil.ReverseProxy{
		FlushInterval: -1, // stream SSE immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			reg := pr.In.Context().Value(keyReg).(*Registration)
			claims := pr.In.Context().Value(keyClaims).(*aoresource.Claims)
			secret, _ := pr.In.Context().Value(keySecret).(string)
			target := s.PodURL(reg.ID)
			pr.SetURL(target)
			pr.Out.URL.Path = target.Path
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			h := pr.Out.Header
			// Never forward the user's token or cookies; no client-supplied X-Brain-*.
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), "x-brain-") || strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
					delete(h, k)
				}
			}
			agent := pr.In.Header.Get("X-Brain-Agent")
			if !agentRe.MatchString(agent) {
				agent = "agent"
			}
			h.Del("Cookie")
			h.Set("Authorization", "Bearer "+secret)
			h.Set("X-Brain-Sub", claims.Subject)
			h.Set("X-Brain-Tenant", claims.Tenant)
			h.Set("X-Brain-Client", claims.ClientID)
			h.Set("X-Brain-Agent", agent)
		},
		Transport: s.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.Log.Printf("proxy: %v", err)
			http.Error(w, "Brain nicht erreichbar", http.StatusBadGateway)
		},
	}
	return p
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	tok := bearerToken(r)
	var err error
	var claims *aoresource.Claims
	if tok == "" {
		err = &aoresource.Error{Code: "invalid_token", Msg: "missing bearer token"}
	} else {
		claims, err = s.Verifier.Verify(r.Context(), tok)
	}
	if err != nil {
		if tok == "" {
			// RFC 6750: no credentials -> challenge without an error code.
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+s.Cfg.MetadataURL()+`", scope="`+s.Cfg.Scope+`"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		aoresource.Challenge(w, err, s.Cfg.MetadataURL(), s.Cfg.Scope)
		return
	}
	reg, err := s.Store.Get(r.Context(), claims.Tenant, claims.Subject)
	if errors.Is(err, ErrNotRegistered) {
		s.handleUnregistered(w, r, claims)
		return
	}
	if err != nil {
		s.Log.Printf("mcp: registration lookup: %v", err)
		http.Error(w, "Brain-Speicher nicht erreichbar", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxProxyBody)
	secret, err := s.Starter.PodSecret(r.Context(), reg.ID)
	if errors.Is(err, ErrNotRegistered) {
		// Registered but pod objects are gone: recreate.
		if err = s.Starter.Ensure(r.Context(), reg); err == nil {
			secret, err = s.Starter.PodSecret(r.Context(), reg.ID)
		}
	}
	if err != nil {
		s.Log.Printf("mcp: pod secret %s: %v", reg.ID, err)
		s.startingMessage(w, r)
		return
	}
	if err := s.Starter.WaitReady(r.Context(), reg.ID); err != nil {
		if errors.Is(err, ErrNotReady) {
			_ = s.Starter.Ensure(r.Context(), reg) // heals deleted objects; no-op otherwise
		}
		s.startingMessage(w, r)
		return
	}
	ctx := context.WithValue(r.Context(), keyReg, reg)
	ctx = context.WithValue(ctx, keyClaims, claims)
	ctx = context.WithValue(ctx, keySecret, secret)
	s.proxy.rp.ServeHTTP(w, r.WithContext(ctx))
}

// startingMessage answers an MCP request while the pod is not ready.
func (s *Server) startingMessage(w http.ResponseWriter, r *http.Request) {
	const msg = "Dein Brain startet gerade, bitte in 30 Sekunden nochmal."
	var id json.RawMessage
	if r.Method == http.MethodPost {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(b, &req) == nil {
			id = req.ID
		}
	}
	if len(id) == 0 {
		w.Header().Set("Retry-After", "30")
		http.Error(w, msg, http.StatusServiceUnavailable)
		return
	}
	writeRPC(w, 200, rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32000, Message: msg}})
}

// ---- unregistered callers: one tool, "connect" --------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func writeRPC(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var supportedProtocols = map[string]bool{"2024-11-05": true, "2025-03-26": true, "2025-06-18": true, "2025-11-25": true}

func (s *Server) handleUnregistered(w http.ResponseWriter, r *http.Request, c *aoresource.Claims) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		var batch []rpcRequest
		if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
			writeRPC(w, 400, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
			return
		}
		var out []rpcResponse
		for _, q := range batch {
			if resp, ok := s.unregisteredCall(q, c); ok {
				out = append(out, resp)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPC(w, 200, out)
		return
	}
	var q rpcRequest
	if json.Unmarshal(body, &q) != nil || q.Method == "" {
		writeRPC(w, 400, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	resp, ok := s.unregisteredCall(q, c)
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeRPC(w, 200, resp)
}

func (s *Server) unregisteredCall(q rpcRequest, c *aoresource.Claims) (rpcResponse, bool) {
	if len(q.ID) == 0 { // notification
		return rpcResponse{}, false
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: q.ID}
	switch q.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(q.Params, &p)
		pv := "2025-06-18"
		if supportedProtocols[p.ProtocolVersion] {
			pv = p.ProtocolVersion
		}
		resp.Result = map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "Brain", "title": "Brain", "version": "1"},
			"instructions":    "Dein Brain ist noch nicht verbunden. Rufe das Werkzeug connect auf; danach funktionieren run, write und status ohne neue Verbindung.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		// Same run/write/status as the pod (one source), plus connect: a client caches
		// the list, so the person must not need to reconnect after connecting.
		tools := []any{}
		for _, t := range pod.Tools() {
			tools = append(tools, t)
		}
		tools = append(tools, map[string]any{
			"name":        "connect",
			"title":       "Brain verbinden",
			"description": "Verbindet dein Brain mit GitHub. Gibt einen Link zurück, den du öffnest. Rufe es auf, wenn der Nutzer sein Brain noch nicht verbunden hat.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
		})
		resp.Result = map[string]any{"tools": tools}
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(q.Params, &p)
		switch p.Name {
		case "connect", "run", "write", "status":
		default:
			resp.Error = &rpcError{Code: -32602, Message: "Unbekanntes Werkzeug. Dein Brain ist noch nicht verbunden, nutze connect."}
			return resp, true
		}
		link := s.newConnectLink(c.Tenant, c.Subject)
		resp.Result = map[string]any{"content": []any{map[string]any{"type": "text",
			"text": "Dein Brain ist noch nicht verbunden. Öffne diesen Link: " + link + " (gilt 15 Minuten, einmal benutzbar)"}}}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found"}
	}
	return resp, true
}
