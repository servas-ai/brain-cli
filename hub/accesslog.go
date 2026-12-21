package hub

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// peekLimit bounds how much of an MCP request body is read to find tool names.
const peekLimit = 1 << 20

// statusRecorder remembers the status code. It keeps Flush (SSE) and Unwrap.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.status, r.wrote = http.StatusOK, true
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if !r.wrote {
		r.status, r.wrote = http.StatusOK, true
	}
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logPath returns the request path for the log: the connect token is replaced,
// control characters are dropped, long paths are cut. Never the query string.
func logPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "/connect/"); ok && rest != "" {
		return "/connect/…"
	}
	var b strings.Builder
	for _, c := range p {
		if unicode.IsPrint(c) && c != ' ' {
			b.WriteRune(c)
		}
		if b.Len() >= 120 {
			b.WriteString("…")
			break
		}
	}
	return b.String()
}

// toolNames extracts the names of tools/call requests from a JSON-RPC body
// (single or batch). Names only; arguments are never looked at.
func toolNames(body []byte) []string {
	body = bytes.TrimSpace(body)
	var reqs []rpcRequest
	if len(body) > 0 && body[0] == '[' {
		if json.Unmarshal(body, &reqs) != nil {
			return nil
		}
	} else {
		var q rpcRequest
		if json.Unmarshal(body, &q) != nil {
			return nil
		}
		reqs = []rpcRequest{q}
	}
	var out []string
	for _, q := range reqs {
		if q.Method != "tools/call" {
			continue
		}
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(q.Params, &p)
		if toolNameRe.MatchString(p.Name) {
			out = append(out, p.Name)
		} else {
			out = append(out, "?")
		}
	}
	return out
}

// accessLog logs one line per request: method, path, status, duration, agent
// claim and (MCP tools/call) tool name. Health probes are skipped.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		var tools []string
		if r.Method == http.MethodPost && r.URL.Path == "/mcp" && r.Body != nil {
			peek, _ := io.ReadAll(io.LimitReader(r.Body, peekLimit))
			tools = toolNames(peek)
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(peek), r.Body), r.Body}
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					s.logAccess(r, 499, start, tools)
					panic(v)
				}
				s.Log.Printf("panic in %s %s: %v", r.Method, logPath(r.URL.Path), v)
				if !rec.wrote {
					if r.URL.Path == "/mcp" {
						http.Error(rec, "Internal Server Error", http.StatusInternalServerError)
					} else {
						// a person must never see the edge's maintenance page
						writePage(rec, 200, page{Title: "Das hat nicht geklappt", Lines: []string{"Brain hatte einen Fehler. Versuch es später noch einmal."}})
					}
				}
			}
			s.logAccess(r, rec.status, start, tools)
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *Server) logAccess(r *http.Request, status int, start time.Time, tools []string) {
	agent := r.Header.Get("X-Brain-Agent")
	if !agentRe.MatchString(agent) {
		agent = "-"
	}
	line := r.Method + " " + logPath(r.URL.Path) + " " + strconv.Itoa(status) + " " + time.Since(start).Round(time.Millisecond).String() + " agent=" + agent
	if len(tools) > 0 {
		line += " tool=" + strings.Join(tools, ",")
	}
	s.Log.Printf("access: %s", line)
}
