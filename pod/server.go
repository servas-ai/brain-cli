package pod

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const runDescription = `Run a read-only shell command in the Brain folder (cwd = Brain root). ` +
	`Start with: cat AGENTS.md. Then navigate: cat _workspaces.md, cat <dir>/_kinder.md, ` +
	`rg -i "<term>" _katalog/, rg -n "<text>" --glob "*.md". ` +
	`Available: rg, grep, sed, awk, cat, ls, find, head, tail, wc, diff, sort. ` +
	`No network, no writing (use the write tool to change notes), 15 s timeout, output capped at 30000 bytes.`

const writeDescription = `Write notes into the Brain and merge them at once (the change is visible to run immediately). ` +
	`Only .md and .yml files; paths relative to the Brain root; workspaces/<cell>/... goes to that cell's repo; ` +
	`one repo per call; personal/ and generated files (_kinder.md, _katalog/, _workspaces.md, _perspektive.md) are refused. ` +
	`A node's README.md needs the frontmatter that "brain check" demands (id, owner, scope, status, summary, evidence, review_by). ` +
	`Secrets are rejected. Changes to the root AGENTS.md/CLAUDE.md, and pushes the repo refuses (protected branch), become a pull request that a human must merge. ` +
	`More than 5 deletions need confirm_delete=true. Limits: 50 files, 1 MiB per file, 5 MiB per call.`

const statusDescription = "Show the repos of this Brain (main and cells), head commits, last refresh and errors."

type RunInput struct {
	Command string `json:"command" jsonschema:"shell command, e.g. rg -n foo ."`
}

type StatusInput struct{}

// Server wires the tools to the pod parts.
type Server struct {
	Cfg     Config
	Manager *Manager
	Writer  *Writer
	Sandbox Sandbox
}

func callerFrom(req *mcp.CallToolRequest) Caller {
	var h http.Header
	if ex := req.GetExtra(); ex != nil {
		h = ex.Header
	}
	return Caller{Sub: h.Get("X-Brain-Sub"), Tenant: h.Get("X-Brain-Tenant"), Client: h.Get("X-Brain-Client"), Agent: h.Get("X-Brain-Agent")}
}

// Tools returns the definitions of the tools run, write and status, with their
// input schemas. The pod serves them and the hub shows the same ones to
// callers whose Brain is not connected yet, so both read this single source.
func Tools() []*mcp.Tool {
	mk := func(name, desc string, ann *mcp.ToolAnnotations, in any) *mcp.Tool {
		var sc *jsonschema.Schema
		var err error
		switch in.(type) {
		case RunInput:
			sc, err = jsonschema.For[RunInput](nil)
		case WriteInput:
			sc, err = jsonschema.For[WriteInput](nil)
		default:
			sc, err = jsonschema.For[StatusInput](nil)
		}
		if err != nil {
			panic("pod: tool schema " + name + ": " + err.Error())
		}
		return &mcp.Tool{Name: name, Description: desc, Annotations: ann, InputSchema: sc}
	}
	return []*mcp.Tool{
		mk("run", runDescription, &mcp.ToolAnnotations{ReadOnlyHint: true, Title: "Search and read the Brain"}, RunInput{}),
		mk("write", writeDescription, &mcp.ToolAnnotations{Title: "Write notes into the Brain"}, WriteInput{}),
		mk("status", statusDescription, &mcp.ToolAnnotations{ReadOnlyHint: true, Title: "Brain status"}, StatusInput{}),
	}
}

func (s *Server) MCP() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "brain", Version: "1"}, nil)
	t := Tools()
	mcp.AddTool(srv, t[0],
		func(ctx context.Context, req *mcp.CallToolRequest, in RunInput) (*mcp.CallToolResult, any, error) {
			if strings.TrimSpace(in.Command) == "" {
				return nil, nil, errors.New("command is required, e.g. cat AGENTS.md")
			}
			if !s.Manager.Ready() {
				return nil, nil, errors.New("the Brain is still starting; try again in a few seconds")
			}
			res, err := s.Sandbox.Run(ctx, in.Command)
			if err != nil {
				return nil, nil, err
			}
			return textResult(FormatRun(res), false), nil, nil
		})
	mcp.AddTool(srv, t[1],
		func(ctx context.Context, req *mcp.CallToolRequest, in WriteInput) (*mcp.CallToolResult, any, error) {
			res, err := s.Writer.Write(ctx, callerFrom(req), in)
			if err != nil {
				return nil, nil, err
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return textResult(res.Message+"\n\n"+string(b), false), nil, nil
		})
	mcp.AddTool(srv, t[2],
		func(ctx context.Context, req *mcp.CallToolRequest, in StatusInput) (*mcp.CallToolResult, any, error) {
			b, _ := json.MarshalIndent(s.Manager.Status(), "", "  ")
			return textResult(string(b), false), nil, nil
		})
	return srv
}

func textResult(t string, isErr bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: t}}, IsError: isErr}
}

// Handler serves /mcp, /healthz, /readyz.
func (s *Server) Handler() http.Handler {
	srv := s.MCP()
	mcpH := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true})
	mux := http.NewServeMux()
	mux.Handle("/mcp", s.requireSecret(mcpH))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.Manager.Ready() {
			w.Write([]byte("ready\n"))
			return
		}
		http.Error(w, "starting", http.StatusServiceUnavailable)
	})
	return mux
}

// requireSecret checks the pod secret on every MCP request (constant time).
func (s *Server) requireSecret(next http.Handler) http.Handler {
	want := []byte(s.Cfg.Secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(want) == 0 || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="brain-pod"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
