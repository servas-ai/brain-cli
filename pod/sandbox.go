package pod

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
)

// SandboxRequest/SandboxResult are Interface 3 (one JSON request per connection).
type SandboxRequest struct {
	Command   string `json:"command"`
	TimeoutMS int    `json:"timeout_ms"`
	MaxOutput int    `json:"max_output"`
}

type SandboxResult struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"` // sandbox-internal failure (see CHANGES.md)
}

const (
	DefaultRunTimeoutMS = 15000
	DefaultRunMaxOutput = 30000
)

// Sandbox is the client of the sandbox container's unix socket.
type Sandbox struct{ Socket string }

func (s Sandbox) Run(ctx context.Context, command string) (SandboxResult, error) {
	var res SandboxResult
	req := SandboxRequest{Command: command, TimeoutMS: DefaultRunTimeoutMS, MaxOutput: DefaultRunMaxOutput}
	dctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond+10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "unix", s.Socket)
	if err != nil {
		return res, fmt.Errorf("sandbox not reachable: %w", err)
	}
	defer conn.Close()
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return res, fmt.Errorf("sandbox write: %w", err)
	}
	// Do not half-close (CloseWrite): the sandbox reads after the request to
	// notice a client that went away, and EOF there kills the command (137).
	b, err := io.ReadAll(io.LimitReader(conn, 4<<20))
	if err != nil {
		return res, fmt.Errorf("sandbox read: %w", err)
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return res, fmt.Errorf("sandbox answer is not JSON")
	}
	if res.Error != "" {
		return res, fmt.Errorf("sandbox error: %s", res.Error)
	}
	return res, nil
}

// FormatRun renders a sandbox result for the agent.
func FormatRun(r SandboxResult) string {
	out := r.Stdout
	if r.Stderr != "" {
		if out != "" && out[len(out)-1] != '\n' {
			out += "\n"
		}
		out += "[stderr]\n" + r.Stderr
	}
	if r.TimedOut {
		out += "\n[timed out: the command was killed]"
	}
	if r.Truncated {
		out += "\n[output truncated: narrow the search, e.g. rg -l first, or add | head]"
	}
	if r.ExitCode != 0 && !r.TimedOut {
		out += fmt.Sprintf("\n[exit code %d]", r.ExitCode)
	}
	if out == "" {
		out = "(no output)"
	}
	return out
}
