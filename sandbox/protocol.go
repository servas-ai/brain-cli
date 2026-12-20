// Package sandbox runs untrusted read-only shell commands for the Brain pod.
//
// Interface 3 (see bau/DESIGN.md): the pod sends one JSON Request per
// connection on a unix socket and receives one JSON Response. The server
// re-executes itself as a child ("brain-sandbox exec") which locks itself
// down (rlimits, no_new_privs, Landlock, seccomp) and then execs /bin/sh -c.
package sandbox

const (
	DefaultTimeoutMS = 15000
	MaxTimeoutMS     = 60000
	DefaultMaxOutput = 30000
	MaxMaxOutput     = 1 << 20
	MaxRequestBytes  = 1 << 20
)

// Request is the wire request.
type Request struct {
	Command   string `json:"command"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
	MaxOutput int    `json:"max_output,omitempty"`
}

// Response is the wire answer. Error is set only when the sandbox itself
// failed (bad request, cannot start); a failing command is a normal answer.
type Response struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}
