package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Server serves Interface 3 on a unix socket.
type Server struct {
	Root        string // directory used as cwd and readable inside the sandbox
	SocketPath  string
	MaxParallel int // concurrent commands, default 16
	Logf        func(format string, args ...any)

	sem chan struct{}
}

func (s *Server) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
		return
	}
	log.Printf(f, a...)
}

// Serve listens until ctx is done.
func (s *Server) Serve(ctx context.Context) error {
	if s.MaxParallel <= 0 {
		s.MaxParallel = 16
	}
	s.sem = make(chan struct{}, s.MaxParallel)
	// The server holds no secrets, but keep /proc/<pid>/{environ,mem,...}
	// unreadable for the commands it starts (same uid).
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	if abi := LandlockABI(); abi > 0 {
		s.logf("landlock: ABI v%d available, sandbox children are confined", abi)
	} else {
		s.logf("landlock: NOT available on this kernel, continuing without filesystem confinement (seccomp, rlimits and container mounts still apply)")
	}
	if err := os.MkdirAll(filepath.Dir(s.SocketPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(s.SocketPath)
	ln, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.SocketPath, 0o660)
	go func() { <-ctx.Done(); ln.Close() }()
	s.logf("listening on %s, root %s", s.SocketPath, s.Root)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() { defer wg.Done(); s.handle(ctx, c) }()
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req Request
	dec := json.NewDecoder(io.LimitReader(c, MaxRequestBytes))
	if err := dec.Decode(&req); err != nil {
		writeResp(c, Response{ExitCode: -1, Error: "bad request: " + err.Error()})
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if req.Command == "" {
		writeResp(c, Response{ExitCode: -1, Error: "empty command"})
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return
	}
	// Abort the command when the client goes away.
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // client closed its end: a read returns EOF
		var b [1]byte
		_, _ = c.Read(b[:])
		cancel()
	}()
	writeResp(c, s.Run(rctx, req))
}

func writeResp(c net.Conn, r Response) {
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = json.NewEncoder(c).Encode(r)
}

// capBuf keeps at most limit bytes and reports when it overflowed.
type capBuf struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
	over  chan struct{}
	once  sync.Once
}

func (b *capBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.limit - b.buf.Len()
	if room > 0 {
		if len(p) <= room {
			b.buf.Write(p)
			return len(p), nil
		}
		b.buf.Write(p[:room])
	}
	b.once.Do(func() { close(b.over) })
	return len(p), nil // keep draining so the child never blocks on a full pipe
}

// Run executes one command in the sandbox and never panics on bad input.
func (s *Server) Run(ctx context.Context, req Request) Response {
	start := time.Now()
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if req.TimeoutMS <= 0 {
		timeout = DefaultTimeoutMS * time.Millisecond
	}
	if timeout > MaxTimeoutMS*time.Millisecond {
		timeout = MaxTimeoutMS * time.Millisecond
	}
	limit := req.MaxOutput
	if limit <= 0 {
		limit = DefaultMaxOutput
	}
	if limit > MaxMaxOutput {
		limit = MaxMaxOutput
	}
	fail := func(msg string) Response {
		return Response{ExitCode: -1, Error: msg, DurationMS: time.Since(start).Milliseconds()}
	}

	self, err := os.Executable()
	if err != nil {
		return fail("cannot find own executable: " + err.Error())
	}
	tmp, err := os.MkdirTemp("", "brain-sbx-")
	if err != nil {
		return fail("cannot create private tmp: " + err.Error())
	}
	defer os.RemoveAll(tmp)

	cmd := exec.Command(self, "exec", "--root", s.Root, "--tmp", tmp, "--", req.Command)
	cmd.Dir = s.Root
	cmd.Env = []string{} // the child builds its own minimal env
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout := &capBuf{limit: limit, over: make(chan struct{})}
	stderr := &capBuf{limit: limit, over: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return fail("cannot start: " + err.Error())
	}
	pgid := cmd.Process.Pid
	killGroup := func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var timedOut, truncated bool
	var werr error
loop:
	for {
		select {
		case werr = <-done:
			break loop
		case <-timer.C:
			timedOut = true
			killGroup()
			werr = <-done
			break loop
		case <-stdout.over:
			truncated = true
			killGroup()
			werr = <-done
			break loop
		case <-stderr.over:
			truncated = true
			killGroup()
			werr = <-done
			break loop
		case <-ctx.Done():
			killGroup()
			werr = <-done
			break loop
		}
	}
	// Whatever is left in the group (the shell may have exited, leaving
	// background children) dies with the request.
	killGroup()

	code := 0
	if werr != nil {
		var ee *exec.ExitError
		if errors.As(werr, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			} else {
				code = ee.ExitCode()
			}
		} else {
			return fail("wait: " + werr.Error())
		}
	}
	if timedOut {
		code = 124
	}
	return Response{
		Stdout: stdout.buf.String(), Stderr: stderr.buf.String(),
		ExitCode: code, TimedOut: timedOut, Truncated: truncated,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

// Call is a small client for the unix socket (used by `brain-sandbox call`).
func Call(socket string, req Request, wait time.Duration) (Response, error) {
	var resp Response
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return resp, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return resp, err
	}
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return resp, fmt.Errorf("decode answer: %w", err)
	}
	return resp, nil
}

var _ = strconv.Itoa
