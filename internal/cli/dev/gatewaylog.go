package dev

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	dockeropenclaw "github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/doctor/logtext"
	"github.com/iMerica/kubeclaw/internal/tui"
)

// GatewayLogName is the per-workload file under the workload state dir that holds the
// OpenClaw Gateway's output (read by kubeclaw logs). Secrets are redacted before writing.
const (
	GatewayLogName = "gateway.log"
	maxGatewayLog  = 10 << 20
)

// logStarter starts the gateway process (argv only, no shell: C-01) and writes its output to
// the current workload's log file.
type logStarter struct {
	mu     sync.Mutex
	path   string
	errOut io.Writer
}

func (s *logStarter) setPath(p string) {
	s.mu.Lock()
	s.path = p
	s.mu.Unlock()
}

func (s *logStarter) Start(ctx context.Context, spec dockerruntime.CommandSpec) (dockeropenclaw.ProcessHandle, error) {
	if err := checkArgv(spec); err != nil {
		return nil, err
	}
	s.mu.Lock()
	path := s.path
	errOut := s.errOut
	s.mu.Unlock()
	w, err := openGatewayLogWithMirror(path, secretValues(spec.Env), errOut)
	if err != nil {
		return nil, err
	}
	procCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(procCtx, spec.Bin, spec.Args...)
	cmd.Dir = spec.Dir
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		cancel()
		_ = w.Close()
		return nil, err
	}
	h := &logHandle{cmd: cmd, cancel: cancel, done: make(chan error, 1)}
	go func() {
		err := cmd.Wait()
		_ = w.Close()
		h.done <- err
	}()
	return h, nil
}

type logHandle struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func (h *logHandle) wait() error {
	h.once.Do(func() { h.err = <-h.done })
	return h.err
}

func (h *logHandle) Wait() error { return h.wait() }

func (h *logHandle) Stop() error {
	h.cancel()
	t := time.AfterFunc(2*time.Second, func() {
		if h.cmd.Process != nil {
			_ = h.cmd.Process.Kill()
		}
	})
	defer t.Stop()
	return h.wait()
}

func checkArgv(spec dockerruntime.CommandSpec) error {
	bin := strings.TrimSpace(spec.Bin)
	if bin == "" || strings.ContainsAny(bin, "\x00\n\r") {
		return errors.New("command binary must not be empty or contain control characters")
	}
	switch strings.ToLower(filepath.Base(bin)) {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh":
		return fmt.Errorf("shell execution (%q) is forbidden (C-01)", bin)
	}
	for _, a := range spec.Args {
		if strings.ContainsRune(a, 0) {
			return errors.New("command argument contains NUL byte")
		}
	}
	return nil
}

// secretValues returns env values that look like secrets (non-placeholder), for literal
// redaction in addition to the pattern redactor.
func secretValues(env []string) []string {
	var out []string
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || len(v) < 8 || strings.HasPrefix(v, "kc-ph-") {
			continue
		}
		u := strings.ToUpper(k)
		for _, m := range []string{"TOKEN", "KEY", "SECRET", "PASSWORD"} {
			if strings.Contains(u, m) {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// redactingLog writes redacted lines to the log file, rotating once at maxGatewayLog.
type redactingLog struct {
	pw   *io.PipeWriter
	done chan struct{}
}

func openGatewayLog(path string, secrets []string) (io.WriteCloser, error) {
	return openGatewayLogWithMirror(path, secrets, nil)
}

func openGatewayLogWithMirror(path string, secrets []string, errOut io.Writer) (io.WriteCloser, error) {
	if path == "" {
		return nopWC{io.Discard}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	l := &redactingLog{pw: pw, done: make(chan struct{})}
	go func() {
		defer close(l.done)
		defer func() { _ = f.Close() }()
		reader := bufio.NewReaderSize(pr, 1024*1024)
		var scrub logtext.Stream
		for {
			raw, err := reader.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) {
				for errors.Is(err, bufio.ErrBufferFull) {
					_, err = reader.ReadSlice('\n')
				}
				raw = []byte(MsgOversizeLogLine)
			}
			if len(raw) == 0 && err != nil {
				break
			}
			line := scrub.Line(strings.TrimRight(string(raw), "\r\n"), secrets...)
			if st, err := f.Stat(); err == nil && st.Size() > maxGatewayLog {
				_ = f.Close()
				_ = os.Rename(path, path+".1")
				if f, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600); err != nil {
					_, _ = io.Copy(io.Discard, pr)
					return
				}
			}
			_, _ = fmt.Fprintln(f, line)
			if errOut != nil && isGatewayErrorLine(line) {
				_, _ = fmt.Fprintf(errOut, "  %s %s\n", tui.BadgeFail, line)
			}
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	return l, nil
}

// isGatewayErrorLine matches runtime errors worth surfacing immediately in kubeclaw dev,
// while filtering out expected background pricing-fetch 403s under default-deny egress.
func isGatewayErrorLine(line string) bool {
	if strings.Contains(line, "[model-pricing]") {
		return false
	}
	for _, needle := range []string{
		"Embedded agent failed",
		"SecretRefResolutionError",
		"Startup failed:",
		"unexpected status 401",
		"unexpected status 403",
		"unexpected status 429",
		"unexpected status 500",
		"FATAL",
	} {
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}

func (l *redactingLog) Write(p []byte) (int, error) { return l.pw.Write(p) }

func (l *redactingLog) Close() error {
	err := l.pw.Close()
	<-l.done
	return err
}

type nopWC struct{ io.Writer }

func (nopWC) Close() error { return nil }
