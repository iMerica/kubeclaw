package tools

import (
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"sync"
	"time"

	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// StreamStarter starts an argv-only process and exposes its stdin/stdout as one byte stream.
// The broker uses it to tunnel into the browser container's network namespace.
type StreamStarter interface {
	StartStream(ctx context.Context, spec dockerruntime.CommandSpec) (io.ReadWriteCloser, error)
}

// ExecStreamStarter runs the command with os/exec (never via a shell).
type ExecStreamStarter struct{}

// StartStream starts spec and returns a stream over its stdin/stdout. Closing the stream kills
// the process. The process is not tied to ctx so that a stream outlives the dial context.
func (ExecStreamStarter) StartStream(_ context.Context, spec dockerruntime.CommandSpec) (io.ReadWriteCloser, error) {
	if spec.Bin == "" {
		return nil, errors.New("stream command binary is empty")
	}
	cmd := exec.Command(spec.Bin, spec.Args...) //nolint:gosec // argv validated by AuditBrowserTunnelSpec
	cmd.Env = spec.Env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &procStream{cmd: cmd, stdin: stdin, stdout: stdout}, nil
}

type procStream struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	once   sync.Once
}

func (p *procStream) Read(b []byte) (int, error)  { return p.stdout.Read(b) }
func (p *procStream) Write(b []byte) (int, error) { return p.stdin.Write(b) }
func (p *procStream) Close() error {
	p.once.Do(func() {
		_ = p.stdin.Close()
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
	})
	return nil
}

type streamAddr string

func (a streamAddr) Network() string { return "cdp-tunnel" }
func (a streamAddr) String() string  { return string(a) }

// streamConn adapts a ReadWriteCloser to net.Conn. Deadlines are not supported; callers bound
// waits by closing the conn.
type streamConn struct {
	io.ReadWriteCloser
	label string
}

func (c streamConn) LocalAddr() net.Addr              { return streamAddr("broker") }
func (c streamConn) RemoteAddr() net.Addr             { return streamAddr(c.label) }
func (c streamConn) SetDeadline(time.Time) error      { return nil }
func (c streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c streamConn) SetWriteDeadline(time.Time) error { return nil }

// tunnelDialer returns a broker dial function bound to one browser container ID. Every dial
// re-audits the exact argv before starting the process.
func tunnelDialer(starter StreamStarter, spec dockerruntime.CommandSpec, sbxBin, dockerBin, containerID, nonce, browserSandbox string) func(ctx context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		if err := AuditBrowserTunnelSpec(spec, sbxBin, dockerBin, containerID, nonce); err != nil {
			return nil, err
		}
		// ADR-015: in sbx mode the tunnel must enter the dedicated browser sandbox, nothing else.
		if spec.Bin == sbxBin && (browserSandbox == "" || len(spec.Args) < 4 || spec.Args[3] != browserSandbox) {
			return nil, policyViolation("browser tunnel must target the dedicated browser sandbox (ADR-015)")
		}
		rwc, err := starter.StartStream(ctx, spec)
		if err != nil {
			return nil, errors.New("browser tunnel start failed: " + RedactToolSecrets(err.Error()))
		}
		if c, ok := rwc.(net.Conn); ok {
			return c, nil
		}
		return streamConn{ReadWriteCloser: rwc, label: "container:" + containerID[:12]}, nil
	}
}
