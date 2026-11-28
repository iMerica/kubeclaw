package tools

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"slices"
	"strings"
	"sync"

	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// newCDPBrokerWithDialer builds a broker over a test pipe dialer.
func newCDPBrokerWithDialer(_ string, policy BrokerPolicy, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*CDPBroker, error) {
	return NewCDPBroker(BrokerUpstream{
		Dial:           func(ctx context.Context) (net.Conn, error) { return dial(ctx, "pipe", "") },
		VerifyIdentity: ExpectBrowserIdentity(),
	}, policy)
}

const testContainerID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func embeddedSeccompSHA() string {
	b, _ := EmbeddedSeccompProfile()
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fakeBrowserStreams stands in for `docker exec ... socat UNIX-CONNECT:<socket>`: each stream
// is a fresh fake Chromium on the pipe protocol. foreignProduct simulates a different browser.
type fakeBrowserStreams struct {
	runner         *fakeToolsRunner
	foreignProduct string
	failKeepalive  bool
	mu             sync.Mutex
	specs          []dockerruntime.CommandSpec
}

func (f *fakeBrowserStreams) StartStream(_ context.Context, spec dockerruntime.CommandSpec) (io.ReadWriteCloser, error) {
	if slices.Contains(spec.Args, "wait") {
		// keepalive session: blocks until closed.
		if f.failKeepalive {
			return nil, io.ErrClosedPipe
		}
		r, w := io.Pipe()
		return keepaliveStream{r: r, w: w}, nil
	}
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	f.mu.Unlock()
	up := &rev2Upstream{product: PinnedBrowserProduct}
	if f.foreignProduct != "" {
		up.product = f.foreignProduct
	}
	return up.Dial()
}

func bufioReader(c net.Conn) *bufio.Reader { return bufio.NewReader(c) }

const testNonce = "00112233445566778899aabbccddeeff"

// validBrowserArgs is the canonical hardened `docker run` argv the audit must accept.
func validBrowserArgs() []string {
	return []string{
		"run", "-d",
		"--name", "kubeclaw-default-app-browser",
		"--user", "1000:1000",
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges",
		"--security-opt", "seccomp=/opt/kubeclaw/seccomp-chromium.json",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"--shm-size=512m",
		"--pids-limit=512", "--memory=1g", "--memory-swap=1g",
		"--network=kubeclaw-default-app-bnet",
		"-e", "HOME=/tmp",
		"-e", "XDG_CACHE_HOME=/tmp",
		"--init",
		"--entrypoint", "socat",
		DefaultBrowserImage,
		BuildBrowserLauncherArgs(testNonce, DefaultBrowserProxyServer)[0],
		BuildBrowserLauncherArgs(testNonce, DefaultBrowserProxyServer)[1],
	}
}

// withChromiumFlags returns validBrowserArgs with extra flags injected into the Chromium
// command line inside the socat EXEC launcher address (escaped exactly like production).
func withChromiumFlags(extra ...string) []string {
	args := validBrowserArgs()
	last := len(args) - 1
	inner := strings.TrimSuffix(args[last], ",fdin=3,fdout=4")
	for _, e := range extra {
		inner += " " + socatEscape(e)
	}
	args[last] = inner + ",fdin=3,fdout=4"
	return args
}

func defaultChromiumFlags() []string {
	return []string{
		"--remote-debugging-pipe", "--disable-gpu", "--no-first-run",
		"--user-data-dir=" + DefaultBrowserUserDataDir,
		"--proxy-server=" + DefaultBrowserProxyServer,
		"--proxy-bypass-list=" + BrowserProxyBypassList,
		"--force-webrtc-ip-handling-policy=" + BrowserWebRTCPolicy,
	}
}

// browserArgsWithChromium returns validBrowserArgs with the Chromium flag list replaced by flags
// (old -> new substitutions; an empty new value drops the flag).
func browserArgsWithChromium(subst map[string]string) []string {
	var flags []string
	for _, f := range defaultChromiumFlags() {
		if nv, ok := subst[f]; ok {
			if nv == "" {
				continue
			}
			f = nv
		}
		flags = append(flags, socatEscape(f))
	}
	args := validBrowserArgs()
	args[len(args)-1] = "EXEC:" + ChromiumBinary + " " + strings.Join(flags, " ") + ",fdin=3,fdout=4"
	return args
}

type keepaliveStream struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (k keepaliveStream) Read(b []byte) (int, error)  { return k.r.Read(b) }
func (k keepaliveStream) Write(b []byte) (int, error) { return len(b), nil }
func (k keepaliveStream) Close() error                { return k.w.Close() }
