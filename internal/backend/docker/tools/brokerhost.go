package tools

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// brokerHost is the Manager-owned loopback listener for one workload. Its lifetime is the
// Manager's (never a Reconcile context), it survives re-reconciles, and the CDPBroker it serves
// is swapped atomically when the browser container changes, so a re-reconcile never needs to
// bind a second listener on the same port.
type brokerHost struct {
	ln   net.Listener
	srv  *http.Server
	port int

	current atomic.Pointer[CDPBroker]
	stopped atomic.Bool
	done    chan struct{}
	once    sync.Once
}

// startBrokerHost listens on 127.0.0.1:<preferred>. When that port is taken (for example by a
// second workload's host) it falls back to an ephemeral loopback port. onStop runs if Serve
// exits for any reason other than close().
func startBrokerHost(preferred int, onStop func()) (*brokerHost, error) {
	if preferred < 0 || preferred > 65535 || preferred == DefaultCDPRawPort {
		return nil, policyViolation(fmt.Sprintf("invalid CDP broker port %d", preferred))
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", DefaultHostBindIP, preferred))
	if err != nil && preferred != 0 {
		ln, err = net.Listen("tcp", fmt.Sprintf("%s:0", DefaultHostBindIP))
	}
	if err != nil {
		return nil, err
	}
	h := &brokerHost{ln: ln, port: ln.Addr().(*net.TCPAddr).Port, done: make(chan struct{})}
	h.srv = &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		err := h.srv.Serve(ln)
		h.stopped.Store(true)
		close(h.done)
		if !errors.Is(err, http.ErrServerClosed) && onStop != nil {
			onStop()
		}
	}()
	return h, nil
}

func (h *brokerHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b := h.current.Load()
	if b == nil {
		writeBrokerError(w, http.StatusServiceUnavailable, "CDP broker is not ready")
		return
	}
	b.ServeHTTP(w, r)
}

// swap installs b and force-closes the previous broker, including hijacked WebSocket sessions.
func (h *brokerHost) swap(b *CDPBroker) {
	if old := h.current.Swap(b); old != nil && old != b {
		_ = old.Close()
	}
}

func (h *brokerHost) alive() bool { return h != nil && !h.stopped.Load() }

func (h *brokerHost) close() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if b := h.current.Swap(nil); b != nil {
			_ = b.Close()
		}
		_ = h.srv.Close()
		<-h.done
	})
}

func (h *brokerHost) endpoint(host string) string {
	return fmt.Sprintf("http://%s:%d", host, h.port)
}
