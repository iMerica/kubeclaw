package browser

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// maxPipeFrameBytes bounds a single NUL-delimited frame read from Chromium (screenshots can be
// large). It stays well under BrokerMemoryLimit so buffering plus JSON decoding of one maximal frame
// cannot OOM the broker container (W4-P05 carry-item).
const maxPipeFrameBytes = 16 << 20

var errPipeClosed = errors.New("Chromium DevTools pipe closed")

// Chromium is the production CDPUpstream. It speaks CDP to Chromium ONLY over --remote-debugging-pipe
// (NUL-delimited JSON on fds 3/4, bridged through FIFOs on the cdp-pipe volume). No TCP DevTools
// listener exists, so page JavaScript (fetch, WebSocket, redirects to 127.0.0.1:9222) has nothing to
// reach. Each page target gets ONE persistent flat CDP session that is reused across commands, so
// runtime object handles (objectId, nodeId) survive between calls.
type Chromium struct {
	w   io.WriteCloser
	wmu sync.Mutex

	mu       sync.Mutex
	nextID   int64
	pending  map[int64]chan pipeResponse
	contexts map[string]string // broker logical BrowserContextID -> Chromium-assigned ID
	sessions map[string]string // targetID -> persistent flat sessionId
	done     chan struct{}
	doneErr  error

	attachMu sync.Mutex
}

var _ CDPUpstream = (*Chromium)(nil)

type pipeResponse struct {
	result json.RawMessage
	err    *CDPRPCError
}

// NewChromiumPipe starts a CDP client over an established pipe pair: w carries commands to Chromium
// (its fd 3) and r carries responses/events from Chromium (its fd 4).
func NewChromiumPipe(r io.Reader, w io.WriteCloser) *Chromium {
	c := &Chromium{
		w:        w,
		pending:  map[int64]chan pipeResponse{},
		contexts: map[string]string{},
		sessions: map[string]string{},
		done:     make(chan struct{}),
	}
	go c.readLoop(r)
	return c
}

// OpenChromiumPipe waits for the launcher's FIFOs in dir, verifies they are real FIFOs (never a
// symlink or regular file), and opens them in the launcher's order (in for write, then out for read).
func OpenChromiumPipe(ctx context.Context, dir string) (*Chromium, error) {
	in := filepath.Join(dir, "in")
	out := filepath.Join(dir, "out")
	for {
		if isFIFO(in) && isFIFO(out) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("DevTools FIFOs not ready in %s: %w", dir, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	type opened struct {
		w, r *os.File
		err  error
	}
	ch := make(chan opened, 1)
	go func() {
		// O_NOFOLLOW refuses a symlink swapped in after the Lstat check; Fstat on the opened fd
		// proves the object actually opened is a FIFO (no TOCTOU between check and open).
		w, err := openFIFO(in, os.O_WRONLY)
		if err != nil {
			ch <- opened{err: err}
			return
		}
		r, err := openFIFO(out, os.O_RDONLY)
		if err != nil {
			_ = w.Close()
			ch <- opened{err: err}
			return
		}
		ch <- opened{w: w, r: r}
	}()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("open DevTools FIFOs: %w", ctx.Err())
	case o := <-ch:
		if o.err != nil {
			return nil, fmt.Errorf("open DevTools FIFOs: %w", o.err)
		}
		// Re-check after open: the path must still be a FIFO (no swap to a regular file).
		if !isFIFO(in) || !isFIFO(out) {
			_ = o.w.Close()
			_ = o.r.Close()
			return nil, errors.New("DevTools FIFO replaced during open")
		}
		return NewChromiumPipe(o.r, o.w), nil
	}
}

func openFIFO(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		_ = f.Close()
		return nil, errors.New("DevTools pipe path is not a FIFO")
	}
	return f, nil
}

func isFIFO(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeNamedPipe != 0 && fi.Mode()&os.ModeSymlink == 0
}

// Done is closed when the pipe to Chromium is lost; the broker must then exit (fail closed).
func (c *Chromium) Done() <-chan struct{} { return c.done }

// Close closes the command pipe.
func (c *Chromium) Close() error { return c.w.Close() }

func (c *Chromium) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	var err error
	for {
		var frame []byte
		frame, err = readNULFrame(br)
		if err != nil {
			break
		}
		c.dispatch(frame)
	}
	c.mu.Lock()
	c.doneErr = err
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	close(c.done)
}

func readNULFrame(br *bufio.Reader) ([]byte, error) {
	var frame []byte
	for {
		chunk, err := br.ReadSlice(0)
		frame = append(frame, chunk...)
		if len(frame) > maxPipeFrameBytes {
			return nil, errors.New("DevTools frame exceeds size limit")
		}
		if err == nil {
			return frame[:len(frame)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func (c *Chromium) dispatch(frame []byte) {
	var msg struct {
		ID        *int64          `json:"id"`
		Result    json.RawMessage `json:"result"`
		Error     *CDPRPCError    `json:"error"`
		Method    string          `json:"method"`
		SessionID string          `json:"sessionId"`
		Params    struct {
			SessionID string `json:"sessionId"`
			TargetID  string `json:"targetId"`
		} `json:"params"`
	}
	if json.Unmarshal(frame, &msg) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if msg.ID != nil {
		if ch, ok := c.pending[*msg.ID]; ok {
			delete(c.pending, *msg.ID)
			ch <- pipeResponse{result: msg.Result, err: msg.Error}
		}
		return
	}
	// Events are never forwarded to clients; only session bookkeeping is kept.
	switch msg.Method {
	case "Target.detachedFromTarget":
		for t, sid := range c.sessions {
			if sid == msg.Params.SessionID {
				delete(c.sessions, t)
			}
		}
	case "Target.targetDestroyed":
		delete(c.sessions, msg.Params.TargetID)
	}
}

// call sends one command (browser-level when sessionID is empty) and waits for its response.
func (c *Chromium) call(ctx context.Context, method string, params json.RawMessage, sessionID string) (pipeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ch := make(chan pipeResponse, 1)
	c.mu.Lock()
	select {
	case <-c.done:
		c.mu.Unlock()
		return pipeResponse{}, errPipeClosed
	default:
	}
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()

	wire, err := marshalCanonicalJSON(struct {
		ID        int64           `json:"id"`
		Method    string          `json:"method"`
		Params    json.RawMessage `json:"params,omitempty"`
		SessionID string          `json:"sessionId,omitempty"`
	}{id, method, params, sessionID})
	if err == nil {
		c.wmu.Lock()
		_, err = c.w.Write(append(wire, 0))
		c.wmu.Unlock()
	}
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return pipeResponse{}, err
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return pipeResponse{}, errPipeClosed
		}
		return resp, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return pipeResponse{}, ctx.Err()
	}
}

func (c *Chromium) browserCommand(ctx context.Context, method string, params any, result any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := marshalCanonicalJSON(params)
		if err != nil {
			return err
		}
		raw = b
	}
	resp, err := c.call(ctx, method, raw, "")
	if err != nil {
		return err
	}
	if resp.err != nil {
		return errors.New("Chromium rejected the DevTools command")
	}
	if result == nil || len(resp.result) == 0 {
		return nil
	}
	return json.Unmarshal(resp.result, result)
}

// BindBrowserContext creates a Chromium BrowserContext for the broker's logical context ID.
func (c *Chromium) BindBrowserContext(ctx context.Context, logical string) error {
	if !isSafeTargetID(logical) {
		return errors.New("invalid logical browser context id")
	}
	var result struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := c.browserCommand(ctx, "Target.createBrowserContext", map[string]any{}, &result); err != nil {
		return err
	}
	if !isSafeTargetID(result.BrowserContextID) {
		return errors.New("Chromium returned an invalid browser context")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.contexts[logical]; dup {
		return errors.New("logical browser context already bound")
	}
	c.contexts[logical] = result.BrowserContextID
	return nil
}

func (c *Chromium) realContext(logical string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	real, ok := c.contexts[logical]
	if !ok {
		return "", ErrBrokerForbidden
	}
	return real, nil
}

// Version returns Chromium's product and protocol version via Browser.getVersion.
func (c *Chromium) Version(ctx context.Context) (CDPVersionInfo, error) {
	var v struct {
		Product         string `json:"product"`
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := c.browserCommand(ctx, "Browser.getVersion", nil, &v); err != nil {
		return CDPVersionInfo{}, err
	}
	return CDPVersionInfo{Browser: v.Product, ProtocolVersion: v.ProtocolVersion}, nil
}

// ListTargets returns page targets inside logical's Chromium BrowserContext.
func (c *Chromium) ListTargets(ctx context.Context, logical string) ([]CDPTarget, error) {
	real, err := c.realContext(logical)
	if err != nil {
		return nil, err
	}
	var result struct {
		TargetInfos []struct {
			ID               string `json:"targetId"`
			Type             string `json:"type"`
			URL              string `json:"url"`
			BrowserContextID string `json:"browserContextId"`
		} `json:"targetInfos"`
	}
	if err := c.browserCommand(ctx, "Target.getTargets", map[string]any{}, &result); err != nil {
		return nil, err
	}
	targets := make([]CDPTarget, 0, len(result.TargetInfos))
	for _, t := range result.TargetInfos {
		if t.Type == "page" && isSafeTargetID(t.ID) && t.BrowserContextID == real {
			targets = append(targets, CDPTarget{ID: t.ID, Type: t.Type, URL: t.URL, BrowserContextID: logical})
		}
	}
	return targets, nil
}

func (c *Chromium) owns(ctx context.Context, logical, targetID string) error {
	targets, err := c.ListTargets(ctx, logical)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.ID == targetID {
			return nil
		}
	}
	return ErrBrokerForbidden
}

// CreateTarget opens targetURL (already canonicalized by policy) inside logical's BrowserContext.
func (c *Chromium) CreateTarget(ctx context.Context, logical, targetURL string) (CDPTarget, error) {
	real, err := c.realContext(logical)
	if err != nil {
		return CDPTarget{}, err
	}
	var result struct {
		TargetID string `json:"targetId"`
	}
	if err := c.browserCommand(ctx, "Target.createTarget", map[string]string{"browserContextId": real, "url": targetURL}, &result); err != nil {
		return CDPTarget{}, err
	}
	targets, err := c.ListTargets(ctx, logical)
	if err != nil {
		return CDPTarget{}, err
	}
	for _, t := range targets {
		if t.ID == result.TargetID {
			return t, nil
		}
	}
	return CDPTarget{}, ErrBrokerForbidden
}

// ActivateTarget activates a session-owned target.
func (c *Chromium) ActivateTarget(ctx context.Context, logical, targetID string) error {
	if err := c.owns(ctx, logical, targetID); err != nil {
		return err
	}
	return c.browserCommand(ctx, "Target.activateTarget", map[string]string{"targetId": targetID}, nil)
}

// CloseTarget closes a session-owned target and drops its persistent session.
func (c *Chromium) CloseTarget(ctx context.Context, logical, targetID string) error {
	if err := c.owns(ctx, logical, targetID); err != nil {
		return err
	}
	c.dropSession(targetID)
	return c.browserCommand(ctx, "Target.closeTarget", map[string]string{"targetId": targetID}, nil)
}

func (c *Chromium) dropSession(targetID string) {
	c.mu.Lock()
	delete(c.sessions, targetID)
	c.mu.Unlock()
}

// sessionFor returns the persistent flat session for targetID, attaching once if needed.
func (c *Chromium) sessionFor(ctx context.Context, targetID string) (string, error) {
	c.attachMu.Lock()
	defer c.attachMu.Unlock()
	c.mu.Lock()
	sid, ok := c.sessions[targetID]
	c.mu.Unlock()
	if ok {
		return sid, nil
	}
	var result struct {
		SessionID string `json:"sessionId"`
	}
	if err := c.browserCommand(ctx, "Target.attachToTarget", map[string]any{"targetId": targetID, "flatten": true}, &result); err != nil {
		return "", err
	}
	if result.SessionID == "" {
		return "", errors.New("Chromium returned no session")
	}
	c.mu.Lock()
	c.sessions[targetID] = result.SessionID
	c.mu.Unlock()
	return result.SessionID, nil
}

// ExecuteCDP runs a broker-canonicalized command. Only allowlisted methods are accepted; target
// ownership is re-verified here, and logical BrowserContext IDs are translated to Chromium's IDs.
func (c *Chromium) ExecuteCDP(ctx context.Context, logical string, req CDPCommandRequest) (CDPCommandResponse, error) {
	spec, ok := allowedCDPMethods[req.Method]
	if !ok {
		return CDPCommandResponse{}, ErrBrokerForbidden
	}
	params := req.Params
	sessionID := ""
	switch spec.scope {
	case scopeTarget:
		if err := c.owns(ctx, logical, req.TargetID); err != nil {
			return CDPCommandResponse{}, err
		}
		sid, err := c.sessionFor(ctx, req.TargetID)
		if err != nil {
			return CDPCommandResponse{}, err
		}
		sessionID = sid
	case scopeContext:
		real, err := c.realContext(logical)
		if err != nil {
			return CDPCommandResponse{}, err
		}
		p := map[string]any{}
		if len(params) > 0 {
			if p, err = decodeStrictJSONObject(params); err != nil {
				return CDPCommandResponse{}, ErrBrokerForbidden
			}
		}
		if p["browserContextId"] != logical {
			return CDPCommandResponse{}, ErrBrokerForbidden
		}
		p["browserContextId"] = real
		if params, err = marshalCanonicalJSON(p); err != nil {
			return CDPCommandResponse{}, err
		}
	case scopeTargetParam:
		// Defense in depth: the targetId Chromium acts on must be the routed, ownership-checked one.
		p, err := decodeStrictJSONObject(params)
		if err != nil || req.TargetID == "" || p["targetId"] != req.TargetID {
			return CDPCommandResponse{}, ErrBrokerForbidden
		}
		if err := c.owns(ctx, logical, req.TargetID); err != nil {
			return CDPCommandResponse{}, err
		}
		if req.Method == "Target.closeTarget" {
			c.dropSession(req.TargetID)
		}
	}
	resp, err := c.call(ctx, req.Method, params, sessionID)
	if err != nil {
		return CDPCommandResponse{}, err
	}
	out := CDPCommandResponse{ID: req.ID, Result: resp.result}
	if resp.err != nil {
		out.Result = nil
		out.Error = &CDPRPCError{Code: resp.err.Code, Message: "Chromium rejected the DevTools command"}
	}
	return out, nil
}
