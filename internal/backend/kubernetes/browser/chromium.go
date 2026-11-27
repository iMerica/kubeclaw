package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/websocket"
)

// chromiumBrokerOrigin is the only Origin the broker's own loopback DevTools client presents.
// Chromium (>=111) rejects DevTools WebSockets whose Origin is not listed in --remote-allow-origins,
// and the broker's WebSocket client always sends one, so Chromium allows exactly this loopback value.
const chromiumBrokerOrigin = ChromiumRemoteAllowOrigin

// Chromium connects to the isolated Chromium process over its loopback DevTools listener.
type Chromium struct {
	address string
	client  http.Client
}

// NewChromium creates a direct connection to the local Chromium listener.
func NewChromium(address string) (*Chromium, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Host != fmt.Sprintf("%s:%d", RawCDPAddress, RawCDPPort) ||
		u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("Chromium DevTools listener must use its fixed loopback address")
	}
	return &Chromium{address: address, client: http.Client{
		Transport:     &http.Transport{},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Chromium) Version(ctx context.Context) (CDPVersionInfo, error) {
	var version CDPVersionInfo
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.address+"/json/version", nil)
	if err != nil {
		return version, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return version, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return version, errors.New("Chromium version discovery failed")
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 64<<10)).Decode(&version); err != nil {
		return version, err
	}
	return version, nil
}

// CreateBrowserContext provisions the real Chromium-assigned context for one broker session.
func (c *Chromium) CreateBrowserContext(ctx context.Context) (string, error) {
	var result struct {
		BrowserContextID string `json:"browserContextId"`
	}
	err := c.browserCommand(ctx, "Target.createBrowserContext", nil, &result)
	if err == nil && !isSafeTargetID(result.BrowserContextID) {
		err = errors.New("Chromium returned an invalid browser context")
	}
	return result.BrowserContextID, err
}

func (c *Chromium) ListTargets(ctx context.Context, browserContextID string) ([]CDPTarget, error) {
	var result struct {
		TargetInfos []struct {
			ID               string `json:"targetId"`
			Type             string `json:"type"`
			URL              string `json:"url"`
			BrowserContextID string `json:"browserContextId"`
		} `json:"targetInfos"`
	}
	if err := c.browserCommand(ctx, "Target.getTargets", nil, &result); err != nil {
		return nil, err
	}
	targets := make([]CDPTarget, 0, len(result.TargetInfos))
	for _, target := range result.TargetInfos {
		if target.Type == "page" && isSafeTargetID(target.ID) && target.BrowserContextID == browserContextID {
			targets = append(targets, CDPTarget{
				ID: target.ID, Type: target.Type, URL: target.URL, BrowserContextID: target.BrowserContextID,
				WebSocketDebuggerURL: fmt.Sprintf("ws://%s:%d/devtools/page/%s", RawCDPAddress, RawCDPPort, target.ID),
			})
		}
	}
	return targets, nil
}

func (c *Chromium) CreateTarget(ctx context.Context, browserContextID, targetURL string) (CDPTarget, error) {
	var result struct {
		TargetID string `json:"targetId"`
	}
	if err := c.browserCommand(ctx, "Target.createTarget", map[string]string{"browserContextId": browserContextID, "url": targetURL}, &result); err != nil {
		return CDPTarget{}, err
	}
	targets, err := c.ListTargets(ctx, browserContextID)
	if err != nil {
		return CDPTarget{}, err
	}
	for _, target := range targets {
		if target.ID == result.TargetID {
			return target, nil
		}
	}
	return CDPTarget{}, ErrBrokerForbidden
}

func (c *Chromium) ActivateTarget(ctx context.Context, browserContextID, targetID string) error {
	return c.targetCommand(ctx, browserContextID, targetID, "Target.activateTarget")
}

func (c *Chromium) CloseTarget(ctx context.Context, browserContextID, targetID string) error {
	return c.targetCommand(ctx, browserContextID, targetID, "Target.closeTarget")
}

func (c *Chromium) targetCommand(ctx context.Context, browserContextID, targetID, method string) error {
	targets, err := c.ListTargets(ctx, browserContextID)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if target.ID == targetID {
			return c.browserCommand(ctx, method, map[string]string{"targetId": targetID}, nil)
		}
	}
	return ErrBrokerForbidden
}

func (c *Chromium) browserCommand(ctx context.Context, method string, params map[string]string, result any) error {
	wire, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if params == nil {
		wire = nil
	}
	resp, err := c.run(ctx, "", CDPCommandRequest{ID: 1, Method: method, Params: wire})
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return errors.New("Chromium rejected the DevTools command")
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, result)
}

func (c *Chromium) ExecuteCDP(ctx context.Context, browserContextID string, req CDPCommandRequest) (CDPCommandResponse, error) {
	spec, ok := allowedCDPMethods[req.Method]
	if !ok {
		return CDPCommandResponse{}, ErrBrokerForbidden
	}
	path := ""
	if spec.scope == scopeTarget {
		if !isSafeTargetID(req.TargetID) {
			return CDPCommandResponse{}, ErrBrokerForbidden
		}
		path = "/devtools/page/" + req.TargetID
	}
	return c.run(ctx, path, req)
}

func (c *Chromium) run(ctx context.Context, path string, command CDPCommandRequest) (CDPCommandResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	host := fmt.Sprintf("%s:%d", RawCDPAddress, RawCDPPort)
	if path == "" {
		version, err := c.Version(ctx)
		if err != nil {
			return CDPCommandResponse{}, err
		}
		u, err := url.Parse(version.WebSocketDebuggerURL)
		if err != nil || u.Scheme != "ws" || u.Host != host || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
			return CDPCommandResponse{}, errors.New("invalid Chromium debugger endpoint")
		}
		parts, err := validateBrokerPath(u.Path, u.EscapedPath())
		if err != nil || len(parts) != 3 || parts[0] != "devtools" || parts[1] != "browser" || !isSafeTargetID(parts[2]) {
			return CDPCommandResponse{}, errors.New("invalid Chromium debugger path")
		}
		path = u.Path
	}
	location := (&url.URL{Scheme: "ws", Host: host, Path: path}).String()
	cfg, err := websocket.NewConfig(location, chromiumBrokerOrigin)
	if err != nil {
		return CDPCommandResponse{}, err
	}
	conn, err := cfg.DialContext(ctx)
	if err != nil {
		return CDPCommandResponse{}, err
	}
	defer conn.Close()
	conn.MaxPayloadBytes = MaxCDPMessageBytes
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return CDPCommandResponse{}, err
	}
	wire, err := command.WireJSON()
	if err != nil {
		return CDPCommandResponse{}, err
	}
	if err := websocket.Message.Send(conn, string(wire)); err != nil {
		return CDPCommandResponse{}, err
	}
	for {
		var frame string
		if err := websocket.Message.Receive(conn, &frame); err != nil {
			return CDPCommandResponse{}, err
		}
		var envelope struct {
			ID *int64 `json:"id"`
		}
		if json.Unmarshal([]byte(frame), &envelope) != nil || envelope.ID == nil || *envelope.ID != command.ID {
			continue
		}
		var resp CDPCommandResponse
		if err := json.Unmarshal([]byte(frame), &resp); err != nil {
			return resp, err
		}
		return resp, nil
	}
}
