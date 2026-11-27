package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"golang.org/x/net/websocket"
)

// handleWebSocket exposes the same policy-mediated command endpoint over WebSocket.
// Browser-wide upstream events never leave the Chromium control connection.
func (b *CDPBroker) handleWebSocket(w http.ResponseWriter, r *http.Request, sess *sessionRuntime, decision httpDecision) {
	if _, ok := w.(http.Hijacker); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "WebSocket upgrade requires HTTP/1.1"})
		return
	}
	server := websocket.Server{
		// evaluateHTTP already checked the complete Origin header and session credentials.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(client *websocket.Conn) {
			b.serveWebSocket(client, r, sess, decision)
		},
	}
	server.ServeHTTP(w, r)
}

func (b *CDPBroker) serveWebSocket(client *websocket.Conn, r *http.Request, sess *sessionRuntime, decision httpDecision) {
	client.MaxPayloadBytes = MaxCDPMessageBytes
	var pageTarget string
	if decision.route == routeDevtoolsPage {
		pageTarget = decision.targetID
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	expiration := sess.policy.Auth.TokenExpiresAt
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		certExpiration := r.TLS.PeerCertificates[0].NotAfter
		if expiration.IsZero() || certExpiration.Before(expiration) {
			expiration = certExpiration
		}
	}
	if !expiration.IsZero() {
		if err := client.SetDeadline(expiration); err != nil {
			return
		}
		expiring, cancelExpiration := context.WithDeadline(ctx, expiration)
		defer cancelExpiration()
		ctx = expiring
	}
	stop := context.AfterFunc(ctx, func() { _ = client.SetDeadline(time.Now()) })
	defer stop()
	for {
		var frame []byte
		if err := websocket.Message.Receive(client, &frame); err != nil {
			return
		}
		cmd, err := sess.evaluator.canonicalizeCDPCommand(ctx, frame, pageTarget)
		if err != nil {
			return
		}
		bc := sess.policy.BrowserContextID
		if cmd.TargetID != "" && !b.ownsTarget(ctx, bc, cmd.TargetID) {
			return
		}
		resp, err := b.upstream.ExecuteCDP(ctx, bc, cmd)
		if err != nil {
			resp = CDPCommandResponse{ID: cmd.ID, Error: &CDPRPCError{Code: -32000, Message: msgUpstreamUnavailable}}
		} else if resp.Error != nil {
			resp.Error.Message = "Chromium rejected the DevTools command"
		}
		wire, err := json.Marshal(resp)
		if err != nil {
			return
		}
		writeDeadline := time.Now().Add(5 * time.Second)
		if !expiration.IsZero() && expiration.Before(writeDeadline) {
			writeDeadline = expiration
		}
		if err := client.SetWriteDeadline(writeDeadline); err != nil {
			return
		}
		if err := websocket.Message.Send(client, string(wire)); err != nil {
			return
		}
	}
}
