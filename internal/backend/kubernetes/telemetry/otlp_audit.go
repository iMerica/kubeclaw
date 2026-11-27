package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OTLPAuditSink exports audit events as OTLP/HTTP JSON log records. Callers can
// route spans and metrics to their existing instrumentation independently.
type OTLPAuditSink struct {
	endpoint string
	client   *http.Client
	canaries []string
}

var _ Sink = (*OTLPAuditSink)(nil)

// NewOTLPAuditSink creates a client for the configured Collector. A path on the
// base endpoint is preserved as a prefix for /v1/logs.
func NewOTLPAuditSink(endpoint string, opts ValidationOptions) (*OTLPAuditSink, error) {
	parsed, err := ValidateEndpoint(endpoint, opts)
	if err != nil {
		return nil, err
	}
	logsURL, err := url.JoinPath(parsed.Raw, "v1/logs")
	if err != nil {
		return nil, policyErr("invalid OTLP logs endpoint", "configure a valid collector base URL")
	}
	return &OTLPAuditSink{
		endpoint: logsURL,
		client: &http.Client{
			Transport: &http.Transport{ForceAttemptHTTP2: true},
			Timeout:   5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		canaries: slices.Clone(opts.ExtraSecretCanaries),
	}, nil
}

// Emit sends an audit event and reports failed or partial delivery. It makes
// a single request so callers can decide whether an event may be retried.
func (s *OTLPAuditSink) Emit(ctx context.Context, record TelemetryRecord) error {
	if record.Kind != SignalEvent {
		return nil
	}
	attrs := SanitizeAttributes(record.Attributes, s.canaries...)
	attributes := make([]map[string]any, 0, len(attrs))
	for _, key := range slices.Sorted(maps.Keys(attrs)) {
		attributes = append(attributes, map[string]any{"key": key, "value": map[string]string{"stringValue": attrs[key]}})
	}
	severity := map[string]int{"INFO": 9, "WARN": 13, "ERROR": 17}
	recordJSON := map[string]any{
		"timeUnixNano":   strconv.FormatInt(record.Timestamp.UnixNano(), 10),
		"eventName":      SanitizeString(record.Name, s.canaries...),
		"severityNumber": severity[strings.ToUpper(record.Severity)],
		"body":           map[string]string{"stringValue": SanitizeString(record.Body, s.canaries...)},
		"attributes":     attributes,
	}
	payload, err := json.Marshal(map[string]any{
		"resourceLogs": []any{map[string]any{
			"scopeLogs": []any{map[string]any{
				"scope":      map[string]string{"name": "kubeclaw.audit"},
				"logRecords": []any{recordJSON},
			}},
		}},
	})
	if err != nil {
		return err
	}
	const maxRequest = 64 << 20
	if len(payload) > maxRequest {
		return errors.New("OTLP audit record exceeds the request size limit")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return errors.New("could not create OTLP audit request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("OTLP audit request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OTLP audit endpoint returned HTTP %d", resp.StatusCode)
	}
	const maxResponse = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse {
		return errors.New("could not read OTLP audit response")
	}
	var response struct {
		PartialSuccess struct {
			RejectedLogRecords json.Number `json:"rejectedLogRecords"`
			ErrorMessage       string      `json:"errorMessage"`
		} `json:"partialSuccess"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return errors.New("invalid OTLP audit response")
	}
	if rejected := response.PartialSuccess.RejectedLogRecords; rejected != "" && rejected != "0" {
		return errors.New("OTLP collector rejected the audit record")
	}
	if response.PartialSuccess.ErrorMessage != "" {
		return errors.New("OTLP collector returned an audit delivery warning")
	}
	return nil
}
