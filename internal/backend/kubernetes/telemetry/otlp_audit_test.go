package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type auditRoundTripper func(*http.Request) (*http.Response, error)

func (f auditRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOTLPAuditSinkExportsPolicyEvent(t *testing.T) {
	const canary = "audit-canary-098"
	sink, err := NewOTLPAuditSink("http://otel-collector.otel-system.svc.cluster.local:4318", ValidationOptions{
		ExtraSecretCanaries: []string{canary},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := `{}`
	requests := 0
	sink.client.Transport = auditRoundTripper(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request %s %s %v", r.Method, r.URL, r.Header)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Resources []struct {
				Scopes []struct {
					Records []struct {
						Name      string `json:"eventName"`
						Severity  int    `json:"severityNumber"`
						Timestamp string `json:"timeUnixNano"`
					} `json:"logRecords"`
				} `json:"scopeLogs"`
			} `json:"resourceLogs"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil || len(payload.Resources) != 1 || len(payload.Resources[0].Scopes) != 1 || len(payload.Resources[0].Scopes[0].Records) != 1 {
			t.Fatalf("invalid OTLP log envelope: %s (%v)", raw, err)
		}
		log := payload.Resources[0].Scopes[0].Records[0]
		if log.Name != EventPolicyDecision || log.Severity != 13 || log.Timestamp != "123000000000" {
			t.Fatalf("unexpected OTLP log: %+v", log)
		}
		if strings.Contains(string(raw), canary) || !strings.Contains(string(raw), `"key":"openclaw.name","value":{"stringValue":"personal"}`) {
			t.Fatalf("unexpected audit attributes: %s", raw)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	emitter := NewEmitter(backend.WorkloadRef{Name: "personal", Namespace: "agents", Target: intent.TargetKubernetes}, sink, canary)
	emitter.now = func() time.Time { return time.Unix(123, 0) }
	emit := func() error {
		return emitter.EmitPolicyDecision(context.Background(), "deny", "example.com", 443, "https", "deny-all", canary)
	}
	if err := emit(); err != nil || requests != 1 {
		t.Fatalf("audit export attempts=%d err=%v", requests, err)
	}
	response = `{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"` + canary + `"}}`
	if err := emit(); err == nil || strings.Contains(err.Error(), canary) || requests != 2 {
		t.Fatalf("partial success attempts=%d err=%v", requests, err)
	}
}
