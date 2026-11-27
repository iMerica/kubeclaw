package telemetry_test

import (
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
)

// TestRevision4ProcessEnvViaDummyHeaderRejected replays the Revision 3 re-review payload:
// a Secret-backed process-affecting env var referenced by a dummy header must not pass.
func TestRevision4ProcessEnvViaDummyHeaderRejected(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR", "GRPC_GO_LOG_SEVERITY_LEVEL", "GOMEMLIMIT", "KUBECLAW_OTLP_HEADER_"} {
		t.Run(name, func(t *testing.T) {
			b := forwardBundle(t)
			editConfig(t, b, func(c map[string]any) {
				h := fwdExporter(c)["headers"].(map[string]any)
				h["X-Pad"] = "${env:" + name + "}"
			})
			addEnv(b, secretEnv(name))
			if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err == nil {
				t.Fatalf("collector env %q referenced by a dummy header must be rejected", name)
			}
		})
	}
	// Control: a correctly named header variable referenced the same way still passes.
	b := forwardBundle(t)
	editConfig(t, b, func(c map[string]any) {
		fwdExporter(c)["headers"].(map[string]any)["X-Pad"] = "${env:KUBECLAW_OTLP_HEADER_X_PAD}"
	})
	addEnv(b, secretEnv("KUBECLAW_OTLP_HEADER_X_PAD"))
	if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err != nil {
		t.Fatalf("control KUBECLAW_OTLP_HEADER_X_PAD rejected: %v", err)
	}
}
