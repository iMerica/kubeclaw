package local

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	liveEnv       = "KUBECLAW_LIVE_SBX"
	e2eNamespace  = "e2e"
	echoHost      = "httpbin.org"
	forbiddenHost = "example.com"
	// canarySecret is the real credential value. It must never be observable inside the sandbox.
	canarySecret = "kc-e2e-canary-7f3a9c2e5b1d4068"
	// modelGatewayStandIn is the Model Gateway URL rendered into openclaw.json. No local Model
	// Gateway backend exists yet; this public echo endpoint is reachable from the sandbox only
	// through the workload's explicit httpbin.org:443 allow rule.
	modelGatewayStandIn = "https://" + echoHost + "/anything/kubeclaw-model-gateway"
)

func liveEnabled() bool { return os.Getenv(liveEnv) == "1" }

func requireLive(t *testing.T) {
	t.Helper()
	if !liveEnabled() {
		t.Skipf("live sbx gate: set %s=1", liveEnv)
	}
}

// e2eOpenClaw is the canonical portable OpenClaw narrowed to the E2E surface: one allow rule
// (httpbin.org:443), one mediated credential bound to that host, and the given tools.
func e2eOpenClaw(name string, browser bool) *v1alpha1.OpenClaw {
	oc := conformance.CanonicalPortableOpenClaw(name, intent.TargetLocal)
	oc.Namespace = e2eNamespace
	oc.Generation = 1
	port := int32(443)
	oc.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: echoHost, Port: &port, Protocol: "https"}}
	oc.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
		"anthropic": oc.Spec.Credentials["anthropic"],
		"echo": {
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "echo-token", Key: "token"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "ECHO_TOKEN",
			Hosts:  []string{echoHost},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
		},
		// The Model Gateway key OpenClaw reads (openclaw.json apiKey env SecretRef). It is a
		// mediated credential like any other: the gateway process gets only the placeholder.
		"model-gateway": {
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "model-gateway-key", Key: "key"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "KUBECLAW_MODEL_GATEWAY_TOKEN",
			Hosts:  []string{echoHost},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
		},
	}
	tr, fl := true, false
	oc.Spec.Tools.Shell = &tr
	oc.Spec.Tools.Git = &fl
	if browser {
		oc.Spec.Tools.Browser = &tr
	} else {
		oc.Spec.Tools.Browser = &fl
	}
	return oc
}

func e2eIntent(t *testing.T, name string, browser bool) *intent.OpenClawIntent {
	t.Helper()
	in, err := intent.Normalize(e2eOpenClaw(name, browser))
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return in
}

// liveBaseDir returns a managed base dir under $HOME (virtiofs-shareable; not $HOME itself).
func liveBaseDir(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".kubeclaw", "e2e-w3p07")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
