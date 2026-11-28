package local

import (
	"os"
	"path/filepath"
	"strings"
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

const (
	// openAIKeyEnv / openAIKeyFileEnv supply the real OpenAI key for the opt-in real model call.
	// The key goes only to the in-memory resolver; it is never logged or placed in argv.
	openAIKeyEnv     = "KUBECLAW_E2E_OPENAI_API_KEY"
	openAIKeyFileEnv = "KUBECLAW_E2E_OPENAI_API_KEY_FILE"
	openAIModelEnv   = "KUBECLAW_E2E_OPENAI_MODEL"
	openAIHost       = "api.openai.com"
	// openAIDirectEndpoint is the local direct-mediated Model Gateway route: OpenClaw talks to the
	// provider through the sbx proxy, which substitutes the mediated key on the wire.
	openAIDirectEndpoint = "https://" + openAIHost + "/v1"
)

// openAIKey returns the real key from the env var, else from the file, else "".
func openAIKey(t *testing.T) string {
	t.Helper()
	if k := os.Getenv(openAIKeyEnv); k != "" {
		return k
	}
	if p := os.Getenv(openAIKeyFileEnv); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s unreadable", openAIKeyFileEnv)
		}
		return strings.TrimSpace(string(b))
	}
	return ""
}

func openAIModel() string {
	if m := os.Getenv(openAIModelEnv); m != "" {
		return m
	}
	return "gpt-4o-mini"
}

// e2eIntentOpenAI is e2eOpenClaw switched to OpenAI through the direct mediated route: the
// model-gateway credential is bound to api.openai.com and one extra allow rule admits it.
func e2eIntentOpenAI(t *testing.T, name string, browser bool) *intent.OpenClawIntent {
	t.Helper()
	oc := e2eOpenClaw(name, browser)
	oc.Spec.Model.Provider = v1alpha1.ModelProviderOpenAI
	oc.Spec.Model.Model = openAIModel()
	oc.Spec.Model.AllowedModels = nil
	oc.Spec.Model.Fallbacks = nil
	port := int32(443)
	oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: openAIHost, Port: &port, Protocol: "https"})
	// The local direct mediated route is direct provider egress by definition (no local proxy
	// enforces model policy), so the intent must opt in explicitly; the key stays mediated.
	var gw v1alpha1.ModelGatewayPolicy
	if oc.Spec.Model.Gateway != nil {
		gw = *oc.Spec.Model.Gateway
	}
	gw.UnsafeAllowDirectEgress = true
	oc.Spec.Model.Gateway = &gw
	delete(oc.Spec.Credentials, "anthropic")
	mg := oc.Spec.Credentials["model-gateway"]
	mg.Hosts = []string{openAIHost}
	oc.Spec.Credentials["model-gateway"] = mg
	in, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return in
}
