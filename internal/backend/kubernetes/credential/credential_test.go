package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

func buildTestK8sIntent(namespace, name string) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       name,
		Namespace:  namespace,
		Generation: 5,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
				{Host: "*.slack.com", Port: 443, Protocol: "https"},
				{Host: "postman-echo.com", Port: 443, Protocol: "https"},
				{Host: "echo-svc.tenant-a.svc.cluster.local", Port: 8080, Protocol: "http"},
				{Host: "ws.postman-echo.com", Port: 443, Protocol: "tls"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "anthropic",
				Provider:   "default",
				SecretName: "anthropic-api-key",
				SecretKey:  "api-key",
				Expose:     intent.CredentialExposeGateway,
			},
			{
				Name:       "github",
				Provider:   "default",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "Authorization",
					Prefix:   "Bearer ",
				},
			},
			{
				Name:       "slack",
				Provider:   "default",
				SecretName: "slack-webhook",
				SecretKey:  "bot-token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "SLACK_BOT_TOKEN",
				Hosts:      []string{"hooks.slack.com", "echo-svc.tenant-a.svc.cluster.local"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "X-Slack-Token",
					Prefix:   "Token ",
				},
			},
		},
	}
}

// assertZeroCanaries scans every generated manifest, status, error, and binding artifact
// for any occurrence of secret canaries (C-04 / C-05 / NT-08).
func assertZeroCanaries(
	t *testing.T,
	canaries []string,
	errs []error,
	statuses []backend.CredentialStatus,
	bindings []CompiledBinding,
	extra map[string][]byte,
) {
	t.Helper()
	artifacts := make(map[string][]byte, len(extra)+len(statuses)+len(bindings))
	for k, v := range extra {
		artifacts[k] = v
	}
	for i, st := range statuses {
		raw, _ := json.Marshal(st)
		artifacts[fmt.Sprintf("CredentialStatus[%d]", i)] = raw
	}
	for i, b := range bindings {
		raw, _ := json.Marshal(b)
		artifacts[fmt.Sprintf("CompiledBinding[%d]", i)] = raw
		artifacts[fmt.Sprintf("EgressPolicyYAML[%d]", i)] = b.EgressPolicyYAML
		if b.NamespacePolicyConfigMap != nil {
			cmRaw, _ := json.Marshal(b.NamespacePolicyConfigMap)
			artifacts[fmt.Sprintf("NamespacePolicyCM[%d]", i)] = cmRaw
		}
		rbacRaw, _ := json.Marshal(b.RBAC)
		artifacts[fmt.Sprintf("RBAC[%d]", i)] = rbacRaw
		envRaw, _ := json.Marshal(b.ActorEnv)
		artifacts[fmt.Sprintf("ActorEnv[%d]", i)] = envRaw
	}

	if err := ValidateSnapshotArtifacts(artifacts, canaries...); err != nil {
		t.Fatalf("SECRET CANARY / HYGIENE FAILURE: %v", err)
	}

	for _, canary := range canaries {
		if canary == "" {
			continue
		}
		for i, err := range errs {
			if err != nil && strings.Contains(err.Error(), canary) {
				t.Fatalf("SECRET LEAK: canary %q found in error[%d]: %v", canary, i, err)
			}
		}
		for name, content := range artifacts {
			if bytes.Contains(content, []byte(canary)) {
				t.Fatalf("SECRET LEAK: canary %q found in artifact %q: %s", canary, name, string(content))
			}
		}
	}
}

func TestBindCredentialsCompilationWildcardNarrowingAndCanaryHygiene(t *testing.T) {
	ctx := context.Background()
	const (
		ghCanary    = "kc-canary-k8s-gh-9f8e7d6c5b4a"
		slackCanary = "kc-canary-k8s-slack-1122334455"
		anthCanary  = "sk-ant-canary-gateway-secret-99887766"
	)

	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", ghCanary).
		SeedSecret("tenant-a", "slack-webhook", "bot-token", slackCanary).
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", anthCanary)

	b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	desired := buildTestK8sIntent("tenant-a", "personal")
	ref := backend.WorkloadRefFromIntent(desired)

	// 1. ValidateSources succeeds when secrets exist in their proper isolated namespaces.
	if err := b.ValidateSources(ctx, desired); err != nil {
		t.Fatalf("ValidateSources failed: %v", err)
	}

	// 2. DryRun must not mutate FakeClient state.
	dryStatus, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun BindCredentials failed: %v", err)
	}
	if !dryStatus.Mediated || dryStatus.UnsafeEnvActive || !dryStatus.ValidatedSources ||
		dryStatus.BoundCount != 3 || dryStatus.GatewayBoundCount != 1 || dryStatus.ObservedGeneration != 5 {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	if fc.EgressPolicyCount() != 0 || len(fc.RBACSnapshot()) != 0 {
		t.Fatalf("DryRun mutated FakeClient state: policies=%d rbac=%d", fc.EgressPolicyCount(), len(fc.RBACSnapshot()))
	}

	// 3. Full BindCredentials reconciles EgressPolicy, namespace-policy ConfigMap, and least-privilege RBAC.
	st, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{
		OwnershipLabels: map[string]string{"kubeclaw.ai/owner": "personal"},
	})
	if err != nil {
		t.Fatalf("BindCredentials failed: %v", err)
	}
	if !st.Mediated || st.UnsafeEnvActive || !st.ValidatedSources ||
		st.BoundCount != 3 || st.GatewayBoundCount != 1 || st.ObservedGeneration != 5 {
		t.Fatalf("unexpected CredentialStatus: %+v", st)
	}

	binding, ok := b.Binding(ref)
	if !ok {
		t.Fatal("expected Binding(ref) to be recorded")
	}

	// Verify ateapi/v1 EgressPolicy rules:
	// - api.github.com:443 -> https replaceHeaders Authorization: Bearer ate-secret://k8s.io/default/tenant-a/github-token/token
	// - *.slack.com:443 -> https with Effects == nil (no cross-host leak!)
	// - hooks.slack.com:443 -> dedicated exact https rule with replaceHeaders X-Slack-Token: Token ate-secret://k8s.io/default/tenant-a/slack-webhook/bot-token
	// - postman-echo.com:443 -> https with Effects == nil
	// - echo-svc.tenant-a.svc.cluster.local:8080 -> http with replaceHeaders X-Slack-Token
	// - ws.postman-echo.com:443 -> tlsPassthrough (no Effects)
	// - ZERO gateway credentials anywhere in EgressPolicy!
	ep, err := fc.GetEgressPolicy(ctx, binding.Atespace, binding.Actor)
	if err != nil {
		t.Fatalf("GetEgressPolicy: %v", err)
	}
	if len(ep.Rules) != 6 {
		t.Fatalf("expected 6 EgressPolicy rules (5 allow + 1 narrowed exact hooks.slack.com), got %d: %+v", len(ep.Rules), ep.Rules)
	}

	foundGitHub := false
	foundWildcardSlackClean := false
	foundExactHooksSlack := false
	foundHTTPInject := false
	foundTLSPassthrough := false
	for _, r := range ep.Rules {
		switch {
		case r.HTTPS != nil && slices.Contains(r.HTTPS.Hostnames, "api.github.com"):
			foundGitHub = true
			if r.HTTPS.Effects == nil || len(r.HTTPS.Effects.ReplaceHeaders) != 1 {
				t.Fatalf("api.github.com missing replaceHeaders: %+v", r.HTTPS)
			}
			rh := r.HTTPS.Effects.ReplaceHeaders[0]
			wantURI := "ate-secret://k8s.io/default/tenant-a/github-token/token"
			if rh.Header != "Authorization" || rh.Prefix != "Bearer " || rh.CredentialURI != wantURI {
				t.Fatalf("unexpected github replaceHeader: %+v", rh)
			}
		case r.HTTPS != nil && slices.Contains(r.HTTPS.Hostnames, "*.slack.com"):
			if r.HTTPS.Effects != nil {
				t.Fatalf("NT-08 failure: wildcard *.slack.com rule must have nil Effects when credential targets only hooks.slack.com, got %+v", r.HTTPS.Effects)
			}
			foundWildcardSlackClean = true
		case r.HTTPS != nil && slices.Contains(r.HTTPS.Hostnames, "hooks.slack.com"):
			foundExactHooksSlack = true
			if r.HTTPS.Effects == nil || len(r.HTTPS.Effects.ReplaceHeaders) != 1 {
				t.Fatalf("narrowed exact hooks.slack.com missing replaceHeaders: %+v", r.HTTPS)
			}
			rh := r.HTTPS.Effects.ReplaceHeaders[0]
			wantURI := "ate-secret://k8s.io/default/tenant-a/slack-webhook/bot-token"
			if rh.Header != "X-Slack-Token" || rh.Prefix != "Token " || rh.CredentialURI != wantURI {
				t.Fatalf("unexpected hooks.slack.com replaceHeader: %+v", rh)
			}
		case r.HTTPS != nil && slices.Contains(r.HTTPS.Hostnames, "postman-echo.com"):
			if r.HTTPS.Effects != nil {
				t.Fatalf("postman-echo.com must have nil Effects, got %+v", r.HTTPS.Effects)
			}
		case r.HTTP != nil && slices.Contains(r.HTTP.Hostnames, "echo-svc.tenant-a.svc.cluster.local"):
			foundHTTPInject = true
			if r.HTTP.Effects == nil || len(r.HTTP.Effects.ReplaceHeaders) != 1 {
				t.Fatalf("echo-svc http rule missing replaceHeaders: %+v", r.HTTP)
			}
		case r.TLSPassthrough != nil && slices.Contains(r.TLSPassthrough.Hostnames, "ws.postman-echo.com"):
			foundTLSPassthrough = true
		}
	}
	if !foundGitHub || !foundWildcardSlackClean || !foundExactHooksSlack || !foundHTTPInject || !foundTLSPassthrough {
		t.Fatalf("missing expected EgressPolicy rules: gh=%v wildcardClean=%v hooksExact=%v http=%v tls=%v",
			foundGitHub, foundWildcardSlackClean, foundExactHooksSlack, foundHTTPInject, foundTLSPassthrough)
	}

	// Verify gateway secret NEVER appears in EgressPolicy YAML, namespace policy, RBAC, or Actor env.
	if strings.Contains(string(binding.EgressPolicyYAML), "anthropic-api-key") ||
		strings.Contains(string(binding.EgressPolicyYAML), DefaultGatewayNamespace) {
		t.Fatalf("C-05 violation: gateway credential leaked into EgressPolicy:\n%s", string(binding.EgressPolicyYAML))
	}

	// Verify k8s-credential-provider-namespace-policy ConfigMap grants ONLY atespace -> [tenant-a].
	cm := fc.NamespacePolicyConfigMap()
	if cm == nil || cm.Namespace != DefaultSubstrateNamespace || cm.Name != NamespacePolicyConfigMapName {
		t.Fatalf("unexpected namespace policy ConfigMap metadata: %+v", cm)
	}
	var parsedNS NamespacePolicyDocument
	if err := yaml.Unmarshal([]byte(cm.Data[NamespacePolicyConfigMapKey]), &parsedNS); err != nil {
		t.Fatalf("unmarshal namespace-policy.yaml: %v", err)
	}
	if len(parsedNS.Policies) != 1 || parsedNS.Policies[0].Atespace != binding.Atespace ||
		!slices.Equal(parsedNS.Policies[0].AllowedNamespaces, []string{"tenant-a"}) {
		t.Fatalf("unexpected namespace policy content: %+v", parsedNS)
	}

	// Verify ActorPlaceholders contains ONLY kc-ph-* placeholders for mediated credentials.
	ph := b.ActorPlaceholders(ref)
	if len(ph) != 2 || !strings.HasPrefix(ph["GITHUB_TOKEN"], PlaceholderPrefix) || !strings.HasPrefix(ph["SLACK_BOT_TOKEN"], PlaceholderPrefix) {
		t.Fatalf("unexpected ActorPlaceholders: %+v", ph)
	}
	if _, hasGW := ph["ANTHROPIC_API_KEY"]; hasGW {
		t.Fatalf("C-05 violation: gateway credential present in ActorPlaceholders: %+v", ph)
	}
	if _, hasOclawTok := ph["OPENCLAW_GATEWAY_TOKEN"]; hasOclawTok {
		t.Fatalf("C-04 violation: OPENCLAW_GATEWAY_TOKEN present in ActorPlaceholders: %+v", ph)
	}

	// Verify GatewayBindings points exclusively to kubeclaw-model-gateway.
	if len(binding.GatewayBindings) != 1 ||
		binding.GatewayBindings[0].Namespace != DefaultGatewayNamespace ||
		binding.GatewayBindings[0].SecretName != "anthropic-api-key" {
		t.Fatalf("unexpected GatewayBindings: %+v", binding.GatewayBindings)
	}

	// Scan EVERY generated artifact for zero secret canaries!
	assertZeroCanaries(
		t,
		[]string{ghCanary, slackCanary, anthCanary},
		nil,
		[]backend.CredentialStatus{dryStatus, st},
		[]CompiledBinding{binding},
		nil,
	)
}

func TestNT08RuntimeMediationCrossHostLeakAndFailClosed403(t *testing.T) {
	ctx := context.Background()
	const (
		ghCanary    = "kc-canary-nt08-github-secret-778899"
		slackCanary = "kc-canary-nt08-slack-secret-445566"
		anthCanary  = "sk-ant-canary-nt08-gateway-112233"
	)

	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", ghCanary).
		SeedSecret("tenant-a", "slack-webhook", "bot-token", slackCanary).
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", anthCanary)

	b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	desired := buildTestK8sIntent("tenant-a", "nt08-app")
	ref := backend.WorkloadRefFromIntent(desired)
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials: %v", err)
	}
	binding, _ := b.Binding(ref)
	ph := b.ActorPlaceholders(ref)

	// 1. Positive HTTPS injection on matching exact host (api.github.com).
	resGH := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "api.github.com",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if !resGH.Forwarded || resGH.StatusCode != http.StatusOK {
		t.Fatalf("expected api.github.com 200 forwarded, got %+v", resGH)
	}
	if resGH.UpstreamHeaders["Authorization"] != "Bearer "+ghCanary {
		t.Fatalf("expected injected github secret, got %q", resGH.UpstreamHeaders["Authorization"])
	}

	// 2. W0-P10 §3.4: No unsolicited header injection when placeholder header is absent.
	resNoHdr := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "api.github.com",
		Port:     443,
		Headers:  map[string]string{"User-Agent": "openclaw"},
	})
	if !resNoHdr.Forwarded || resNoHdr.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 without auth header, got %+v", resNoHdr)
	}
	if _, present := resNoHdr.UpstreamHeaders["Authorization"]; present {
		t.Fatalf("unsolicited Authorization header injected: %+v", resNoHdr.UpstreamHeaders)
	}

	// 3. Positive wildcard-narrowed exact host (hooks.slack.com) receives Slack secret.
	resSlackMatch := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "hooks.slack.com",
		Port:     443,
		Headers:  map[string]string{"X-Slack-Token": "Token " + ph["SLACK_BOT_TOKEN"]},
	})
	if !resSlackMatch.Forwarded || resSlackMatch.UpstreamHeaders["X-Slack-Token"] != "Token "+slackCanary {
		t.Fatalf("expected hooks.slack.com secret injection, got %+v", resSlackMatch)
	}

	// 4. NT-08 CROSS-HOST LEAK TEST (sibling under same *.slack.com wildcard):
	// other.slack.com MUST receive placeholder ONLY, NEVER the Slack secret!
	resSibling := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "other.slack.com",
		Port:     443,
		Headers:  map[string]string{"X-Slack-Token": "Token " + ph["SLACK_BOT_TOKEN"]},
	})
	if !resSibling.Forwarded || resSibling.StatusCode != http.StatusOK {
		t.Fatalf("expected other.slack.com to be allowed by *.slack.com, got %+v", resSibling)
	}
	if resSibling.UpstreamHeaders["X-Slack-Token"] != "Token "+ph["SLACK_BOT_TOKEN"] {
		t.Fatalf("NT-08 CROSS-HOST LEAK: other.slack.com received %q instead of placeholder", resSibling.UpstreamHeaders["X-Slack-Token"])
	}
	if strings.Contains(resSibling.UpstreamHeaders["X-Slack-Token"], slackCanary) {
		t.Fatal("NT-08 CROSS-HOST LEAK: real Slack secret leaked to sibling subdomain other.slack.com")
	}

	// 5. NT-08 CROSS-HOST LEAK TEST (non-matching allowed host postman-echo.com):
	// postman-echo.com MUST receive placeholder ONLY, NEVER the GitHub secret!
	resNonMatch := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "postman-echo.com",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if !resNonMatch.Forwarded || resNonMatch.StatusCode != http.StatusOK {
		t.Fatalf("expected postman-echo.com 200, got %+v", resNonMatch)
	}
	if resNonMatch.UpstreamHeaders["Authorization"] != "Bearer "+ph["GITHUB_TOKEN"] {
		t.Fatalf("NT-08 CROSS-HOST LEAK: postman-echo.com received %q instead of placeholder", resNonMatch.UpstreamHeaders["Authorization"])
	}

	// 6. Positive in-cluster HTTP injection (echo-svc:8080).
	resHTTP := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "http",
		Host:     "echo-svc.tenant-a.svc.cluster.local",
		Port:     8080,
		Headers:  map[string]string{"X-Slack-Token": "Token " + ph["SLACK_BOT_TOKEN"]},
	})
	if !resHTTP.Forwarded || resHTTP.UpstreamHeaders["X-Slack-Token"] != "Token "+slackCanary {
		t.Fatalf("expected in-cluster HTTP secret injection, got %+v", resHTTP)
	}

	// 7. Unlisted host fails closed (403, not forwarded).
	resDenied := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "evil.attacker.example",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if resDenied.Forwarded || resDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed for unlisted host, got %+v", resDenied)
	}

	// 8. Missing Secret key at runtime fails closed (403 NotFound, Forwarded=false).
	fc.DeleteSecretKey("tenant-a", "github-token", "token")
	resMissingKey := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "api.github.com",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if resMissingKey.Forwarded || resMissingKey.StatusCode != http.StatusForbidden || resMissingKey.ErrorCode != "NotFound" {
		t.Fatalf("expected 403 NotFound fail-closed without forwarding on missing key, got %+v", resMissingKey)
	}
	fc.SeedSecret("tenant-a", "github-token", "token", ghCanary)

	// 9. Provider unavailable fails closed (503, Forwarded=false — never forwards placeholder!).
	fc.SetFaults(FakeClientFaults{ProviderUnavailable: true})
	resUnavail := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "api.github.com",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if resUnavail.Forwarded || resUnavail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed without forwarding when provider unavailable, got %+v", resUnavail)
	}
	fc.SetFaults(FakeClientFaults{})

	// 10. Unauthorized namespace (default-deny policies: []) fails closed (403 PermissionDenied, Forwarded=false).
	if err := fc.PutNamespacePolicy(ctx, nil, NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}); err != nil {
		t.Fatalf("PutNamespacePolicy default-deny: %v", err)
	}
	resUnauthNS := fc.EvaluateOutboundRequest(OutboundRequest{
		Atespace: binding.Atespace,
		Actor:    binding.Actor,
		Protocol: "https",
		Host:     "api.github.com",
		Port:     443,
		Headers:  map[string]string{"Authorization": "Bearer " + ph["GITHUB_TOKEN"]},
	})
	if resUnauthNS.Forwarded || resUnauthNS.StatusCode != http.StatusForbidden || resUnauthNS.ErrorCode != "PermissionDenied" {
		t.Fatalf("NT-08 failure: expected 403 PermissionDenied fail-closed on unauthorized namespace, got %+v", resUnauthNS)
	}
}

func TestC05ForbiddenNamespacesAndDedicatedTenantRequirement(t *testing.T) {
	ctx := context.Background()

	forbiddenTargets := []string{
		DefaultGatewayNamespace,    // kubeclaw-model-gateway
		DefaultSubstrateNamespace,  // ate-system
		DefaultControllerNamespace, // kubeclaw-system
		"kube-system",
		"kube-public",
		"kube-node-lease",
		"default",
		"",
		"custom-controller-ns",
		"extra-restricted-ns",
	}

	fc := NewFakeClient().
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "sk-ant-gw-test-12345678")
	for _, ns := range forbiddenTargets {
		if ns != "" {
			fc.SeedSecret(ns, "github-token", "token", "ghp_forbidden1234567890abcdef")
		}
	}

	b, err := New(Config{
		UnsafeDirectEgressPolicyWrites: true,
		Client:                         fc,
		ControllerNamespace:            "custom-controller-ns",
		ForbiddenNamespaces:            []string{"extra-restricted-ns"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, ns := range forbiddenTargets {
		t.Run("forbid_namespace_"+ns, func(t *testing.T) {
			in := buildTestK8sIntent(ns, "forbid-app")
			in.Credentials = in.Credentials[:2] // gateway + mediated github

			if err := b.ValidateSources(ctx, in); err == nil || !backend.IsFailClosed(err) {
				t.Fatalf("C-05/NT-08 failure: expected fail-closed rejection for namespace %q, got %v", ns, err)
			}
			if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err == nil || !backend.IsFailClosed(err) {
				t.Fatalf("C-05/NT-08 failure: expected BindCredentials rejection for namespace %q, got %v", ns, err)
			}
		})
	}

	// Ensure namespace policy ConfigMap stayed strictly empty (default-deny).
	doc, err := fc.GetNamespacePolicy(ctx)
	if err != nil {
		t.Fatalf("GetNamespacePolicy: %v", err)
	}
	if len(doc.Policies) != 0 {
		t.Fatalf("C-05 violation: forbidden namespace attempts mutated namespace-policy: %+v", doc)
	}

	// Config constructor rejects overlapping GatewayNamespace with Substrate/Controller namespaces.
	if _, err := New(Config{GatewayNamespace: DefaultSubstrateNamespace}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected error when GatewayNamespace == SubstrateNamespace, got %v", err)
	}
	if _, err := New(Config{GatewayNamespace: DefaultControllerNamespace}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected error when GatewayNamespace == ControllerNamespace, got %v", err)
	}

	// Custom SecretNamespaceForWorkload hook targeting a dedicated tenant secret namespace succeeds,
	// while targeting kubeclaw-model-gateway fails closed.
	fc2 := NewFakeClient().
		SeedSecret("tenant-alpha-secrets", "github-token", "token", "kc-canary-dedicated-ns").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-gw-ns")

	bDedicated, err := New(Config{
		UnsafeDirectEgressPolicyWrites: true,
		Client:                         fc2,
		SecretNamespaceForWorkload: func(ref backend.WorkloadRef) string {
			return ref.Namespace + "-secrets"
		},
	})
	if err != nil {
		t.Fatalf("New dedicated: %v", err)
	}
	inDed := buildTestK8sIntent("tenant-alpha", "app1")
	inDed.Credentials = inDed.Credentials[:2]
	if _, err := bDedicated.BindCredentials(ctx, inDed, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials dedicated secret namespace failed: %v", err)
	}
	polDoc, _ := fc2.GetNamespacePolicy(ctx)
	if len(polDoc.Policies) != 1 || !slices.Equal(polDoc.Policies[0].AllowedNamespaces, []string{"tenant-alpha-secrets"}) {
		t.Fatalf("expected grant strictly to tenant-alpha-secrets, got %+v", polDoc)
	}

	// Hook returning kubeclaw-model-gateway fails closed.
	bBadHook, err := New(Config{
		UnsafeDirectEgressPolicyWrites: true,
		Client:                         fc2,
		SecretNamespaceForWorkload: func(_ backend.WorkloadRef) string {
			return DefaultGatewayNamespace
		},
	})
	if err != nil {
		t.Fatalf("New bad hook: %v", err)
	}
	if _, err := bBadHook.BindCredentials(ctx, inDed, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when hook resolves to model-gateway namespace, got %v", err)
	}
}

func TestRBACGenerationAndAuditValidator(t *testing.T) {
	bundle, err := BuildCredentialProviderRBAC(RBACOptions{
		Atespace:           "kc-tenant-a-app-1234567890",
		SecretNamespace:    "tenant-a",
		SecretNames:        []string{"slack-webhook", "github-token", "github-token"},
		GatewaySecretNames: []string{"anthropic-api-key"},
	})
	if err != nil {
		t.Fatalf("BuildCredentialProviderRBAC failed: %v", err)
	}
	if len(bundle.Roles) != 1 || len(bundle.RoleBindings) != 1 {
		t.Fatalf("expected 1 Role and 1 RoleBinding, got %d / %d", len(bundle.Roles), len(bundle.RoleBindings))
	}
	role := bundle.Roles[0]
	if role.Namespace != "tenant-a" || len(role.Rules) != 1 {
		t.Fatalf("unexpected Role: %+v", role)
	}
	rule := role.Rules[0]
	if !slices.Equal(rule.APIGroups, []string{""}) ||
		!slices.Equal(rule.Resources, []string{"secrets"}) ||
		!slices.Equal(rule.Verbs, []string{"get"}) ||
		!slices.Equal(rule.ResourceNames, []string{"github-token", "slack-webhook"}) {
		t.Fatalf("unexpected least-privilege Role rule: %+v", rule)
	}
	rb := bundle.RoleBindings[0]
	if rb.Namespace != "tenant-a" || rb.RoleRef.Kind != "Role" || rb.RoleRef.Name != role.Name ||
		len(rb.Subjects) != 1 || rb.Subjects[0].Kind != rbacv1.ServiceAccountKind ||
		rb.Subjects[0].Name != CredentialProviderServiceAccountName ||
		rb.Subjects[0].Namespace != DefaultSubstrateNamespace {
		t.Fatalf("unexpected RoleBinding: %+v", rb)
	}

	// Empty SecretNames yields zero RBAC objects.
	emptyBundle, err := BuildCredentialProviderRBAC(RBACOptions{
		Atespace:        "kc-tenant-a-gwonly",
		SecretNamespace: "tenant-a",
		SecretNames:     nil,
	})
	if err != nil || len(emptyBundle.Roles) != 0 || len(emptyBundle.RoleBindings) != 0 {
		t.Fatalf("expected empty RBAC bundle when zero mediated secrets, got (%+v, %v)", emptyBundle, err)
	}

	// Negative RBAC audit tests (zero cluster-admin, zero wildcards, get on exact secrets/namespaces only).
	cloneValid := func() RBACAuditInput {
		cp := bundle.Clone()
		return RBACAuditInput{
			Roles:              cp.Roles,
			RoleBindings:       cp.RoleBindings,
			GatewaySecretNames: []string{"anthropic-api-key"},
			Canaries:           []string{"kc-canary-rbac-leak-001"},
		}
	}

	negCases := []struct {
		name   string
		mutate func(*RBACAuditInput)
	}{
		{
			name: "ClusterRole forbidden",
			mutate: func(in *RBACAuditInput) {
				in.ClusterRoles = []*rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "cred-reader"}}}
			},
		},
		{
			name: "ClusterRoleBinding cluster-admin forbidden",
			mutate: func(in *RBACAuditInput) {
				in.ClusterRoleBindings = []*rbacv1.ClusterRoleBinding{{
					ObjectMeta: metav1.ObjectMeta{Name: "bind-admin"},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "cluster-admin"},
				}}
			},
		},
		{
			name: "wildcard apiGroup forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].APIGroups = []string{"*"}
			},
		},
		{
			name: "wildcard resources forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].Resources = []string{"*"}
			},
		},
		{
			name: "wildcard verbs forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].Verbs = []string{"*"}
			},
		},
		{
			name: "list verb forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].Verbs = []string{"get", "list"}
			},
		},
		{
			name: "watch verb forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].Verbs = []string{"watch"}
			},
		},
		{
			name: "empty resourceNames forbidden (grants all secrets in ns)",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].ResourceNames = nil
			},
		},
		{
			name: "wildcard resourceName forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].ResourceNames = []string{"*"}
			},
		},
		{
			name: "forbidden model-gateway namespace",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Namespace = DefaultGatewayNamespace
				in.RoleBindings[0].Namespace = DefaultGatewayNamespace
			},
		},
		{
			name: "forbidden kube-system namespace",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Namespace = "kube-system"
				in.RoleBindings[0].Namespace = "kube-system"
			},
		},
		{
			name: "forbidden ate-system namespace",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Namespace = DefaultSubstrateNamespace
				in.RoleBindings[0].Namespace = DefaultSubstrateNamespace
			},
		},
		{
			name: "forbidden default namespace",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Namespace = "default"
				in.RoleBindings[0].Namespace = "default"
			},
		},
		{
			name: "RoleBinding referencing ClusterRole forbidden",
			mutate: func(in *RBACAuditInput) {
				in.RoleBindings[0].RoleRef.Kind = "ClusterRole"
				in.RoleBindings[0].RoleRef.Name = "cluster-admin"
			},
		},
		{
			name: "RoleBinding with unexpected subject forbidden",
			mutate: func(in *RBACAuditInput) {
				in.RoleBindings[0].Subjects[0].Name = "default"
			},
		},
		{
			name: "Model Gateway secret name leaked into Role resourceNames",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].ResourceNames = append(in.Roles[0].Rules[0].ResourceNames, "anthropic-api-key")
			},
		},
		{
			name: "nonResourceURLs forbidden",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Rules[0].NonResourceURLs = []string{"/healthz"}
			},
		},
		{
			name: "secret canary leaked in Role annotation",
			mutate: func(in *RBACAuditInput) {
				in.Roles[0].Annotations = map[string]string{"debug": "kc-canary-rbac-leak-001"}
			},
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			in := cloneValid()
			tc.mutate(&in)
			err := AuditRBAC(in)
			if err == nil {
				t.Fatalf("RBAC audit failed to reject %s", tc.name)
			}
			if !errors.Is(err, backend.ErrPolicyViolation) || !backend.IsFailClosed(err) {
				t.Fatalf("%s: expected fail-closed ErrPolicyViolation, got %v", tc.name, err)
			}
		})
	}
}

func TestNegativeValidationC01C03C04AndADR009(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "kc-canary-val-01").
		SeedSecret("tenant-a", "slack-webhook", "bot-token", "kc-canary-val-02").
		SeedSecret("tenant-a", "legacy-secret", "token", "kc-canary-val-03").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-val-04")

	b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	capCases := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
	}{
		{
			name:   "local target rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Runtime.Target = intent.TargetLocal },
		},
		{
			name:   "inject.location query rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Inject.Location = "query" },
		},
		{
			name:   "inject.location body rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Inject.Location = "body" },
		},
		{
			name:   "host not covered by network.allow rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Hosts = []string{"unlisted.example.com"} },
		},
		{
			name: "host covered only by protocol tls rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"ws.postman-echo.com"}
			},
		},
		{
			name: "bare wildcard * in network.allow does not cover credential host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "*", Port: 443, Protocol: "https"}}
				in.Credentials = in.Credentials[1:2]
			},
		},
		{
			name: "wildcard apex mismatch rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[2].Hosts = []string{"slack.com"}
			},
		},
		{
			name: "wildcard nested subdomain mismatch rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[2].Hosts = []string{"a.b.slack.com"}
			},
		},
		{
			name: "multi-label wildcard ** rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"**.github.com"}
			},
		},
		{
			name: "unsupported credential provider rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Provider = "custom-unknown"
			},
		},
	}

	for _, tc := range capCases {
		t.Run(tc.name, func(t *testing.T) {
			in := buildTestK8sIntent("tenant-a", "cap-neg")
			tc.mutate(in)
			err := b.ValidateSources(ctx, in)
			if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("%s: expected ErrCapabilityUnsupported + intent.ErrCapability, got %v", tc.name, err)
			}
		})
	}

	policyCases := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
	}{
		{
			name:   "invalid RFC 7230 header name",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Inject.Header = "Bad Header: x" },
		},
		{
			name:   "forbidden Host header injection",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Inject.Header = "Host" },
		},
		{
			name:   "CRLF in header prefix",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Inject.Prefix = "Bearer \r\nX-Evil: 1" },
		},
		{
			name:   "non-POSIX env var",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Env = "bad-env;id" },
		},
		{
			name:   "C-04 OPENCLAW_GATEWAY_TOKEN env var forbidden",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].Env = "OPENCLAW_GATEWAY_TOKEN" },
		},
		{
			name:   "path traversal in secretName",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].SecretName = "../etc/passwd" },
		},
		{
			name:   "slash in secretKey",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[1].SecretKey = "a/b" },
		},
		{
			name:   "expose gateway with env forbidden",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[0].Env = "ANTHROPIC_API_KEY" },
		},
		{
			name:   "expose gateway with hosts forbidden",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[0].Hosts = []string{"api.github.com"} },
		},
		{
			name:   "network.default allow forbidden",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Default = "allow" },
		},
		{
			name:   "invalid isolation level forbidden",
			mutate: func(in *intent.OpenClawIntent) { in.Isolation.Level = intent.IsolationLevel("privileged") },
		},
		{
			name: "C-03 expose env without unsafeAllowEnv opt-in",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials = []intent.CredentialIntent{{
					Name: "legacy", Provider: "default", SecretName: "legacy-secret", SecretKey: "token",
					Expose: intent.CredentialExposeEnv, Env: "LEGACY_TOKEN", UnsafeAllowEnv: false,
				}}
			},
		},
		{
			name: "C-03 expose env under isolation.level=strict forbidden",
			mutate: func(in *intent.OpenClawIntent) {
				in.Isolation.Level = intent.IsolationStrict
				in.Credentials = []intent.CredentialIntent{{
					Name: "legacy", Provider: "default", SecretName: "legacy-secret", SecretKey: "token",
					Expose: intent.CredentialExposeEnv, Env: "LEGACY_TOKEN", UnsafeAllowEnv: true,
				}}
			},
		},
		{
			name: "conflicting duplicate replaceHeaders on same host/port",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[2].Hosts = []string{"api.github.com"}
				in.Credentials[2].Inject.Header = "authorization" // case-insensitive conflict with github
			},
		},
	}

	for _, tc := range policyCases {
		t.Run(tc.name, func(t *testing.T) {
			in := buildTestK8sIntent("tenant-a", "pol-neg")
			tc.mutate(in)
			_, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !backend.IsFailClosed(err) && !errors.Is(err, backend.ErrConflict) {
				t.Fatalf("%s: expected fail-closed or conflict error, got %v", tc.name, err)
			}
		})
	}
}

func TestC03UnsafeEnvMemorySnapshotRejectionAndStatusReporting(t *testing.T) {
	ctx := context.Background()
	const legacyCanary = "kc-canary-c03-unsafe-env-123456"

	fc := NewFakeClient().
		SeedSecret("tenant-a", "legacy-secret", "token", legacyCanary).
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-c03-gw-654321")

	envIntent := func() *intent.OpenClawIntent {
		in := buildTestK8sIntent("tenant-a", "c03-app")
		in.Credentials = []intent.CredentialIntent{
			in.Credentials[0], // gateway
			{
				Name:           "legacy",
				Provider:       "default",
				SecretName:     "legacy-secret",
				SecretKey:      "token",
				Expose:         intent.CredentialExposeEnv,
				Env:            "LEGACY_TOKEN",
				UnsafeAllowEnv: true,
			},
		}
		return in
	}

	// 1. Forbidden when MemorySnapshotsEnabled=true.
	bMem, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, MemorySnapshotsEnabled: true})
	if _, err := bMem.BindCredentials(ctx, envIntent(), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("C-03 failure: expected ErrCapabilityUnsupported with MemorySnapshotsEnabled=true, got %v", err)
	}

	// 2. Forbidden when GoldenSnapshotsEnabled=true.
	bGold, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, GoldenSnapshotsEnabled: true})
	if _, err := bGold.BindCredentials(ctx, envIntent(), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("C-03 failure: expected ErrCapabilityUnsupported with GoldenSnapshotsEnabled=true, got %v", err)
	}

	// 3. Forbidden when SnapshotFidelity=SNAPSHOT_FIDELITY_MEMORY.
	bFid, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: SnapshotFidelityMemory})
	if _, err := bFid.BindCredentials(ctx, envIntent(), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("C-03 failure: expected ErrCapabilityUnsupported with SNAPSHOT_FIDELITY_MEMORY, got %v", err)
	}

	// 4. ADR-016.1: SNAPSHOT_FIDELITY_NONE is not a valid Kubernetes fidelity.
	if _, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: SnapshotFidelityNone}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("ADR-016.1 failure: New(SNAPSHOT_FIDELITY_NONE) must fail with ErrCapabilityUnsupported, got %v", err)
	}

	// 5. ADR-016.1: expose: env is unconditionally refused, even with the least-capturing
	// fidelity, golden snapshots off and idleSuspend off. Nothing is written.
	bVol, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc, SnapshotFidelity: SnapshotFidelityVolumes})
	if err != nil {
		t.Fatalf("New(VOLUMES): %v", err)
	}
	st, err := bVol.BindCredentials(ctx, envIntent(), backend.ApplyOptions{})
	if !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("ADR-016.1 failure: expose: env must be ErrCapabilityUnsupported, got (%+v, %v)", st, err)
	}
	doc, _ := fc.GetNamespacePolicy(ctx)
	if len(doc.Policies) != 0 || len(fc.RBACSnapshot()) != 0 || fc.EgressPolicyCount() != 0 {
		t.Fatalf("refused env bind must write nothing, got pol=%+v rbac=%+v", doc, fc.RBACSnapshot())
	}
	if _, ok := bVol.Binding(backend.WorkloadRefFromIntent(envIntent())); ok {
		t.Fatal("refused env bind must not record a binding")
	}
	if err == nil || strings.Contains(err.Error(), legacyCanary) {
		t.Fatalf("error must not echo secret material: %v", err)
	}
}

func TestValidateSourcesFailClosedAndErrorSanitization(t *testing.T) {
	ctx := context.Background()
	const canary = "kc-canary-leaky-client-error-9988"

	// 1. Missing secret, missing key, empty value, and gateway secret placed in wrong namespace.
	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "gh-val").
		SeedSecret("tenant-a", "anthropic-api-key", "api-key", "wrong-ns-val") // NOT in kubeclaw-model-gateway!

	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	in := buildTestK8sIntent("tenant-a", "src-check")
	in.Credentials = in.Credentials[:2] // gateway + github

	// Must fail because gateway secret is absent from kubeclaw-model-gateway even though tenant-a has one.
	if err := b.ValidateSources(ctx, in); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected ErrNotFound when gateway secret missing from %s, got %v", DefaultGatewayNamespace, err)
	}

	// Empty secret value fails closed with ErrValidation.
	fc.SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "")
	if err := b.ValidateSources(ctx, in); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("expected intent.ErrValidation for empty secret key, got %v", err)
	}

	// 2. Leaky third-party client error text is sanitized (never leaks canary).
	fcLeaky := NewFakeClient()
	fcLeaky.SetFaults(FakeClientFaults{
		VerifySecretErr: fmt.Errorf("k8s api trace contained secret=%s", canary),
	})
	bLeaky, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fcLeaky})
	err := bLeaky.ValidateSources(ctx, in)
	if !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("expected ErrBackendUnavailable, got %v", err)
	}
	assertZeroCanaries(t, []string{canary}, []error{err}, nil, nil, nil)
}

func TestUnbindIdempotencyMultiTenantPruningAndConcurrentSafety(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "kc-canary-a-gh").
		SeedSecret("tenant-a", "slack-webhook", "bot-token", "kc-canary-a-sl").
		SeedSecret("tenant-b", "github-token", "token", "kc-canary-b-gh").
		SeedSecret("tenant-b", "slack-webhook", "bot-token", "kc-canary-b-sl").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-gw")

	b, _ := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})

	inA := buildTestK8sIntent("tenant-a", "app-a")
	inB := buildTestK8sIntent("tenant-b", "app-b")
	refA := backend.WorkloadRefFromIntent(inA)
	refB := backend.WorkloadRefFromIntent(inB)

	if _, err := b.BindCredentials(ctx, inA, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials(A): %v", err)
	}
	if _, err := b.BindCredentials(ctx, inB, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials(B): %v", err)
	}

	doc, _ := fc.GetNamespacePolicy(ctx)
	if len(doc.Policies) != 2 {
		t.Fatalf("expected 2 atespace grants (A and B), got %+v", doc)
	}

	// Re-bind A with ONLY expose: gateway -> deterministically prunes A's grant and RBAC while preserving B!
	inAGWOnly := buildTestK8sIntent("tenant-a", "app-a")
	inAGWOnly.Credentials = inAGWOnly.Credentials[:1]
	if _, err := b.BindCredentials(ctx, inAGWOnly, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials(A gateway-only): %v", err)
	}
	doc, _ = fc.GetNamespacePolicy(ctx)
	if len(doc.Policies) != 1 || doc.Policies[0].Atespace != AtespaceNameForRef(refB) {
		t.Fatalf("expected stale grant for A to be pruned while preserving B, got %+v", doc)
	}
	if rbacSnap := fc.RBACSnapshot(); len(rbacSnap) != 1 || rbacSnap[CanonicalWorkloadKey(refB)].Roles[0].Namespace != "tenant-b" {
		t.Fatalf("expected A RBAC pruned while preserving B RBAC, got %+v", rbacSnap)
	}

	// Unbind B -> restores default-deny `policies: []\n` and removes all RBAC/EgressPolicy for B.
	if err := b.UnbindCredentials(ctx, refB, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials(B): %v", err)
	}
	if err := b.UnbindCredentials(ctx, refA, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials(A): %v", err)
	}
	// Idempotent second UnbindCredentials must succeed cleanly.
	if err := b.UnbindCredentials(ctx, refB, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent UnbindCredentials(B): %v", err)
	}

	cm := fc.NamespacePolicyConfigMap()
	if cm == nil || cm.Data[NamespacePolicyConfigMapKey] != "policies: []\n" {
		t.Fatalf("expected default-deny 'policies: []\\n' after full unbind, got %+v", cm)
	}
	if fc.EgressPolicyCount() != 0 || len(fc.RBACSnapshot()) != 0 {
		t.Fatalf("expected 0 leftover policies/RBAC after full unbind, got policies=%d rbac=%d", fc.EgressPolicyCount(), len(fc.RBACSnapshot()))
	}

	// Concurrent race-safety test across multiple tenants.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		i := i
		ns := fmt.Sprintf("tenant-conc-%d", i)
		fc.SeedSecret(ns, "github-token", "token", fmt.Sprintf("kc-canary-conc-%d", i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := buildTestK8sIntent(ns, fmt.Sprintf("worker-%d", i))
			in.Credentials = in.Credentials[:2]
			ref := backend.WorkloadRefFromIntent(in)
			if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err != nil {
				t.Errorf("concurrent BindCredentials(%d): %v", i, err)
				return
			}
			if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
				t.Errorf("concurrent UnbindCredentials(%d): %v", i, err)
			}
		}()
	}
	wg.Wait()

	finalDoc, _ := fc.GetNamespacePolicy(ctx)
	if len(finalDoc.Policies) != 0 {
		t.Fatalf("expected empty default-deny policy after concurrent bind/unbind, got %+v", finalDoc)
	}
}

func TestC04ActorEnvAndSnapshotHygieneAudit(t *testing.T) {
	// Clean placeholder-only ActorEnv passes.
	cleanEnv := []ActorEnvVar{
		{Name: "GITHUB_TOKEN", Value: "kc-ph-0123456789abcdef", Placeholder: true},
	}
	if err := ValidateActorEnv(cleanEnv, "kc-canary-supersecret"); err != nil {
		t.Fatalf("ValidateActorEnv(clean) failed: %v", err)
	}

	// OPENCLAW_GATEWAY_TOKEN in ActorEnv fails closed (C-04).
	if err := ValidateActorEnv([]ActorEnvVar{
		{Name: "OPENCLAW_GATEWAY_TOKEN", Value: "kc-ph-0123456789abcdef", Placeholder: true},
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected OPENCLAW_GATEWAY_TOKEN rejection, got %v", err)
	}

	// Mediated env var containing real secret instead of kc-ph-* fails closed.
	if err := ValidateActorEnv([]ActorEnvVar{
		{Name: "GITHUB_TOKEN", Value: "ghp_1234567890abcdefghij", Placeholder: true},
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected non-placeholder mediated env rejection, got %v", err)
	}

	// Non-placeholder durable secret env var fails closed.
	if err := ValidateActorEnv([]ActorEnvVar{
		{Name: "MY_API_KEY", Value: "durable-raw-value", Placeholder: false},
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected durable secret env rejection, got %v", err)
	}

	// Snapshot artifact scan rejects OPENCLAW_GATEWAY_TOKEN and secret canaries.
	if err := ValidateSnapshotArtifacts(map[string][]byte{
		"checkpoint.img": []byte("OPENCLAW_GATEWAY_TOKEN=shared-token"),
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected snapshot OPENCLAW_GATEWAY_TOKEN rejection, got %v", err)
	}
	if err := ValidateSnapshotArtifacts(map[string][]byte{
		"pages.img": []byte("heap contains kc-canary-snapshot-leak"),
	}, "kc-canary-snapshot-leak"); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected snapshot canary rejection, got %v", err)
	}
}

type compositeK8sCredBackend struct {
	*conformance.FakeBackend
	cred *Backend
}

func (c *compositeK8sCredBackend) Credentials() backend.CredentialBackend {
	return c.cred
}

func TestConformancePortableSuiteWithKubernetesCredential(t *testing.T) {
	const (
		ghCanary     = "kc-canary-k8s-conformance-gh-884422"
		anthCanary   = "sk-ant-canary-k8s-conformance-113355"
		legacyCanary = "kc-canary-k8s-conformance-legacy-667799"
	)

	fc := NewFakeClient().
		SeedSecret("conformance", "github-token", "token", ghCanary).
		SeedSecret("conformance", "legacy-secret", "token", legacyCanary).
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", anthCanary)

	// ADR-016.1: production always snapshots (default MEMORY); expose: env is a capability error.
	credBackend, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	caps := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
	caps.Credentials = Capabilities()

	fake := conformance.NewFakeBackend(
		intent.TargetKubernetes,
		conformance.WithFakeName("kubernetes-credential-conformance"),
		conformance.WithFakeCapabilities(caps),
	)
	comp := &compositeK8sCredBackend{
		FakeBackend: fake,
		cred:        credBackend,
	}

	// StatusRollup's expose:env subcase is a capability error on Kubernetes (ADR-016.1),
	// matching substrate's TestConformancePortableSuiteIntegration; every other case runs.
	for _, tc := range conformance.PortableCases(conformance.SuiteConfig{Backend: comp, Target: intent.TargetKubernetes}) {
		if tc.Name == "StatusRollup" {
			continue
		}
		tc := tc
		t.Run(tc.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tc.Run(t, ctx, comp)
		})
	}

	// After conformance cleanup, zero leftover EgressPolicies, RBAC, or namespace grants remain.
	if fc.EgressPolicyCount() != 0 || len(fc.RBACSnapshot()) != 0 {
		t.Fatalf("expected zero leftover policies/RBAC after conformance cleanup, got policies=%d rbac=%d",
			fc.EgressPolicyCount(), len(fc.RBACSnapshot()))
	}
	finalPolicy, err := fc.GetNamespacePolicy(context.Background())
	if err != nil || len(finalPolicy.Policies) != 0 {
		t.Fatalf("expected default-deny empty namespace policy after conformance cleanup, got (%+v, %v)", finalPolicy, err)
	}

	// Verify v1alpha1 -> intent.Normalize -> Kubernetes CredentialBackend end-to-end integration.
	oc, norm := conformance.CanonicalPortableIntent(t, "k8s-cred-e2e", intent.TargetKubernetes)
	ref := backend.WorkloadRefFromIntent(norm)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentCredentials),
	}
	st, err := credBackend.BindCredentials(context.Background(), norm, opts)
	if err != nil {
		t.Fatalf("BindCredentials(CanonicalPortableIntent): %v", err)
	}
	if !st.Mediated || st.UnsafeEnvActive || st.BoundCount != 2 || st.GatewayBoundCount != 1 {
		t.Fatalf("unexpected CanonicalPortableIntent status: %+v", st)
	}
	binding, _ := credBackend.Binding(ref)
	assertZeroCanaries(t, []string{ghCanary, anthCanary, legacyCanary}, nil, []backend.CredentialStatus{st}, []CompiledBinding{binding}, nil)

	if err := credBackend.UnbindCredentials(context.Background(), ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("UnbindCredentials(CanonicalPortableIntent): %v", err)
	}
	_ = v1alpha1.OpenClawKind
}

func TestInitialBindFailureRollsBackPartialGrantsAndRBAC(t *testing.T) {
	ctx := context.Background()
	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "kc-canary-rollback").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "kc-canary-rollback-gw")
	fc.SetFaults(FakeClientFaults{
		UpsertEgressPolicyErr: errors.New("ateapi unavailable"),
	})

	b, err := New(Config{UnsafeDirectEgressPolicyWrites: true, Client: fc})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	in := buildTestK8sIntent("tenant-a", "rollback-app")
	in.Credentials = in.Credentials[:2]

	if _, err := b.BindCredentials(ctx, in, backend.ApplyOptions{}); err == nil {
		t.Fatal("expected BindCredentials to fail when UpsertEgressPolicy fails")
	}

	// Verify zero lingering namespace-policy grants or RBAC after initial bind failure.
	pol, err := fc.GetNamespacePolicy(ctx)
	if err != nil || len(pol.Policies) != 0 {
		t.Fatalf("expected rollback to clear namespace policy grants, got (%+v, %v)", pol, err)
	}
	if len(fc.RBACSnapshot()) != 0 {
		t.Fatalf("expected rollback to clear RBAC, got %+v", fc.RBACSnapshot())
	}
}
