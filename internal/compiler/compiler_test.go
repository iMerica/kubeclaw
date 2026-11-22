package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func int32Ptr(v int32) *int32 { return &v }
func boolPtr(v bool) *bool   { return &v }

func baseValidIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "agents",
		Generation: 3,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Scale: intent.ScaleIntent{
			MinReady:    1,
			MaxSessions: 25,
			IdleSuspend: false,
		},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
				{Host: "*.slack.com", Port: 443, Protocol: "https"},
				{Host: "registry.npmjs.org", Port: 443, Protocol: "https"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "github",
				Provider:   "default",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com", "uploads.github.com"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "Authorization",
					Prefix:   "Bearer ",
				},
			},
			{
				Name:       "anthropic",
				Provider:   "vault",
				SecretName: "anthropic-key",
				SecretKey:  "api_key",
				Expose:     intent.CredentialExposeGateway,
			},
		},
		Model: intent.ModelIntent{
			Provider:      intent.ModelProviderAnthropic,
			Model:         "claude-sonnet",
			AllowedModels: []string{"claude-sonnet", "claude-haiku"},
			Fallbacks: []intent.ModelFallbackIntent{
				{Provider: intent.ModelProviderOpenAI, Model: "gpt-5"},
				{Provider: intent.ModelProviderGemini, Model: "gemini-2.5-pro"},
			},
			Limits: intent.ModelLimitsIntent{
				RequestsPerMinute: int32Ptr(60),
				TokensPerMinute:   int32Ptr(100000),
			},
			Gateway: intent.ModelGatewayIntent{
				Required:                true,
				UnsafeAllowDirectEgress: false,
			},
			GatewayCredentials: []string{"anthropic"},
		},
		Persistence: intent.PersistenceIntent{
			Enabled:   true,
			Size:      "20Gi",
			SizeBytes: 20 << 30,
			Retention: intent.RetentionRetain,
			Contract: intent.PersistenceContractIntent{
				ZeroSecretsInSnapshots: true,
				CanonicalMountNames:    []string{"workspace", "openclaw-state"},
				WorkspaceOwnerUID:      1000,
				Tiers: []intent.PersistenceTierIntent{
					{Tier: "durable-workspace", Number: 1, Name: "Workspace", MountName: "workspace"},
					{Tier: "durable-app-state", Number: 2, Name: "State", MountName: "openclaw-state", MountPath: "/home/node/.openclaw"},
				},
			},
		},
		Tools: intent.ToolsIntent{
			Shell:   true,
			Browser: true,
			Git:     true,
			BrowserPolicy: &intent.BrowserIsolationIntent{
				SeparateSandbox:            true,
				ReadOnlyRootFilesystem:     true,
				RunAsNonRoot:               true,
				DropAllCapabilities:        true,
				EgressFollowsNetworkPolicy: true,
				BlockedURLSchemes:          []string{"file://", "chrome://"},
				BlockedCIDRs:               []string{"127.0.0.0/8", "169.254.0.0/16"},
			},
		},
	}
}

func TestCompileDeterminismAndPermutations(t *testing.T) {
	comp := NewCompiler(WithTelemetry(backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       "http://otel-collector.monitoring:4318",
		Protocol:       "http/protobuf",
		TracesEnabled:  true,
		MetricsEnabled: true,
		ResourceAttrs: map[string]string{
			"env":     "prod",
			"cluster": "kind-1",
		},
	}))

	inA := baseValidIntent()
	planA1, err := comp.Compile(inA)
	if err != nil {
		t.Fatalf("Compile(inA) failed: %v", err)
	}
	planA2, err := comp.Compile(inA)
	if err != nil {
		t.Fatalf("second Compile(inA) failed: %v", err)
	}

	rawA1, err := json.Marshal(planA1)
	if err != nil {
		t.Fatalf("marshal planA1: %v", err)
	}
	rawA2, err := json.Marshal(planA2)
	if err != nil {
		t.Fatalf("marshal planA2: %v", err)
	}
	if !bytes.Equal(rawA1, rawA2) {
		t.Fatalf("repeated Compile produced different JSON:\n%s\nvs\n%s", rawA1, rawA2)
	}
	if planA1.Digest == "" || !strings.HasPrefix(planA1.Digest, "sha256:") {
		t.Fatalf("expected sha256 digest, got %q", planA1.Digest)
	}

	// Build a semantically identical intent with permuted slices and duplicate rules.
	inB := baseValidIntent()
	inB.Network.Allow = []intent.NetworkAllowRuleIntent{
		{Host: "registry.npmjs.org", Port: 443, Protocol: "HTTPS"},
		{Host: "*.slack.com", Port: 443, Protocol: "https"},
		{Host: "api.github.com", Port: 443, Protocol: "https"},
		{Host: "api.github.com", Port: 443, Protocol: "https"},
	}
	inB.Credentials = []intent.CredentialIntent{inB.Credentials[1], inB.Credentials[0]}
	inB.Credentials[1].Hosts = []string{"uploads.github.com", "api.github.com", "api.github.com"}
	inB.Model.AllowedModels = []string{"claude-haiku", "claude-sonnet", "claude-haiku"}
	inB.Persistence.Contract.CanonicalMountNames = []string{"openclaw-state", "workspace"}
	inB.Persistence.Contract.Tiers = []intent.PersistenceTierIntent{
		inB.Persistence.Contract.Tiers[1],
		inB.Persistence.Contract.Tiers[0],
	}
	inB.Tools.BrowserPolicy.BlockedURLSchemes = []string{"chrome://", "file://"}
	inB.Tools.BrowserPolicy.BlockedCIDRs = []string{"169.254.0.0/16", "127.0.0.0/8"}

	planB, err := comp.Compile(inB)
	if err != nil {
		t.Fatalf("Compile(inB) failed: %v", err)
	}
	rawB, err := json.Marshal(planB)
	if err != nil {
		t.Fatalf("marshal planB: %v", err)
	}
	if !bytes.Equal(rawA1, rawB) {
		t.Fatalf("permuted input produced different plan:\nA: %s\nB: %s", rawA1, rawB)
	}
	if planA1.Digest != planB.Digest {
		t.Fatalf("digest mismatch on permuted inputs: %s != %s", planA1.Digest, planB.Digest)
	}

	// Fallback order is semantic priority; changing fallback order must change Digest.
	inC := baseValidIntent()
	inC.Model.Fallbacks = []intent.ModelFallbackIntent{
		inC.Model.Fallbacks[1],
		inC.Model.Fallbacks[0],
	}
	planC, err := comp.Compile(inC)
	if err != nil {
		t.Fatalf("Compile(inC) failed: %v", err)
	}
	if planC.Digest == planA1.Digest {
		t.Fatalf("expected different digest when fallback priority order changes")
	}

	// Teardown determinism across permutations.
	tdA, err := comp.CompileTeardown(inA)
	if err != nil {
		t.Fatalf("CompileTeardown(inA) failed: %v", err)
	}
	tdB, err := comp.CompileTeardown(inB)
	if err != nil {
		t.Fatalf("CompileTeardown(inB) failed: %v", err)
	}
	if tdA.Digest != tdB.Digest {
		t.Fatalf("teardown digest mismatch: %s != %s", tdA.Digest, tdB.Digest)
	}
}

func TestCanonicalOrderingAndDependencyDAG(t *testing.T) {
	comp := NewCompiler()
	in := baseValidIntent()

	plan, err := comp.Compile(in)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	wantApplyOrder := []OperationKind{
		OperationEnsureStorage,
		OperationApplyNetworkPolicy,
		OperationBindCredentials,
		OperationReconcileModelGateway,
		OperationEnsureRuntime,
		OperationConfigureTelemetry,
	}
	if len(plan.Operations) != len(wantApplyOrder) {
		t.Fatalf("expected %d operations, got %d", len(wantApplyOrder), len(plan.Operations))
	}

	seenIDs := make(map[string]bool, len(plan.Operations))
	for i, op := range plan.Operations {
		if op.Kind != wantApplyOrder[i] {
			t.Errorf("op[%d].Kind = %q, want %q", i, op.Kind, wantApplyOrder[i])
		}
		if op.Order != i+1 {
			t.Errorf("op[%d].Order = %d, want %d", i, op.Order, i+1)
		}
		if !strings.HasPrefix(op.Hash, "sha256:") {
			t.Errorf("op[%d].Hash missing sha256 prefix: %q", i, op.Hash)
		}
		for _, dep := range op.DependsOn {
			if !seenIDs[dep] {
				t.Errorf("op[%d] (%s) depends on %q which has not appeared earlier in plan", i, op.ID, dep)
			}
		}
		seenIDs[op.ID] = true
	}

	if op, ok := plan.OperationByID("ensure-runtime"); !ok || op.Kind != OperationEnsureRuntime {
		t.Fatalf("OperationByID failed: ok=%v op=%+v", ok, op)
	}
	if op, ok := plan.OperationByKind(OperationApplyNetworkPolicy); !ok || op.Component != backend.ComponentNetworkPolicy {
		t.Fatalf("OperationByKind failed: ok=%v op=%+v", ok, op)
	}

	// Verify retain policy omits DeleteStorage.
	tdRetain, err := comp.CompileTeardown(in)
	if err != nil {
		t.Fatalf("CompileTeardown(retain) failed: %v", err)
	}
	wantRetainKinds := []OperationKind{
		OperationDeleteTelemetry,
		OperationDeleteRuntime,
		OperationDeleteModelGateway,
		OperationUnbindCredentials,
		OperationDeleteNetworkPolicy,
	}
	if len(tdRetain.Operations) != len(wantRetainKinds) {
		t.Fatalf("retain teardown expected %d ops, got %d", len(wantRetainKinds), len(tdRetain.Operations))
	}
	for i, op := range tdRetain.Operations {
		if op.Kind != wantRetainKinds[i] {
			t.Errorf("retain td op[%d] = %q, want %q", i, op.Kind, wantRetainKinds[i])
		}
	}
	if _, ok := tdRetain.OperationByKind(OperationDeleteStorage); ok {
		t.Fatalf("DeleteStorage must not be emitted when retention=retain")
	}

	// Verify delete retention policy includes DeleteStorage last.
	inDelete := baseValidIntent()
	inDelete.Persistence.Retention = intent.RetentionDelete
	tdDelete, err := comp.CompileTeardown(inDelete)
	if err != nil {
		t.Fatalf("CompileTeardown(delete) failed: %v", err)
	}
	wantDeleteKinds := append(wantRetainKinds, OperationDeleteStorage)
	if len(tdDelete.Operations) != len(wantDeleteKinds) {
		t.Fatalf("delete teardown expected %d ops, got %d", len(wantDeleteKinds), len(tdDelete.Operations))
	}
	seenTd := make(map[string]bool)
	for i, op := range tdDelete.Operations {
		if op.Kind != wantDeleteKinds[i] {
			t.Errorf("delete td op[%d] = %q, want %q", i, op.Kind, wantDeleteKinds[i])
		}
		for _, dep := range op.DependsOn {
			if !seenTd[dep] {
				t.Errorf("teardown op[%d] (%s) depends on %q before it executes", i, op.ID, dep)
			}
		}
		seenTd[op.ID] = true
	}
}

func TestPlanRequirementsExtraction(t *testing.T) {
	t.Run("portable baseline", func(t *testing.T) {
		comp := NewCompiler()
		plan, err := comp.Compile(baseValidIntent())
		if err != nil {
			t.Fatalf("Compile failed: %v", err)
		}
		req := plan.Requirements
		if !plan.SnapshotSafe {
			t.Errorf("expected SnapshotSafe=true for mediated/gateway credentials")
		}
		if req.IsolationLevel != intent.IsolationSandboxed {
			t.Errorf("IsolationLevel = %q, want sandboxed", req.IsolationLevel)
		}
		if !req.RequiresDefaultDeny {
			t.Errorf("expected RequiresDefaultDeny=true")
		}
		if !req.UsesSingleLabelWildcard || req.UsesMultiLabelWildcard {
			t.Errorf("wildcard flags unexpected: single=%v multi=%v", req.UsesSingleLabelWildcard, req.UsesMultiLabelWildcard)
		}
		if req.UsesExplicitDeny || req.UsesHTTPConstraints || req.UsesCIDRs || req.UsesWebSocketOnHTTP {
			t.Errorf("expected all extension flags false on portable intent")
		}
		if len(req.Protocols) != 1 || req.Protocols[0] != "https" {
			t.Errorf("Protocols = %v, want [https]", req.Protocols)
		}
		if !req.RequiresModelGateway || !req.RequiresRPM || !req.RequiresTPM || !req.RequiresFallbacks {
			t.Errorf("model flags unexpected: %+v", req)
		}
		if req.HasUnsafeEnvCredentials || req.IncompatibleWithMemorySnapshot {
			t.Errorf("expected unsafe env flags false")
		}
		if len(req.ModelProviders) != 3 || req.ModelProviders[0] != intent.ModelProviderAnthropic || req.ModelProviders[1] != intent.ModelProviderGemini || req.ModelProviders[2] != intent.ModelProviderOpenAI {
			t.Errorf("ModelProviders = %v", req.ModelProviders)
		}
		if !req.RequiresPersistence || req.RetentionPolicy != intent.RetentionRetain {
			t.Errorf("persistence requirements unexpected: %+v", req)
		}
		if !req.RequiresShell || !req.RequiresGit || !req.RequiresBrowser {
			t.Errorf("tools requirements unexpected: %+v", req)
		}
		if req.RequiresIdleSuspend || req.MaxSessions != 25 || req.RequiresTelemetry {
			t.Errorf("scale/telemetry unexpected: %+v", req)
		}
	})

	t.Run("extensions and unsafe env credentials", func(t *testing.T) {
		comp := NewCompiler(WithTelemetry(backend.TelemetryConfig{
			Enabled:  true,
			Endpoint: "http://collector:4317",
			Protocol: "grpc",
		}))

		in := baseValidIntent()
		in.Runtime.Target = intent.TargetLocal
		in.Isolation.Level = intent.IsolationStrict
		in.Scale.IdleSuspend = true
		in.Model.Gateway.UnsafeAllowDirectEgress = true
		in.Network.Allow = append(in.Network.Allow,
			intent.NetworkAllowRuleIntent{Host: "**.internal.example", Port: 8443, Protocol: "tls"},
			intent.NetworkAllowRuleIntent{Host: "plain.example.com", Port: 80, Protocol: "http"},
		)
		in.Network.Extensions = &intent.NetworkExtensionsIntent{
			Deny: []intent.NetworkDenyRuleIntent{
				{Host: "evil.example.com", Port: 443, Protocol: "https"},
			},
			HTTPConstraints: []intent.NetworkHTTPConstraintIntent{
				{Host: "api.github.com", Methods: []string{"POST", "GET"}, Paths: []string{"/repos", "/user"}},
			},
			CIDRs:                []string{"192.0.2.0/24", "198.51.100.0/24"},
			AllowWebSocketOnHTTP: true,
		}
		in.Credentials = append(in.Credentials, intent.CredentialIntent{
			Name:                           "legacy",
			Provider:                       "aws",
			SecretName:                     "legacy-secret",
			SecretKey:                      "key",
			Expose:                         intent.CredentialExposeEnv,
			Env:                            "LEGACY_SECRET",
			UnsafeAllowEnv:                 true,
			IncompatibleWithMemorySnapshot: true,
		})

		plan, err := comp.Compile(in)
		if err != nil {
			t.Fatalf("Compile failed: %v", err)
		}
		if plan.SnapshotSafe {
			t.Errorf("expected SnapshotSafe=false when expose=env is present")
		}
		req := plan.Requirements
		if !req.UsesMultiLabelWildcard || !req.UsesExplicitDeny || !req.UsesHTTPConstraints || !req.UsesCIDRs || !req.UsesWebSocketOnHTTP {
			t.Errorf("expected all extension flags true: %+v", req)
		}
		if !req.HasUnsafeEnvCredentials || !req.IncompatibleWithMemorySnapshot {
			t.Errorf("expected unsafe env flags true: %+v", req)
		}
		if !req.AllowsDirectModelEgress || !req.RequiresIdleSuspend || !req.RequiresTelemetry {
			t.Errorf("expected direct egress / idle suspend / telemetry true: %+v", req)
		}
		if want := []string{"http", "https", "tls"}; !slicesEqual(req.Protocols, want) {
			t.Errorf("Protocols = %v, want %v", req.Protocols, want)
		}
		if want := []string{"aws", "default", "vault"}; !slicesEqual(req.CredentialProviders, want) {
			t.Errorf("CredentialProviders = %v, want %v", req.CredentialProviders, want)
		}
		telOp, ok := plan.OperationByKind(OperationConfigureTelemetry)
		if !ok || telOp.Spec.Telemetry == nil || telOp.Spec.Telemetry.Config.ServiceName != "personal" {
			t.Fatalf("expected default ServiceName='personal' on telemetry op, got %+v", telOp)
		}
	})
}

func TestCompileValidationRejections(t *testing.T) {
	comp := NewCompiler()

	tests := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
	}{
		{
			name:   "nil intent",
			mutate: nil,
		},
		{
			name:   "empty name",
			mutate: func(in *intent.OpenClawIntent) { in.Name = "  " },
		},
		{
			name:   "invalid target",
			mutate: func(in *intent.OpenClawIntent) { in.Runtime.Target = "nomad" },
		},
		{
			name:   "invalid isolation",
			mutate: func(in *intent.OpenClawIntent) { in.Isolation.Level = "unconfined" },
		},
		{
			name:   "negative minReady",
			mutate: func(in *intent.OpenClawIntent) { in.Scale.MinReady = -1 },
		},
		{
			name:   "negative maxSessions",
			mutate: func(in *intent.OpenClawIntent) { in.Scale.MaxSessions = -5 },
		},
		{
			name:   "default allow rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Default = "allow" },
		},
		{
			name:   "bare wildcard rejected (C-01)",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Allow[0].Host = "*" },
		},
		{
			name:   "invalid port rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Allow[0].Port = 70000 },
		},
		{
			name:   "empty protocol rejected",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Allow[0].Protocol = "" },
		},
		{
			name: "expose env without unsafe opt-in rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[0].Expose = intent.CredentialExposeEnv
				in.Credentials[0].UnsafeAllowEnv = false
			},
		},
		{
			name:   "missing credential secretName",
			mutate: func(in *intent.OpenClawIntent) { in.Credentials[0].SecretName = "" },
		},
		{
			name:   "empty model provider",
			mutate: func(in *intent.OpenClawIntent) { in.Model.Provider = "" },
		},
		{
			name:   "empty model name",
			mutate: func(in *intent.OpenClawIntent) { in.Model.Model = "" },
		},
		{
			name:   "invalid persistence retention",
			mutate: func(in *intent.OpenClawIntent) { in.Persistence.Retention = "archive" },
		},
		{
			name: "browser allowNoSandbox rejected",
			mutate: func(in *intent.OpenClawIntent) {
				in.Tools.BrowserPolicy.AllowNoSandbox = true
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var in *intent.OpenClawIntent
			if tc.mutate != nil {
				in = baseValidIntent()
				tc.mutate(in)
			}
			if _, err := comp.Compile(in); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("Compile(%s) expected intent.ErrValidation, got %v", tc.name, err)
			}
			if _, err := comp.CompileTeardown(in); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("CompileTeardown(%s) expected intent.ErrValidation, got %v", tc.name, err)
			}
		})
	}
}

func TestCompileFromNormalizedOpenClaw(t *testing.T) {
	oc := &v1alpha1.OpenClaw{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "demo",
			Namespace:  "default",
			Generation: 1,
		},
		Spec: v1alpha1.OpenClawSpec{
			Runtime: v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetLocal},
			Model: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet",
			},
			Network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow: []v1alpha1.NetworkAllowRule{
					{Host: "api.github.com"},
				},
			},
			Credentials: map[string]v1alpha1.CredentialSpec{
				"anthropic": {
					Source: v1alpha1.CredentialSource{
						SecretRef: &v1alpha1.SecretKeyRef{Name: "anthropic-key", Key: "api-key"},
					},
					Expose: v1alpha1.CredentialExposeGateway,
				},
			},
		},
	}

	normalized, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("intent.Normalize failed: %v", err)
	}

	comp := NewCompiler()
	plan, err := comp.Compile(normalized)
	if err != nil {
		t.Fatalf("Compile(normalized) failed: %v", err)
	}
	if plan.Target != intent.TargetLocal || plan.Ref.Key() != "default/demo" {
		t.Fatalf("unexpected plan ref/target: %+v", plan.Ref)
	}
	if !plan.SnapshotSafe {
		t.Fatalf("expected SnapshotSafe=true")
	}

	// Mutate input slice after compilation; compiled plan must remain unchanged.
	beforeDigest := plan.Digest
	normalized.Network.Allow[0].Host = "mutated.example.com"
	netOp, _ := plan.OperationByKind(OperationApplyNetworkPolicy)
	if netOp.Spec.NetworkPolicy.Allow[0].Host != "api.github.com" {
		t.Fatalf("compiled plan was mutated by caller slice mutation")
	}
	if h, err := hashPlan(plan); err != nil || h != beforeDigest {
		t.Fatalf("plan digest changed after caller mutation: %v vs %s", h, beforeDigest)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
