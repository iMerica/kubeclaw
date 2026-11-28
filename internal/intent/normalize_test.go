package intent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/model"
	policyschema "github.com/iMerica/kubeclaw/internal/policy/schema"
)

func int32Ptr(v int32) *int32 { return &v }
func boolPtr(v bool) *bool    { return &v }

func minimalOpenClaw() *v1alpha1.OpenClaw {
	return &v1alpha1.OpenClaw{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "personal",
			Namespace:  "default",
			Generation: 3,
		},
		Spec: v1alpha1.OpenClawSpec{
			Model: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet-4",
			},
		},
	}
}

func TestNormalizeMinimalSpecDefaultsAndExplicitFlags(t *testing.T) {
	oc := minimalOpenClaw()
	got, err := Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize minimal spec failed: %v", err)
	}

	if got.Name != "personal" || got.Namespace != "default" || got.Generation != 3 {
		t.Fatalf("unexpected identity metadata: %+v", got)
	}
	if got.Runtime.Target != TargetLocal {
		t.Fatalf("expected default target %q, got %q", TargetLocal, got.Runtime.Target)
	}
	if got.Isolation.Level != IsolationSandboxed {
		t.Fatalf("expected default isolation %q, got %q", IsolationSandboxed, got.Isolation.Level)
	}
	if got.Scale.MinReady != 0 || got.Scale.MaxSessions != 0 || got.Scale.IdleSuspend {
		t.Fatalf("unexpected default scale: %+v", got.Scale)
	}
	if got.Network.Default != "deny" || len(got.Network.Allow) != 0 || got.Network.Extensions != nil {
		t.Fatalf("unexpected default network: %+v", got.Network)
	}
	if !got.Persistence.Enabled || got.Persistence.Size != "20Gi" || got.Persistence.SizeBytes != 20*1024*1024*1024 || got.Persistence.Retention != RetentionRetain {
		t.Fatalf("unexpected default persistence: %+v", got.Persistence)
	}
	if len(got.Persistence.Contract.Tiers) != 4 || !got.Persistence.Contract.ZeroSecretsInSnapshots {
		t.Fatalf("unexpected persistence contract: %+v", got.Persistence.Contract)
	}
	if !got.Tools.Shell || !got.Tools.Browser || !got.Tools.Git || got.Tools.BrowserPolicy == nil {
		t.Fatalf("unexpected default tools: %+v", got.Tools)
	}
	if !got.Model.Gateway.Required || got.Model.Gateway.UnsafeAllowDirectEgress {
		t.Fatalf("unexpected default model gateway policy: %+v", got.Model.Gateway)
	}
	if got.HasUnsafeEnvCredentials() {
		t.Fatal("expected HasUnsafeEnvCredentials=false for minimal spec")
	}

	e := got.Explicit
	if e.TargetExplicit ||
		e.IsolationExplicit ||
		e.ScaleMinReadyExplicit ||
		e.ScaleMaxSessionsExplicit ||
		e.IdleSuspendExplicit ||
		e.NetworkDefaultExplicit ||
		e.PersistenceEnabledExplicit ||
		e.PersistenceSizeExplicit ||
		e.PersistenceRetentionExplicit ||
		e.ToolsShellExplicit ||
		e.ToolsBrowserExplicit ||
		e.ToolsGitExplicit ||
		e.ModelGatewayRequiredExplicit ||
		e.ModelLimitsRPMExplicit ||
		e.ModelLimitsTPMExplicit {
		t.Fatalf("expected all ExplicitFields to be false on minimal spec, got %+v", e)
	}
	if OriginOf(e.TargetExplicit) != OriginDefaulted {
		t.Fatalf("expected OriginDefaulted for TargetExplicit")
	}
}

func TestNormalizeExplicitFlagsMatchRequestedDefaults(t *testing.T) {
	oc := minimalOpenClaw()
	oc.Spec.Runtime.Target = v1alpha1.RuntimeTargetLocal
	oc.Spec.Isolation.Level = v1alpha1.IsolationLevelSandboxed
	oc.Spec.Scale = v1alpha1.ScaleSpec{
		MinReady:    int32Ptr(0),
		MaxSessions: int32Ptr(10),
		IdleSuspend: boolPtr(false),
	}
	oc.Spec.Network.Default = "deny"
	oc.Spec.Persistence = v1alpha1.PersistenceSpec{
		Enabled:   boolPtr(true),
		Size:      "20Gi",
		Retention: v1alpha1.RetentionPolicyRetain,
	}
	oc.Spec.Tools = v1alpha1.ToolsSpec{
		Shell:   boolPtr(true),
		Browser: boolPtr(true),
		Git:     boolPtr(true),
	}
	oc.Spec.Model.Gateway = &v1alpha1.ModelGatewayPolicy{Required: boolPtr(true)}
	oc.Spec.Model.Limits = &v1alpha1.ModelLimits{
		RequestsPerMinute: int32Ptr(60),
		TokensPerMinute:   int32Ptr(100000),
	}

	got, err := Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	e := got.Explicit
	if !e.TargetExplicit ||
		!e.IsolationExplicit ||
		!e.ScaleMinReadyExplicit ||
		!e.ScaleMaxSessionsExplicit ||
		!e.IdleSuspendExplicit ||
		!e.NetworkDefaultExplicit ||
		!e.PersistenceEnabledExplicit ||
		!e.PersistenceSizeExplicit ||
		!e.PersistenceRetentionExplicit ||
		!e.ToolsShellExplicit ||
		!e.ToolsBrowserExplicit ||
		!e.ToolsGitExplicit ||
		!e.ModelGatewayRequiredExplicit ||
		!e.ModelLimitsRPMExplicit ||
		!e.ModelLimitsTPMExplicit {
		t.Fatalf("expected all ExplicitFields to be true when explicitly set, got %+v", e)
	}
	if OriginOf(e.TargetExplicit) != OriginExplicit {
		t.Fatalf("expected OriginExplicit for TargetExplicit")
	}
}

func TestNormalizeFullLocalAndKubernetesSpecs(t *testing.T) {
	t.Run("full local spec with extensions and credentials", func(t *testing.T) {
		oc := &v1alpha1.OpenClaw{
			ObjectMeta: metav1.ObjectMeta{Name: "dev-agent", Namespace: "dev", Generation: 1},
			Spec: v1alpha1.OpenClawSpec{
				Runtime:   v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetLocal},
				Isolation: v1alpha1.IsolationSpec{Level: v1alpha1.IsolationLevelSandboxed},
				Scale: v1alpha1.ScaleSpec{
					MinReady:    int32Ptr(0),
					MaxSessions: int32Ptr(5),
					IdleSuspend: boolPtr(true),
				},
				Model: v1alpha1.ModelSpec{
					Provider:      v1alpha1.ModelProviderAnthropic,
					Model:         "claude-sonnet-4",
					AllowedModels: []string{"claude-sonnet-4", "claude-haiku-3-5"},
					Fallbacks: []v1alpha1.ModelFallback{
						{Provider: v1alpha1.ModelProviderOpenAI, Model: "gpt-4o"},
					},
					Limits: &v1alpha1.ModelLimits{
						RequestsPerMinute: int32Ptr(30),
						TokensPerMinute:   int32Ptr(50000),
					},
				},
				Persistence: v1alpha1.PersistenceSpec{
					Enabled:   boolPtr(true),
					Size:      "40Gi",
					Retention: v1alpha1.RetentionPolicyRetain,
				},
				Network: v1alpha1.NetworkSpec{
					Default: "deny",
					Allow: []v1alpha1.NetworkAllowRule{
						{Host: "api.github.com"},
						{Host: "*.slack.com", Port: int32Ptr(8443), Protocol: "https"},
						{Host: "wss.example.com", Port: int32Ptr(443), Protocol: "tls"},
					},
					Extensions: &v1alpha1.NetworkExtensions{
						Deny: []v1alpha1.NetworkDenyRule{
							{Host: "admin.slack.com"},
						},
						HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{
							{Host: "api.github.com", Methods: []string{"GET", "POST"}, Paths: []string{"/repos"}},
						},
						CIDRs:                []string{"10.20.0.0/16"},
						AllowWebSocketOnHTTP: true,
					},
				},
				Credentials: map[string]v1alpha1.CredentialSpec{
					"github": {
						Source: v1alpha1.CredentialSource{
							SecretRef: &v1alpha1.SecretKeyRef{Name: "github-token", Key: "token"},
						},
						Env:   "GITHUB_TOKEN",
						Hosts: []string{"api.github.com"},
						Inject: &v1alpha1.CredentialInjection{
							Header: "Authorization",
							Prefix: "Bearer ",
						},
					},
					"anthropic": {
						Source: v1alpha1.CredentialSource{
							Provider:  "vault",
							SecretRef: &v1alpha1.SecretKeyRef{Name: "anthropic-api-key", Key: "api-key"},
						},
						Expose: v1alpha1.CredentialExposeGateway,
					},
				},
				Tools: v1alpha1.ToolsSpec{
					Shell:   boolPtr(true),
					Browser: boolPtr(false),
					Git:     boolPtr(true),
				},
			},
		}

		got, err := Normalize(oc)
		if err != nil {
			t.Fatalf("Normalize full local failed: %v", err)
		}
		if got.Runtime.Target != TargetLocal {
			t.Fatalf("expected TargetLocal, got %q", got.Runtime.Target)
		}
		if len(got.Network.Allow) != 3 {
			t.Fatalf("expected 3 allow rules, got %d", len(got.Network.Allow))
		}
		if got.Network.Allow[0].Port != 443 || got.Network.Allow[0].Protocol != "https" || got.Network.Allow[0].PortExplicit || got.Network.Allow[0].ProtocolExplicit {
			t.Fatalf("unexpected defaulted allow[0]: %+v", got.Network.Allow[0])
		}
		if got.Network.Allow[1].Port != 8443 || !got.Network.Allow[1].PortExplicit || !got.Network.Allow[1].ProtocolExplicit {
			t.Fatalf("unexpected explicit allow[1]: %+v", got.Network.Allow[1])
		}
		if got.Network.Extensions == nil || !got.Network.Extensions.AllowWebSocketOnHTTP || len(got.Network.Extensions.Deny) != 1 || len(got.Network.Extensions.HTTPConstraints) != 1 {
			t.Fatalf("unexpected normalized extensions: %+v", got.Network.Extensions)
		}
		if len(got.Credentials) != 2 {
			t.Fatalf("expected 2 credentials, got %d", len(got.Credentials))
		}
		// Credentials are sorted deterministically by name: anthropic, github.
		if got.Credentials[0].Name != "anthropic" || !got.Credentials[0].ProviderExplicit || !got.Credentials[0].ExposeExplicit {
			t.Fatalf("unexpected credential[0]: %+v", got.Credentials[0])
		}
		if got.Credentials[1].Name != "github" || got.Credentials[1].Expose != CredentialExposeMediated || got.Credentials[1].ProviderExplicit || got.Credentials[1].ExposeExplicit || got.Credentials[1].InjectLocationExplicit {
			t.Fatalf("unexpected credential[1]: %+v", got.Credentials[1])
		}
		if got.Tools.Browser || got.Tools.BrowserPolicy != nil {
			t.Fatalf("expected browser disabled with nil policy, got %+v", got.Tools)
		}
		if len(got.Model.GatewayCredentials) != 1 || got.Model.GatewayCredentials[0] != "anthropic" {
			t.Fatalf("unexpected gateway credentials: %v", got.Model.GatewayCredentials)
		}
	})

	t.Run("full kubernetes strict spec", func(t *testing.T) {
		oc := &v1alpha1.OpenClaw{
			ObjectMeta: metav1.ObjectMeta{Name: "prod-agent", Namespace: "prod", Generation: 7},
			Spec: v1alpha1.OpenClawSpec{
				Runtime:   v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetKubernetes},
				Isolation: v1alpha1.IsolationSpec{Level: v1alpha1.IsolationLevelStrict},
				Scale: v1alpha1.ScaleSpec{
					MinReady:    int32Ptr(1),
					MaxSessions: int32Ptr(100),
					IdleSuspend: boolPtr(false),
				},
				Model: v1alpha1.ModelSpec{
					Provider: v1alpha1.ModelProviderAnthropic,
					Model:    "claude-sonnet-4",
				},
				Persistence: v1alpha1.PersistenceSpec{
					Enabled:   boolPtr(true),
					Size:      "100Gi",
					Retention: v1alpha1.RetentionPolicyDelete,
				},
				Network: v1alpha1.NetworkSpec{
					Default: "deny",
					Allow: []v1alpha1.NetworkAllowRule{
						{Host: "api.github.com", Protocol: "https"},
						{Host: "*.slack.com", Protocol: "https"},
					},
				},
				Credentials: map[string]v1alpha1.CredentialSpec{
					"github": {
						Source: v1alpha1.CredentialSource{
							SecretRef: &v1alpha1.SecretKeyRef{Name: "github-token", Key: "token"},
						},
						Expose: v1alpha1.CredentialExposeMediated,
						Env:    "GITHUB_TOKEN",
						Hosts:  []string{"api.github.com"},
						Inject: &v1alpha1.CredentialInjection{
							Location: "header",
							Header:   "Authorization",
							Prefix:   "Bearer ",
						},
					},
					"anthropic": {
						Source: v1alpha1.CredentialSource{
							SecretRef: &v1alpha1.SecretKeyRef{Name: "anthropic-api-key", Key: "key"},
						},
						Expose: v1alpha1.CredentialExposeGateway,
					},
				},
				Tools: v1alpha1.ToolsSpec{
					Shell:   boolPtr(true),
					Browser: boolPtr(true),
					Git:     boolPtr(true),
				},
			},
		}

		got, err := Normalize(oc)
		if err != nil {
			t.Fatalf("Normalize full kubernetes failed: %v", err)
		}
		if got.Runtime.Target != TargetKubernetes {
			t.Fatalf("expected TargetKubernetes, got %q", got.Runtime.Target)
		}
		if got.Isolation.Level != IsolationStrict {
			t.Fatalf("expected IsolationStrict, got %q", got.Isolation.Level)
		}
		if got.Persistence.Retention != RetentionDelete || got.Persistence.Size != "100Gi" {
			t.Fatalf("unexpected persistence: %+v", got.Persistence)
		}
		if got.Network.Extensions != nil {
			t.Fatalf("expected nil Extensions on kubernetes, got %+v", got.Network.Extensions)
		}
		if got.Tools.BrowserPolicy == nil || !got.Tools.BrowserPolicy.SeparateSandbox {
			t.Fatalf("expected mandatory BrowserPolicy on kubernetes, got %+v", got.Tools.BrowserPolicy)
		}
	})
}

func TestNormalizeFailClosedErrorPropagation(t *testing.T) {
	t.Run("nil OpenClaw returns ErrValidation", func(t *testing.T) {
		_, err := Normalize(nil)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("C-01 bare wildcard host rejected as ErrValidation", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: "*"}}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, policyschema.ErrValidation) {
			t.Fatalf("expected ErrValidation & policyschema.ErrValidation, got %v", err)
		}
		var schemaValErr *policyschema.ValidationError
		if !errors.As(err, &schemaValErr) {
			t.Fatalf("expected *policyschema.ValidationError via errors.As, got %v", err)
		}
	})

	t.Run("C-01 invalid HTTP header rejected as ErrValidation", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: "api.github.com"}}
		oc.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
			"github": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "tok"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "GITHUB_TOKEN",
				Hosts:  []string{"api.github.com"},
				Inject: &v1alpha1.CredentialInjection{Header: "Bad Header\r\n"},
			},
		}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, credential.ErrValidation) {
			t.Fatalf("expected ErrValidation & credential.ErrValidation, got %v", err)
		}
		var credValErr *credential.ValidationError
		if !errors.As(err, &credValErr) {
			t.Fatalf("expected *credential.ValidationError via errors.As, got %v", err)
		}
	})

	t.Run("C-02 direct model provider bypass rejected", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: "api.anthropic.com"}}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, model.ErrDirectEgressBypass) {
			t.Fatalf("expected ErrValidation & model.ErrDirectEgressBypass, got %v", err)
		}
		var bypassErr *model.DirectEgressBypassError
		if !errors.As(err, &bypassErr) {
			t.Fatalf("expected *model.DirectEgressBypassError via errors.As, got %v", err)
		}
	})

	t.Run("W1-P10 C-02 unsafeAllowDirectEgress under strict isolation rejected", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Isolation.Level = v1alpha1.IsolationLevelStrict
		oc.Spec.Model.Gateway = &v1alpha1.ModelGatewayPolicy{
			UnsafeAllowDirectEgress: true,
		}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, model.ErrValidation) {
			t.Fatalf("expected ErrValidation & model.ErrValidation, got %v", err)
		}
		var valErr *ValidationError
		if !errors.As(err, &valErr) {
			t.Fatalf("expected *ValidationError via errors.As, got %v", err)
		}
		if valErr.Field != "model.gateway.unsafeAllowDirectEgress" {
			t.Fatalf("expected field model.gateway.unsafeAllowDirectEgress, got %q", valErr.Field)
		}
	})

	t.Run("C-03 expose env without unsafeAllowEnv opt-in rejected", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
			"legacy": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeEnv,
				Env:    "LEGACY_SECRET",
			},
		}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, credential.ErrValidation) {
			t.Fatalf("expected ErrValidation & credential.ErrValidation, got %v", err)
		}
	})

	t.Run("C-03 expose env under strict isolation rejected", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Isolation.Level = v1alpha1.IsolationLevelStrict
		oc.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
			"legacy": {
				Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose:         v1alpha1.CredentialExposeEnv,
				Env:            "LEGACY_SECRET",
				UnsafeAllowEnv: true,
			},
		}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) || !errors.Is(err, credential.ErrValidation) {
			t.Fatalf("expected ErrValidation & credential.ErrValidation, got %v", err)
		}
	})

	t.Run("C-03 expose env with explicit opt-in under sandboxed marks snapshot incompatibility", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
			"legacy": {
				Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose:         v1alpha1.CredentialExposeEnv,
				Env:            "LEGACY_SECRET",
				UnsafeAllowEnv: true,
			},
		}
		got, err := Normalize(oc)
		if err != nil {
			t.Fatalf("expected explicit opt-in under sandboxed to normalize, got %v", err)
		}
		if !got.HasUnsafeEnvCredentials() || !got.Credentials[0].IncompatibleWithMemorySnapshot {
			t.Fatalf("expected unsafe env & snapshot incompatibility markers, got %+v", got.Credentials[0])
		}
	})

	t.Run("Extensions on kubernetes rejected with ErrCapability", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Runtime.Target = v1alpha1.RuntimeTargetKubernetes
		oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{
			Deny: []v1alpha1.NetworkDenyRule{{Host: "evil.example.com"}},
		}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrCapability) || !errors.Is(err, policyschema.ErrCapability) {
			t.Fatalf("expected ErrCapability & policyschema.ErrCapability, got %v", err)
		}
		var capErr *CapabilityError
		var schemaCapErr *policyschema.CapabilityError
		if !errors.As(err, &capErr) || !errors.As(err, &schemaCapErr) {
			t.Fatalf("expected *CapabilityError and *policyschema.CapabilityError via errors.As, got %v", err)
		}
		if capErr.Target != TargetKubernetes {
			t.Fatalf("expected TargetKubernetes, got %q", capErr.Target)
		}
	})

	t.Run("runtime and credential capability errors preserve ErrCapability and errors.As", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Runtime.Target = v1alpha1.RuntimeTarget("unsupported")
		_, err := Normalize(oc)
		if !errors.Is(err, ErrCapability) {
			t.Fatalf("expected ErrCapability for unsupported target, got %v", err)
		}
		var v1CapErr *v1alpha1.CapabilityError
		if !errors.As(err, &v1CapErr) {
			t.Fatalf("expected *v1alpha1.CapabilityError via errors.As, got %v", err)
		}

		oc2 := minimalOpenClaw()
		oc2.Spec.Network.Allow = []v1alpha1.NetworkAllowRule{{Host: "api.github.com"}}
		oc2.Spec.Credentials = map[string]v1alpha1.CredentialSpec{
			"github": {
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "tok"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "GITHUB_TOKEN",
				Hosts:  []string{"api.github.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "query", Header: "Authorization"},
			},
		}
		_, err = Normalize(oc2)
		if !errors.Is(err, ErrCapability) || !errors.Is(err, credential.ErrCapability) {
			t.Fatalf("expected ErrCapability & credential.ErrCapability, got %v", err)
		}
	})

	t.Run("invalid scale bounds surface ErrValidation", func(t *testing.T) {
		oc := minimalOpenClaw()
		oc.Spec.Scale = v1alpha1.ScaleSpec{MinReady: int32Ptr(5), MaxSessions: int32Ptr(2)}
		_, err := Normalize(oc)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for invalid scale, got %v", err)
		}
		var v1CapErr *v1alpha1.CapabilityError
		if !errors.As(err, &v1CapErr) {
			t.Fatalf("expected *v1alpha1.CapabilityError via errors.As, got %v", err)
		}
	})
}

func TestNormalizeImmutabilityAndDecoupling(t *testing.T) {
	port := int32(443)
	rpm := int32(50)
	minReady := int32(0)
	enabled := true

	oc := &v1alpha1.OpenClaw{
		ObjectMeta: metav1.ObjectMeta{Name: "orig", Namespace: "ns1", Generation: 1},
		Spec: v1alpha1.OpenClawSpec{
			Runtime:   v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTargetLocal},
			Isolation: v1alpha1.IsolationSpec{Level: v1alpha1.IsolationLevelSandboxed},
			Scale:     v1alpha1.ScaleSpec{MinReady: &minReady},
			Model: v1alpha1.ModelSpec{
				Provider:      v1alpha1.ModelProviderAnthropic,
				Model:         "claude-sonnet-4",
				AllowedModels: []string{"claude-sonnet-4"},
				Limits:        &v1alpha1.ModelLimits{RequestsPerMinute: &rpm},
			},
			Persistence: v1alpha1.PersistenceSpec{Enabled: &enabled, Size: "20Gi"},
			Network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow:   []v1alpha1.NetworkAllowRule{{Host: "api.github.com", Port: &port, Protocol: "https"}},
				Extensions: &v1alpha1.NetworkExtensions{
					Deny:            []v1alpha1.NetworkDenyRule{{Host: "bad.example.com"}},
					HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/user"}}},
					CIDRs:           []string{"10.0.0.0/8"},
				},
			},
			Credentials: map[string]v1alpha1.CredentialSpec{
				"github": {
					Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh", Key: "tok"}},
					Expose: v1alpha1.CredentialExposeMediated,
					Env:    "GITHUB_TOKEN",
					Hosts:  []string{"api.github.com"},
					Inject: &v1alpha1.CredentialInjection{Header: "Authorization", Prefix: "Bearer "},
				},
			},
			Tools: v1alpha1.ToolsSpec{Browser: &enabled},
		},
	}

	got, err := Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	// Mutate every slice, pointer, and map in the original CRD after Normalize.
	oc.Name = "mutated"
	oc.Spec.Network.Allow[0].Host = "mutated.example.com"
	*oc.Spec.Network.Allow[0].Port = 8443
	oc.Spec.Network.Extensions.Deny[0].Host = "other.example.com"
	oc.Spec.Network.Extensions.HTTPConstraints[0].Methods[0] = "DELETE"
	oc.Spec.Network.Extensions.HTTPConstraints[0].Paths[0] = "/admin"
	oc.Spec.Network.Extensions.CIDRs[0] = "192.168.0.0/16"
	oc.Spec.Credentials["github"].Hosts[0] = "evil.example.com"
	oc.Spec.Credentials["github"] = v1alpha1.CredentialSpec{}
	oc.Spec.Model.AllowedModels[0] = "gpt-4o"
	*oc.Spec.Model.Limits.RequestsPerMinute = 9999
	*oc.Spec.Scale.MinReady = 99
	*oc.Spec.Persistence.Enabled = false
	*oc.Spec.Tools.Browser = false

	if got.Name != "orig" {
		t.Fatalf("intent Name mutated: %s", got.Name)
	}
	if got.Network.Allow[0].Host != "api.github.com" || got.Network.Allow[0].Port != 443 {
		t.Fatalf("intent Network.Allow mutated: %+v", got.Network.Allow[0])
	}
	if got.Network.Extensions.Deny[0].Host != "bad.example.com" ||
		got.Network.Extensions.HTTPConstraints[0].Methods[0] != "GET" ||
		got.Network.Extensions.HTTPConstraints[0].Paths[0] != "/user" ||
		got.Network.Extensions.CIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("intent Network.Extensions mutated: %+v", got.Network.Extensions)
	}
	if got.Credentials[0].Hosts[0] != "api.github.com" || got.Credentials[0].Name != "github" {
		t.Fatalf("intent Credentials mutated: %+v", got.Credentials[0])
	}
	if got.Model.AllowedModels[0] != "claude-sonnet-4" || *got.Model.Limits.RequestsPerMinute != 50 {
		t.Fatalf("intent Model mutated: %+v", got.Model)
	}
	if got.Scale.MinReady != 0 || !got.Persistence.Enabled || !got.Tools.Browser {
		t.Fatalf("intent scalar fields mutated: scale=%+v persist=%+v tools=%+v", got.Scale, got.Persistence, got.Tools)
	}
}

func TestIntentModelZeroBackendAndCRDLeaks(t *testing.T) {
	nonTestFiles := []string{"errors.go", "types.go", "normalize.go"}
	forbiddenBackend := []string{
		"actor",
		"workerpool",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"agentgateway",
		"sbx",
		"gvisor",
		"runsc",
		"kagent",
		"litellm",
		"blocky",
		"durabledir",
	}

	for _, name := range nonTestFiles {
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lower := strings.ToLower(string(raw))
		for _, term := range forbiddenBackend {
			if strings.Contains(lower, term) {
				t.Errorf("%s contains forbidden backend term %q", name, term)
			}
		}
	}

	// Verify pure data-model files do not import Kubernetes or CRD packages.
	for _, name := range []string{"errors.go", "types.go"} {
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)
		if strings.Contains(text, "api/v1alpha1") || strings.Contains(text, "k8s.io/") {
			t.Errorf("%s must stay decoupled from Kubernetes/CRD packages", name)
		}
	}
}
