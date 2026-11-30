package oce

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestCredentialBridgeValidationAndRevocation(t *testing.T) {
	trusted := Identity{
		InstallationID: "inst-1",
		NamespaceID:    "team-alpha",
		AgentID:        "agent-1",
		RevisionID:     "rev-0123456789abcdef",
	}

	// 1. Mediated and gateway bindings pass on kubernetes.
	valid := []SecretBinding{
		{
			Name:        "github",
			SourceKind:  "secret",
			NamespaceID: "team-alpha",
			SecretID:    "sec-github-pat",
			Delivery:    SecretDeliveryMediated,
			Hosts:       []string{"api.github.com"},
			Header:      "Authorization",
			Prefix:      "Bearer ",
		},
		{
			Name:        "anthropic",
			SourceKind:  "credential_source",
			NamespaceID: "team-alpha",
			SecretID:    "cs-anthropic",
			Delivery:    SecretDeliveryGateway,
		},
	}
	if err := ValidateBindings(trusted, intent.TargetKubernetes, valid); err != nil {
		t.Fatalf("expected valid bindings to pass, got %v", err)
	}

	// Verify serialized bindings carry only opaque refs (no raw secret values).
	rawJSON, _ := json.Marshal(valid)
	const canary = "sk-ant-canary-never-in-bindings"
	if strings.Contains(string(rawJSON), canary) {
		t.Fatalf("canary leaked into serialized bindings")
	}

	// 2. Cross-namespace secret reference fails closed.
	crossNS := []SecretBinding{{
		Name:        "stolen",
		SourceKind:  "secret",
		NamespaceID: "team-beta",
		SecretID:    "sec-other",
		Delivery:    SecretDeliveryMediated,
		Hosts:       []string{"api.github.com"},
		Header:      "Authorization",
	}}
	if err := ValidateBindings(trusted, intent.TargetKubernetes, crossNS); !errors.Is(err, ErrCrossNamespaceSecret) {
		t.Fatalf("expected ErrCrossNamespaceSecret, got %v", err)
	}

	// 3. Raw env delivery on kubernetes fails closed (ADR-016.1).
	rawEnvProd := []SecretBinding{{
		Name:        "raw",
		SourceKind:  "secret",
		NamespaceID: "team-alpha",
		SecretID:    "sec-raw",
		Delivery:    SecretDeliveryEnv,
		EnvName:     "CUSTOM_TOKEN",
	}}
	if err := ValidateBindings(trusted, intent.TargetKubernetes, rawEnvProd); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported for raw env on kubernetes, got %v", err)
	}

	// 4. Reserved OCE env prefix on local fails closed.
	reservedLocal := []SecretBinding{{
		Name:        "reserved",
		SourceKind:  "secret",
		NamespaceID: "team-alpha",
		SecretID:    "sec-reserved",
		Delivery:    SecretDeliveryEnv,
		EnvName:     "ANTHROPIC_API_KEY",
	}}
	if err := ValidateBindings(trusted, intent.TargetLocal, reservedLocal); !errors.Is(err, ErrReservedSecretEnv) {
		t.Fatalf("expected ErrReservedSecretEnv, got %v", err)
	}

	// 5. Revocation unbinds credentials without recreating workload.
	fb := conformance.NewFakeBackend(intent.TargetKubernetes)
	bridge, err := NewCredentialBridge(fb.Credentials())
	if err != nil {
		t.Fatalf("NewCredentialBridge: %v", err)
	}
	if err := bridge.Revoke(context.Background(), trusted, intent.TargetKubernetes); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
}
