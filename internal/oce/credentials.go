package oce

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	// ErrCrossNamespaceSecret is returned when a credential binding references a
	// secret outside the trusted OCE namespace (fail closed).
	ErrCrossNamespaceSecret = errors.New("cross-namespace OCE secret reference forbidden")

	// ErrReservedSecretEnv is returned when a raw env binding targets a reserved
	// OCE/platform environment variable name or prefix.
	ErrReservedSecretEnv = errors.New("reserved OCE secret binding destination")

	oceReservedPrefixRegex = regexp.MustCompile(`(?i)^(?:OPENCLAW_|CODEX_|OCC_|KUBERNETES_|KUBECONFIG$|APP_SERVER_|NODE_|LD_|DYLD_|PYTHON|SSL_|TLS_|NPM_|PNPM_|OTEL_|OPENAI_|ANTHROPIC_|OCE_MODEL_API_KEY$)`)
)

// SecretDeliveryMode classifies how an OCE secret binding reaches runtime.
type SecretDeliveryMode string

const (
	SecretDeliveryMediated SecretDeliveryMode = "mediated"
	SecretDeliveryGateway  SecretDeliveryMode = "gateway"
	SecretDeliveryEnv      SecretDeliveryMode = "env"
)

// SecretBinding models an OCE-authorized secret reference translated into
// KubeClaw credential mediation. It never carries plaintext secret values.
type SecretBinding struct {
	Name        string             `json:"name"`
	SourceKind  string             `json:"sourceKind"` // "secret" or "credential_source"
	NamespaceID string             `json:"namespaceId"`
	SecretID    string             `json:"secretId"`
	Delivery    SecretDeliveryMode `json:"delivery"`
	EnvName     string             `json:"envName,omitempty"`
	Hosts       []string           `json:"hosts,omitempty"`
	Header      string             `json:"header,omitempty"`
	Prefix      string             `json:"prefix,omitempty"`
}

// CredentialBridge translates OCE SecretDriver/SecretBindings contracts to
// KubeClaw's CredentialBackend while preserving ADR-009 and ADR-016 invariants.
type CredentialBridge struct {
	creds backend.CredentialBackend
}

// NewCredentialBridge constructs a CredentialBridge backed by creds.
func NewCredentialBridge(creds backend.CredentialBackend) (*CredentialBridge, error) {
	if creds == nil {
		return nil, errors.New("credential backend must not be nil")
	}
	return &CredentialBridge{creds: creds}, nil
}

// ValidateBindings enforces OCE namespace scoping, reserved destination rules,
// and KubeClaw's ADR-016.1 fail-closed ban on raw env secrets in production.
func ValidateBindings(trusted Identity, target intent.RuntimeTarget, bindings []SecretBinding) error {
	if err := trusted.Validate(); err != nil {
		return err
	}
	for _, b := range bindings {
		if strings.TrimSpace(b.SecretID) == "" || strings.TrimSpace(b.NamespaceID) == "" {
			return fmt.Errorf("%w: binding %q missing namespaceId or secretId", ErrInvalidIdentity, b.Name)
		}
		if b.SourceKind != "secret" && b.SourceKind != "credential_source" {
			return fmt.Errorf("%w: binding %q has unsupported sourceKind %q", ErrInvalidIdentity, b.Name, b.SourceKind)
		}
		if b.NamespaceID != trusted.NamespaceID {
			return fmt.Errorf("%w: binding %q references namespace %q, trusted %q", ErrCrossNamespaceSecret, b.Name, b.NamespaceID, trusted.NamespaceID)
		}
		switch b.Delivery {
		case SecretDeliveryMediated:
			if len(b.Hosts) == 0 || strings.TrimSpace(b.Header) == "" {
				return fmt.Errorf("%w: mediated binding %q requires hosts and header", ErrInvalidIdentity, b.Name)
			}
		case SecretDeliveryGateway:
			// Model provider keys stay in ModelGatewayBackend (ADR-010); never exposed to sandbox.
		case SecretDeliveryEnv:
			if target == intent.TargetKubernetes {
				return backend.NewError(
					target,
					backend.ComponentCredentials,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("binding %q requests raw env delivery, which is forbidden on kubernetes (ADR-016.1)", b.Name),
					"use delivery 'mediated' or 'gateway'",
					nil,
				)
			}
			if oceReservedPrefixRegex.MatchString(b.EnvName) {
				return fmt.Errorf("%w: binding %q targets reserved env %q", ErrReservedSecretEnv, b.Name, b.EnvName)
			}
		default:
			return fmt.Errorf("%w: binding %q has unsupported delivery %q", ErrInvalidIdentity, b.Name, b.Delivery)
		}
	}
	return nil
}

// Revoke removes runtime credential bindings for the trusted OCE identity
// without recreating or restarting the underlying workload.
func (cb *CredentialBridge) Revoke(ctx context.Context, trusted Identity, target intent.RuntimeTarget) error {
	if err := trusted.Validate(); err != nil {
		return err
	}
	return cb.creds.UnbindCredentials(ctx, backend.WorkloadRef{
		Namespace: trusted.NamespaceID,
		Name:      trusted.AgentID,
		Target:    target,
	}, backend.DeleteOptions{Force: true})
}
