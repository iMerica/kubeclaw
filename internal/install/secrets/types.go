package secrets

import (
	"errors"
	"io"
)

// SourceKind identifies how secret material is obtained during bootstrap.
// Plaintext CLI arguments and key files are intentionally unsupported.
type SourceKind string

const (
	// SourceEnv reads secret material from a named environment variable.
	SourceEnv SourceKind = "env"
	// SourceStdin reads secret material from an io.Reader (e.g. piped stdin or tty prompt).
	SourceStdin SourceKind = "stdin"
	// SourceGenerated generates cryptographically random bytes via crypto/rand.
	SourceGenerated SourceKind = "generated"
	// SourceExisting verifies an already-provisioned Kubernetes Secret/key exists.
	SourceExisting SourceKind = "existing"
)

var (
	// ErrInvalidSecretInput is returned when a secret input specification or value is invalid.
	ErrInvalidSecretInput = errors.New("invalid secret input")
	// ErrInsecureDefault is returned when a known insecure placeholder (e.g. changeme) is supplied.
	ErrInsecureDefault = errors.New("insecure default secret rejected")
	// ErrSecretNotFound is returned when SourceExisting cannot find the Secret or key.
	ErrSecretNotFound = errors.New("existing secret or key not found")
)

// SecretInput describes a single secret to bootstrap into Kubernetes.
// Secret values are never accepted as struct literals or CLI flags.
type SecretInput struct {
	// RefName is the logical credential name in KubeClaw config (e.g. "anthropic").
	RefName string
	// Namespace is the target Kubernetes namespace for the Secret.
	Namespace string
	// SecretName is the Kubernetes Secret object name.
	SecretName string
	// Key is the data key inside the Kubernetes Secret.
	Key string
	// Source selects how secret material is obtained (env, stdin, generated, existing).
	Source SourceKind
	// EnvVar is required when Source == SourceEnv.
	EnvVar string
	// Reader is required when Source == SourceStdin.
	Reader io.Reader
	// ByteLength is the random byte length for SourceGenerated (defaults to 32).
	ByteLength int
}

// SecretRef is the non-secret reference persisted in KubeClaw configuration.
// It intentionally contains zero secret material.
type SecretRef struct {
	RefName    string     `json:"refName"`
	Namespace  string     `json:"namespace"`
	SecretName string     `json:"secretName"`
	Key        string     `json:"key"`
	Source     SourceKind `json:"source"`
}

// BootstrapResult contains only non-secret references for KubeClaw config.
type BootstrapResult struct {
	Refs []SecretRef `json:"refs"`
}
