package oce

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	LabelInstallationID = "oce.openclaw.org/installation-id"
	LabelNamespaceID    = "oce.openclaw.org/namespace-id"
	LabelAgentID        = "oce.openclaw.org/agent-id"
	LabelRevisionID     = "oce.openclaw.org/revision-id"
)

var (
	// ErrInvalidIdentity is returned when an OCE identity coordinate is missing or malformed.
	ErrInvalidIdentity = errors.New("invalid OCE identity")

	// ErrSpoofedIdentity is returned when a runtime workload claims an OCE tenant
	// or revision identity that does not match the control-plane trusted identity.
	ErrSpoofedIdentity = errors.New("spoofed or untrusted OCE identity")

	idTokenRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

// Identity represents the immutable, control-plane-issued OCE identity tuple
// propagated to KubeClaw runtime policy, credentials, and audit surfaces.
type Identity struct {
	InstallationID string `json:"installationId"`
	NamespaceID    string `json:"namespaceId"`
	AgentID        string `json:"agentId"`
	RevisionID     string `json:"revisionId"`
}

// Validate enforces that every OCE identity coordinate is present and safe.
func (id Identity) Validate() error {
	for _, pair := range []struct {
		field string
		val   string
	}{
		{"installationId", id.InstallationID},
		{"namespaceId", id.NamespaceID},
		{"agentId", id.AgentID},
		{"revisionId", id.RevisionID},
	} {
		if !idTokenRegex.MatchString(pair.val) {
			return fmt.Errorf("%w: %s %q must match %s", ErrInvalidIdentity, pair.field, pair.val, idTokenRegex.String())
		}
	}
	return nil
}

// ResourceKey returns a deterministic, reversible canonical key for this OCE revision.
func (id Identity) ResourceKey() (string, error) {
	if err := id.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("oce:%s/%s/%s@%s", id.InstallationID, id.NamespaceID, id.AgentID, id.RevisionID), nil
}

// ParseResourceKey reverses ResourceKey back into a validated Identity.
func ParseResourceKey(key string) (Identity, error) {
	if !strings.HasPrefix(key, "oce:") {
		return Identity{}, fmt.Errorf("%w: missing oce: prefix in %q", ErrInvalidIdentity, key)
	}
	body := strings.TrimPrefix(key, "oce:")
	atParts := strings.Split(body, "@")
	if len(atParts) != 2 {
		return Identity{}, fmt.Errorf("%w: invalid revision separator in %q", ErrInvalidIdentity, key)
	}
	pathParts := strings.Split(atParts[0], "/")
	if len(pathParts) != 3 {
		return Identity{}, fmt.Errorf("%w: invalid identity path in %q", ErrInvalidIdentity, key)
	}
	id := Identity{
		InstallationID: pathParts[0],
		NamespaceID:    pathParts[1],
		AgentID:        pathParts[2],
		RevisionID:     atParts[1],
	}
	if err := id.Validate(); err != nil {
		return Identity{}, err
	}
	return id, nil
}

// Labels returns canonical OCE identity labels for runtime correlation.
func (id Identity) Labels() map[string]string {
	return map[string]string{
		LabelInstallationID: id.InstallationID,
		LabelNamespaceID:    id.NamespaceID,
		LabelAgentID:        id.AgentID,
		LabelRevisionID:     id.RevisionID,
	}
}

// VerifyWorkloadClaim fails closed if a runtime workload's claimed tenant or
// revision identity differs from the control-plane trusted identity.
func VerifyWorkloadClaim(claimed, trusted Identity) error {
	if err := trusted.Validate(); err != nil {
		return fmt.Errorf("trusted identity invalid: %w", err)
	}
	if err := claimed.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrSpoofedIdentity, err)
	}
	if !constEq(claimed.InstallationID, trusted.InstallationID) ||
		!constEq(claimed.NamespaceID, trusted.NamespaceID) ||
		!constEq(claimed.AgentID, trusted.AgentID) ||
		!constEq(claimed.RevisionID, trusted.RevisionID) {
		return fmt.Errorf("%w: claimed %s/%s/%s@%s does not match trusted %s/%s/%s@%s",
			ErrSpoofedIdentity,
			claimed.InstallationID, claimed.NamespaceID, claimed.AgentID, claimed.RevisionID,
			trusted.InstallationID, trusted.NamespaceID, trusted.AgentID, trusted.RevisionID,
		)
	}
	return nil
}

func constEq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
