package oce

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/iMerica/kubeclaw/internal/intent"
)

// NamespaceResource represents the OCE-owned Namespace reference derived from intent.
type NamespaceResource struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AgentResource represents the OCE-owned Agent reference derived from intent.
type AgentResource struct {
	ID          string `json:"id"`
	NamespaceID string `json:"namespaceId"`
	Name        string `json:"name"`
}

// RevisionDraft represents the immutable OCE AgentRevision draft produced by translation.
// KubeClaw never mutates OCE-owned observed state; it produces desired drafts only.
type RevisionDraft struct {
	Identity           Identity                `json:"identity"`
	Target             intent.RuntimeTarget    `json:"target"`
	RuntimePolicy      RuntimePolicyAttachment `json:"runtimePolicy"`
	ContentDigest      string                  `json:"contentDigest"`
	RetainedDirs       []RetainedDirectory     `json:"retainedDirectories,omitempty"`
}

// RetainedDirectory maps KubeClaw 4-tier persistence to OCE HarnessRetainedDirectory purposes.
type RetainedDirectory struct {
	Purpose string `json:"purpose"`
	Name    string `json:"name"`
	Path    string `json:"path"`
}

// RuntimePolicyAttachment preserves KubeClaw-owned runtime semantics where OCE
// has no equivalent (portable default-deny network, isolation, persistence, tools, scale, model governance).
type RuntimePolicyAttachment struct {
	Isolation   intent.IsolationIntent         `json:"isolation"`
	Network     intent.NetworkIntent           `json:"network"`
	Model       intent.ModelIntent             `json:"model"`
	Persistence intent.PersistenceIntent       `json:"persistence"`
	Tools       intent.ToolsIntent             `json:"tools"`
	Scale       intent.ScaleIntent             `json:"scale"`
	Credentials []intent.CredentialIntent `json:"credentials,omitempty"`
}

// ResourceGraph is the single deterministic OCE resource graph for one KubeClaw intent.
type ResourceGraph struct {
	Namespace NamespaceResource `json:"namespace"`
	Agent     AgentResource     `json:"agent"`
	Revision  RevisionDraft     `json:"revision"`
}

// TranslateIntent deterministically translates a normalized KubeClaw OpenClawIntent
// into one OCE ResourceGraph without duplicating control-plane authority.
func TranslateIntent(installationID string, in *intent.OpenClawIntent) (ResourceGraph, error) {
	if in == nil {
		return ResourceGraph{}, fmt.Errorf("%w: intent is nil", ErrInvalidIdentity)
	}
	instID := strings.TrimSpace(installationID)
	if !idTokenRegex.MatchString(instID) {
		return ResourceGraph{}, fmt.Errorf("%w: installationId %q is invalid", ErrInvalidIdentity, installationID)
	}

	nsName := strings.TrimSpace(in.Namespace)
	if nsName == "" {
		nsName = "default"
	}
	agentName := strings.TrimSpace(in.Name)
	if !idTokenRegex.MatchString(nsName) || !idTokenRegex.MatchString(agentName) {
		return ResourceGraph{}, fmt.Errorf("%w: namespace %q or name %q is invalid", ErrInvalidIdentity, nsName, agentName)
	}

	policy := RuntimePolicyAttachment{
		Isolation:   in.Isolation,
		Network:     in.Network,
		Model:       in.Model,
		Persistence: in.Persistence,
		Tools:       in.Tools,
		Scale:       in.Scale,
		Credentials: in.Credentials,
	}

	raw, err := json.Marshal(struct {
		InstallationID string                  `json:"installationId"`
		Namespace      string                  `json:"namespace"`
		Name           string                  `json:"name"`
		Target         intent.RuntimeTarget    `json:"target"`
		Policy         RuntimePolicyAttachment `json:"policy"`
	}{
		InstallationID: instID,
		Namespace:      nsName,
		Name:           agentName,
		Target:         in.Runtime.Target,
		Policy:         policy,
	})
	if err != nil {
		return ResourceGraph{}, fmt.Errorf("marshal canonical revision input: %w", err)
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	id := Identity{
		InstallationID: instID,
		NamespaceID:    nsName,
		AgentID:        agentName,
		RevisionID:     "rev-" + digest[:16],
	}
	if err := id.Validate(); err != nil {
		return ResourceGraph{}, err
	}

	var retained []RetainedDirectory
	if in.Persistence.Enabled {
		retained = []RetainedDirectory{
			{Purpose: "workspace", Name: "workspace", Path: "/workspace"},
			{Purpose: "node-state", Name: "openclaw-state", Path: "/home/node/.openclaw"},
		}
	}

	return ResourceGraph{
		Namespace: NamespaceResource{ID: nsName, Name: nsName},
		Agent:     AgentResource{ID: agentName, NamespaceID: nsName, Name: agentName},
		Revision: RevisionDraft{
			Identity:      id,
			Target:        in.Runtime.Target,
			RuntimePolicy: policy,
			ContentDigest: "sha256:" + digest,
			RetainedDirs:  retained,
		},
	}, nil
}
