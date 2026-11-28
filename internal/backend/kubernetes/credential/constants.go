package credential

import (
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Pinned upstream Agent Substrate v1.0.1 and Kubernetes credential mediation constants
// (ADR-009, ADR-010, W0-P10 §3.4, W0-P12 C-03/C-04/C-05/C-10).
const (
	// AgentSubstrateVersion is the approved Agent Substrate release.
	AgentSubstrateVersion = bootstrap.AgentSubstrateVersion

	// AgentSubstrateCommit is the git commit for the pinned Agent Substrate release.
	AgentSubstrateCommit = bootstrap.AgentSubstrateCommit

	// CredentialProviderImage is the digest-pinned k8s-credential-provider image (C-10).
	CredentialProviderImage = bootstrap.SubstrateKubernetesSecretsImage

	// DefaultSubstrateNamespace is the Agent Substrate control-plane namespace hosting
	// atenet-egress and k8s-credential-provider.
	DefaultSubstrateNamespace = bootstrap.SubstrateNamespace

	// DefaultGatewayNamespace is the dedicated isolated namespace for Model Gateway
	// (Agentgateway) and real LLM provider Secrets (C-05). It MUST NEVER be authorized
	// in k8s-credential-provider-namespace-policy for any agent atespace.
	DefaultGatewayNamespace = k8smodel.DefaultGatewayNamespace

	// DefaultControllerNamespace is the KubeClaw control-plane controller namespace.
	// It MUST NEVER be authorized in k8s-credential-provider-namespace-policy (C-05).
	DefaultControllerNamespace = "kubeclaw-system"

	// NamespacePolicyConfigMapName is the ConfigMap consumed by k8s-credential-provider
	// in ate-system to authorize <atespace> -> <k8s-namespace> secret lookups (W0-P10 §3.4).
	//
	// Security Note (C-05 / W0-P12 §5.3):
	// k8s-credential-provider-namespace-policy is namespace-granular (not per-Secret).
	// Workloads MUST place mediated Secrets in dedicated per-tenant secret namespaces,
	// never in shared/default/system/model-gateway/controller namespaces. Defense-in-depth
	// per-Secret scoping is additionally enforced via namespaced RBAC Role.resourceNames.
	NamespacePolicyConfigMapName = "k8s-credential-provider-namespace-policy"

	// NamespacePolicyConfigMapKey is the YAML data key inside NamespacePolicyConfigMapName.
	NamespacePolicyConfigMapKey = "namespace-policy.yaml"

	// CredentialProviderServiceAccountName is the ServiceAccount used by k8s-credential-provider
	// in DefaultSubstrateNamespace when reading tenant Secrets via least-privilege RBAC.
	CredentialProviderServiceAccountName = "k8s-credential-provider"

	// CredentialURIPrefix is the ateapi/v1 credential URI prefix resolved by k8s-credential-provider.
	// Full format: ate-secret://k8s.io/default/<namespace>/<secret>/<key>
	CredentialURIPrefix = "ate-secret://k8s.io/default/"

	// PlaceholderPrefix prefixes non-secret placeholder tokens exposed inside gVisor Actor env.
	PlaceholderPrefix = "kc-ph-"

	// SnapshotFidelityNone is not a valid Kubernetes fidelity (ADR-016.1): ateapi v1.0.1
	// has no NONE and the server rejects it. New() refuses it with ErrCapabilityUnsupported.
	SnapshotFidelityNone = "SNAPSHOT_FIDELITY_NONE"

	// SnapshotFidelityMemory captures Actor process memory snapshots (strictly forbidden with expose: env, C-03).
	SnapshotFidelityMemory = "SNAPSHOT_FIDELITY_MEMORY"

	// SnapshotFidelityUnspecified is the upstream zero value. Agent Substrate treats it (and "")
	// as SNAPSHOT_FIDELITY_MEMORY with golden snapshots, so expose: env is rejected (C-03).
	SnapshotFidelityUnspecified = "SNAPSHOT_FIDELITY_UNSPECIFIED"

	// SnapshotFidelityVolumes captures Actor volumes only.
	SnapshotFidelityVolumes = "SNAPSHOT_FIDELITY_VOLUMES"

	// SnapshotFidelityRootFS captures the Actor root filesystem (may capture env-derived files).
	SnapshotFidelityRootFS = "SNAPSHOT_FIDELITY_ROOTFS"

	// LabelCredentialProviderManaged identifies credential-provider RBAC/ConfigMap resources managed by KubeClaw.
	LabelCredentialProviderManaged = "kubeclaw.ai/credential-provider-managed"
)

// DefaultForbiddenNamespaces lists Kubernetes namespaces that MUST NEVER be authorized
// in k8s-credential-provider-namespace-policy or granted to k8s-credential-provider RBAC (C-05 / NT-08).
// "default" is also rejected because k8s-credential-provider-namespace-policy is namespace-granular
// and dedicated per-tenant secret namespaces are mandatory.
var DefaultForbiddenNamespaces = []string{
	DefaultGatewayNamespace,    // kubeclaw-model-gateway
	DefaultSubstrateNamespace,  // ate-system
	DefaultControllerNamespace, // kubeclaw-system
	"kube-system",
	"kube-public",
	"kube-node-lease",
	"default",
}

// DefaultWorkerNamespace is the substrate WorkerPool namespace (and per-tenant prefix).
const DefaultWorkerNamespace = bootstrap.DefaultWorkerNamespace

// IsProtectedNamespace reports whether ns is a system or substrate namespace that may
// never hold tenant credentials or deliveries (C-05): DefaultForbiddenNamespaces, any
// kube-* namespace, and the substrate worker namespace or any "<worker>-*" namespace.
func IsProtectedNamespace(ns string) bool {
	n := strings.ToLower(strings.TrimSpace(ns))
	if n == "" {
		return false
	}
	return slices.Contains(DefaultForbiddenNamespaces, n) ||
		strings.HasPrefix(n, "kube-") ||
		n == DefaultWorkerNamespace || strings.HasPrefix(n, DefaultWorkerNamespace+"-")
}

// Capabilities returns the declared backend.CredentialCapabilities for the production
// Kubernetes credential backend (ADR-009, C-03).
// SupportsMemorySnapshotWithEnv is unconditionally false and expose: env is never
// supported (ADR-016.1: production always snapshots).
func Capabilities() backend.CredentialCapabilities {
	return backend.CredentialCapabilities{
		SupportedExposeModes: []intent.CredentialExposeMode{
			intent.CredentialExposeMediated,
			intent.CredentialExposeGateway,
		},
		SupportedInjectionLocations:   []string{"header"},
		SupportedProviders:            []string{"default", "env", "vault", "aws", "gcp", "1password"},
		SupportsMemorySnapshotWithEnv: false,
	}
}

// knownSnapshotFidelities lists the Agent Substrate v1.0.1 SnapshotFidelity enum values
// accepted by New(). SNAPSHOT_FIDELITY_NONE is excluded (ADR-016.1). "" is accepted and treated as the Substrate default (memory + golden).
var knownSnapshotFidelities = map[string]bool{
	"":                          true,
	SnapshotFidelityUnspecified: true,
	SnapshotFidelityVolumes:     true,
	SnapshotFidelityRootFS:      true,
	SnapshotFidelityMemory:      true,
}

// DefaultForbiddenNamespacesCopy returns a defensive copy of DefaultForbiddenNamespaces.
func DefaultForbiddenNamespacesCopy() []string {
	return slices.Clone(DefaultForbiddenNamespaces)
}
