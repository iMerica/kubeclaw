package preflight

import "context"

// ServerVersionInfo holds the parsed Kubernetes API server version.
type ServerVersionInfo struct {
	Major      int
	Minor      int
	GitVersion string
}

// NodeSummary describes a cluster node's platform and readiness.
type NodeSummary struct {
	Name         string
	Architecture string
	OS           string
	Ready        bool
}

// APICapabilities records discovered Kubernetes API resources relevant to KubeClaw.
type APICapabilities struct {
	HasPodCertificateRequest bool
	HasClusterTrustBundle    bool
	HasNetworkPolicy         bool
	HasGatewayAPI            bool
	HasSubstrateSandboxCfg   bool
}

// RuntimeClassSummary describes a cluster RuntimeClass.
type RuntimeClassSummary struct {
	Name    string
	Handler string
}

// CNIStatus describes the detected cluster CNI and whether it enforces NetworkPolicy.
type CNIStatus struct {
	Name           string
	EnforcesPolicy bool
	Known          bool
	Details        string
}

// StorageClassSummary describes a cluster StorageClass.
type StorageClassSummary struct {
	Name      string
	IsDefault bool
}

// PrivilegeRequirement describes one RBAC permission needed for installation.
type PrivilegeRequirement struct {
	Group    string
	Resource string
	Verb     string
	Allowed  bool
}

// PrivilegeStatus summarizes read-only SelfSubjectAccessReview checks for install permissions.
type PrivilegeStatus struct {
	AllAllowed bool
	Missing    []PrivilegeRequirement
}

// Probe defines strictly read-only cluster discovery operations for preflight.
type Probe interface {
	ServerVersion(ctx context.Context) (ServerVersionInfo, error)
	Nodes(ctx context.Context) ([]NodeSummary, error)
	APIResources(ctx context.Context) (APICapabilities, error)
	RuntimeClasses(ctx context.Context) ([]RuntimeClassSummary, error)
	CNI(ctx context.Context) (CNIStatus, error)
	StorageClasses(ctx context.Context) ([]StorageClassSummary, error)
	PrivilegedInstallAccess(ctx context.Context) (PrivilegeStatus, error)
}
