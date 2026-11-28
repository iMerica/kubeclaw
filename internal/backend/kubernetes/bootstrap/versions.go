package bootstrap

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Exact approved production dependency versions, commits, and immutable digests
// from docs/roadmap/COMPATIBILITY.md.
const (
	OpenClawVersion           = "2026.6.10"
	OpenClawWebSocketProtocol = 4
	OpenClawImage             = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"

	AgentSubstrateVersion = "v1.0.1"
	AgentSubstrateCommit  = "20778a6dbb01f13024642851bb592bf67c9fec05"

	SubstrateAteWorkerGVisorImage   = "ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a"
	SubstrateAteControllerImage     = "ghcr.io/agent-substrate/substrate/atecontroller:v1.0.1@sha256:b63519a821f4c702a689caf5b1ff549a8d6134ac3da94def30c71f914a70d614"
	SubstrateEnvoyDataplaneImage    = "ghcr.io/agent-substrate/substrate/envoy-dataplane:v1.0.1@sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191"
	SubstrateAtenetImage            = "ghcr.io/agent-substrate/substrate/atenet:v1.0.1@sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7"
	SubstrateKubernetesSecretsImage = "ghcr.io/agent-substrate/substrate/kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5"

	GVisorVersion               = "release-20261102.0"
	GVisorPlatform              = "systrap"
	GVisorSandboxConfigName     = "gvisor-default"
	GVisorSandboxClass          = "gvisor"
	GVisorBundleARM64URL        = "gs://gvisor/releases/release/20261102.0/aarch64/gvisor.tar.zstd"
	GVisorBundleARM64SHA256     = "f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a"
	GVisorBundleAMD64URL        = "gs://gvisor/releases/release/20261102.0/x86_64/gvisor.tar.zstd"
	GVisorBundleAMD64SHA256     = "a1439ffbba7d212e0fde32ea79fa9bb51cbc4c5f6c16af1f047260290b861d42"
	GVisorStandaloneARM64URL    = "https://storage.googleapis.com/gvisor/releases/release/20261102.0/aarch64/gvisor.tar.bz2"
	GVisorStandaloneARM64SHA256 = "909c95f245a46000d3bb0d5285f07dde23597056e7c3a4aab758b218e95bdab0"
	GVisorStandaloneARM64SHA512 = "574b5775b4417618f63c8506e6bb237e370df85722832a5d0c3831382155e55e59d4cfa993a1e9bbe1b1cf04346ffd48b20aaa879c6ed9a52c680f762fd19980"

	AgentgatewayVersion         = "v1.7.0"
	AgentgatewayDataPlaneImage  = "cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
	AgentgatewayControllerImage = "cr.agentgateway.dev/controller:v1.7.0@sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8"
	AgentgatewayStandaloneChart = "agentgateway-standalone:v1.7.0@sha256:f8e74f989c6705e3e1aaaaabacf554d594e2a24867eb4097b216e019a88c14a6"
	AgentgatewayChart           = "agentgateway:v1.7.0@sha256:40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15"
	AgentgatewayCRDsChart       = "agentgateway-crds:v1.7.0@sha256:946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064"

	ChromiumVersion = "159.0.8154.13"
	ChromiumImage   = "chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9"

	KindnetdReferenceVersion = "v20260820-69b56db7"
	KindnetdReferenceImage   = "docker.io/kindest/kindnetd:v20260820-69b56db7"

	SubstrateNamespace     = "ate-system"
	DefaultWorkerNamespace = "kubeclaw-workers"
	CertAPIGroupVersion    = "certificates.k8s.io/v1beta1"
	CertAPIGroupVersionV1  = "certificates.k8s.io/v1"
	AteAPIGroupVersion     = "ate.dev/v1"
	NetworkPolicyGroupVer  = "networking.k8s.io/v1"
	// TrustBundleEgressMITM is the exact ClusterTrustBundle name written by
	// upstream atecontroller (egressmitmtrust_controller.go) for signer
	// egress-mitm.ate.dev/mitm. It is the only bundle preflight requires (F1).
	TrustBundleEgressMITM       = "egress-mitm.ate.dev:mitm:primary-bundle"
	TrustBundleEgressMITMSigner = "egress-mitm.ate.dev/mitm"
	// TrustBundleSystemRoots is built into atelet upstream
	// (cmd/atelet/internal/trustbundle SystemRootsName) and never exists as a
	// ClusterTrustBundle; preflight does not require it (F1).
	TrustBundleSystemRoots   = "system-roots.ate.dev"
	RequiredProxyARPSysctl   = "net.ipv4.conf.all.proxy_arp"
	DNSLookupFamilyV4Only    = "V4_ONLY"
	DNSLookupFamilyDualStack = "ALL"
)

var (
	sha256DigestRegex = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	sha256HexRegex    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	latestTagRegex    = regexp.MustCompile(`(?i):latest(?:@|$)`)
)

// DependencyKind classifies an approved production dependency artifact.
type DependencyKind string

const (
	DependencyKindImage   DependencyKind = "image"
	DependencyKindArchive DependencyKind = "archive"
	DependencyKindChart   DependencyKind = "chart"
)

// DependencySpec describes a single version-pinned and digest-verified
// dependency required by the production Kubernetes backend.
type DependencySpec struct {
	Name       string         `json:"name"`
	Component  string         `json:"component"`
	Kind       DependencyKind `json:"kind"`
	Version    string         `json:"version"`
	Reference  string         `json:"reference"`
	SHA256     string         `json:"sha256,omitempty"`
	Commit     string         `json:"commit,omitempty"`
	Privileged bool           `json:"privileged"`
}

// ApprovedDependencies returns the complete deterministic catalog of pinned
// production dependencies derived from docs/roadmap/COMPATIBILITY.md.
func ApprovedDependencies() []DependencySpec {
	return []DependencySpec{
		{
			Name:      "openclaw",
			Component: "workload",
			Kind:      DependencyKindImage,
			Version:   OpenClawVersion,
			Reference: OpenClawImage,
			SHA256:    "af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1",
		},
		{
			Name:       "ateworker-gvisor",
			Component:  "agent-substrate",
			Kind:       DependencyKindImage,
			Version:    AgentSubstrateVersion,
			Reference:  SubstrateAteWorkerGVisorImage,
			SHA256:     "fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a",
			Commit:     AgentSubstrateCommit,
			Privileged: true,
		},
		{
			Name:      "atecontroller",
			Component: "agent-substrate",
			Kind:      DependencyKindImage,
			Version:   AgentSubstrateVersion,
			Reference: SubstrateAteControllerImage,
			SHA256:    "b63519a821f4c702a689caf5b1ff549a8d6134ac3da94def30c71f914a70d614",
			Commit:    AgentSubstrateCommit,
		},
		{
			Name:      "envoy-dataplane",
			Component: "agent-substrate",
			Kind:      DependencyKindImage,
			Version:   AgentSubstrateVersion,
			Reference: SubstrateEnvoyDataplaneImage,
			SHA256:    "6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191",
			Commit:    AgentSubstrateCommit,
		},
		{
			Name:      "atenet",
			Component: "agent-substrate",
			Kind:      DependencyKindImage,
			Version:   AgentSubstrateVersion,
			Reference: SubstrateAtenetImage,
			SHA256:    "ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7",
			Commit:    AgentSubstrateCommit,
		},
		{
			Name:      "kubernetes-secrets",
			Component: "agent-substrate",
			Kind:      DependencyKindImage,
			Version:   AgentSubstrateVersion,
			Reference: SubstrateKubernetesSecretsImage,
			SHA256:    "46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5",
			Commit:    AgentSubstrateCommit,
		},
		{
			Name:      "gvisor-bundle-arm64",
			Component: "gvisor",
			Kind:      DependencyKindArchive,
			Version:   GVisorVersion,
			Reference: GVisorBundleARM64URL,
			SHA256:    GVisorBundleARM64SHA256,
		},
		{
			Name:      "gvisor-bundle-amd64",
			Component: "gvisor",
			Kind:      DependencyKindArchive,
			Version:   GVisorVersion,
			Reference: GVisorBundleAMD64URL,
			SHA256:    GVisorBundleAMD64SHA256,
		},
		{
			Name:      "gvisor-standalone-arm64",
			Component: "gvisor",
			Kind:      DependencyKindArchive,
			Version:   GVisorVersion,
			Reference: GVisorStandaloneARM64URL,
			SHA256:    GVisorStandaloneARM64SHA256,
		},
		{
			Name:      "agentgateway",
			Component: "model-gateway",
			Kind:      DependencyKindImage,
			Version:   AgentgatewayVersion,
			Reference: AgentgatewayDataPlaneImage,
			SHA256:    "60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b",
		},
		{
			Name:      "agentgateway-controller",
			Component: "model-gateway",
			Kind:      DependencyKindImage,
			Version:   AgentgatewayVersion,
			Reference: AgentgatewayControllerImage,
			SHA256:    "87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8",
		},
		{
			Name:      "agentgateway-standalone-chart",
			Component: "model-gateway",
			Kind:      DependencyKindChart,
			Version:   AgentgatewayVersion,
			Reference: AgentgatewayStandaloneChart,
			SHA256:    "f8e74f989c6705e3e1aaaaabacf554d594e2a24867eb4097b216e019a88c14a6",
		},
		{
			Name:      "agentgateway-chart",
			Component: "model-gateway",
			Kind:      DependencyKindChart,
			Version:   AgentgatewayVersion,
			Reference: AgentgatewayChart,
			SHA256:    "40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15",
		},
		{
			Name:      "agentgateway-crds-chart",
			Component: "model-gateway",
			Kind:      DependencyKindChart,
			Version:   AgentgatewayVersion,
			Reference: AgentgatewayCRDsChart,
			SHA256:    "946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064",
		},
		{
			Name:      "chromium-headless-shell",
			Component: "browser",
			Kind:      DependencyKindImage,
			Version:   ChromiumVersion,
			Reference: ChromiumImage,
			SHA256:    "381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9",
		},
	}
}

// ValidateImageReference enforces C-10 pinning rules: non-empty reference,
// zero :latest tags, and immutable @sha256:<64-hex> digest when requireDigest is true.
func ValidateImageReference(ref string, requireDigest bool) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\n\r") {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid image reference %q", ref),
			"specify a non-empty whitespace-free OCI image reference",
			intent.ErrValidation,
		)
	}
	if latestTagRegex.MatchString(trimmed) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("mutable tag rejected in reference %q (C-10)", ref),
			"pin an explicit release version and immutable @sha256: digest",
			intent.ErrValidation,
		)
	}
	if requireDigest {
		parts := strings.Split(trimmed, "@")
		if len(parts) != 2 || !sha256DigestRegex.MatchString(parts[1]) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("reference %q is missing an immutable @sha256:<64-hex> digest (C-10)", ref),
				"pin the exact @sha256: digest from docs/roadmap/COMPATIBILITY.md",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// ValidateCatalog verifies that every dependency returned by ApprovedDependencies
// satisfies C-10 immutability and SHA-256 formatting invariants.
func ValidateCatalog() error {
	deps := ApprovedDependencies()
	seen := make(map[string]struct{}, len(deps))
	for _, dep := range deps {
		if dep.Name == "" || dep.Version == "" || dep.Reference == "" {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("dependency %q has empty required metadata", dep.Name),
				"populate Name, Version, and Reference for all approved dependencies",
				intent.ErrValidation,
			)
		}
		if _, dup := seen[dep.Name]; dup {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodeConflict,
				fmt.Sprintf("duplicate dependency entry %q", dep.Name),
				"ensure dependency names in ApprovedDependencies are unique",
				intent.ErrValidation,
			)
		}
		seen[dep.Name] = struct{}{}

		switch dep.Kind {
		case DependencyKindImage, DependencyKindChart:
			if err := ValidateImageReference(dep.Reference, true); err != nil {
				return err
			}
			if dep.SHA256 != "" {
				if !sha256HexRegex.MatchString(dep.SHA256) || !strings.HasSuffix(dep.Reference, "@sha256:"+dep.SHA256) {
					return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
						fmt.Sprintf("dependency %q SHA256 %q does not match reference %q", dep.Name, dep.SHA256, dep.Reference),
						"align dependency SHA256 with its @sha256: digest",
						intent.ErrValidation,
					)
				}
			}
		case DependencyKindArchive:
			if latestTagRegex.MatchString(dep.Reference) {
				return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
					fmt.Sprintf("archive dependency %q contains mutable tag", dep.Name),
					"pin an immutable release archive URL",
					intent.ErrValidation,
				)
			}
			if !sha256HexRegex.MatchString(dep.SHA256) {
				return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
					fmt.Sprintf("archive dependency %q has invalid sha256 %q", dep.Name, dep.SHA256),
					"provide a lowercase 64-character hex SHA-256 checksum",
					intent.ErrValidation,
				)
			}
		default:
			return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("unknown dependency kind %q for %q", dep.Kind, dep.Name),
				"use image, archive, or chart",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// RequiredTrustBundles returns the exact Substrate ClusterTrustBundle names
// preflight requires. system-roots.ate.dev is built into atelet (F1).
func RequiredTrustBundles() []string {
	bundles := []string{TrustBundleEgressMITM}
	slices.Sort(bundles)
	return bundles
}
