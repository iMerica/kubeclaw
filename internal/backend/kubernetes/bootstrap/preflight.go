package bootstrap

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// PreflightChecker executes fail-closed Kubernetes cluster prerequisite and
// Agent Substrate readiness checks.
type PreflightChecker struct {
	probe ClusterProbe
	now   func() time.Time
}

// NewPreflightChecker constructs a PreflightChecker backed by probe.
func NewPreflightChecker(probe ClusterProbe) *PreflightChecker {
	return &PreflightChecker{
		probe: probe,
		now:   time.Now,
	}
}

// Preflight verifies all required production cluster, CNI, node sysctl,
// trust-bundle, gVisor SandboxConfig, and Agent Substrate runtime prerequisites.
// Missing ANY required security prerequisite fails closed with Ready=false and
// a structured *backend.BackendError (never falling back to runc).
func (c *PreflightChecker) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	return c.runPreflight(ctx, true)
}

// PreflightClusterPrerequisites verifies underlying cluster capabilities
// (certificates.k8s.io/v1beta1, node proxy_arp=1, and live CNI NetworkPolicy
// enforcement) prior to installing Agent Substrate via bootstrap.Plan.
func (c *PreflightChecker) PreflightClusterPrerequisites(ctx context.Context) (backend.PreflightResult, error) {
	return c.runPreflight(ctx, false)
}

func (c *PreflightChecker) runPreflight(ctx context.Context, requireSubstrateInstalled bool) (backend.PreflightResult, error) {
	nowFn := time.Now
	if c != nil && c.now != nil {
		nowFn = c.now
	}
	res := backend.PreflightResult{
		Target:  intent.TargetKubernetes,
		Ready:   false,
		Checked: nowFn().UTC(),
	}

	if c == nil || c.probe == nil {
		res.Checks = []backend.PreflightCheck{{
			Name:        "cluster-probe",
			Passed:      false,
			Required:    true,
			Message:     "cluster prerequisite probe is not configured",
			Remediation: "configure a valid Kubernetes ClusterProbe before running production preflight",
		}}
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeBackendUnavailable,
			"cluster prerequisite probe is nil",
			"provide a ClusterProbe implementation",
			nil,
		)
	}

	var capFailures []string
	var availFailures []string

	certStatus, err := c.probe.CheckCertificateAPIs(ctx)
	if err != nil {
		res.Checks = append(res.Checks, backend.PreflightCheck{
			Name:        "certificates-v1beta1-api",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("failed to probe %s APIs: %v", CertAPIGroupVersion, err),
			Remediation: "ensure Kubernetes API server is reachable and serves certificates.k8s.io/v1beta1",
		})
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeBackendUnavailable,
			"failed to discover certificate APIs",
			"verify Kubernetes API connectivity and permissions",
			err,
		)
	}

	certCheck := evaluateCertificateAPIs(certStatus)
	res.Checks = append(res.Checks, certCheck)
	if !certCheck.Passed {
		capFailures = append(capFailures, certCheck.Message)
	}

	var subStatus SubstrateControlPlaneStatus
	var hasSubStatus bool
	if requireSubstrateInstalled {
		bundleCheck := evaluateTrustBundles(certStatus)
		res.Checks = append(res.Checks, bundleCheck)
		if !bundleCheck.Passed {
			availFailures = append(availFailures, bundleCheck.Message)
		}

		subStatus, err = c.probe.CheckSubstrateControlPlane(ctx)
		if err != nil {
			res.Checks = append(res.Checks, backend.PreflightCheck{
				Name:        "substrate-control-plane",
				Passed:      false,
				Required:    true,
				Message:     fmt.Sprintf("failed to inspect Agent Substrate control plane: %v", err),
				Remediation: "ensure Agent Substrate v1.0.1 is deployed and API server access is permitted",
			})
			return res, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentPreflight,
				backend.ErrorCodeBackendUnavailable,
				"failed to inspect Agent Substrate control plane",
				"verify Kubernetes API access to ate-system and ate.dev/v1 resources",
				err,
			)
		}
		hasSubStatus = true

		subCheck := evaluateSubstrateControlPlane(subStatus)
		res.Checks = append(res.Checks, subCheck)
		if !subCheck.Passed {
			availFailures = append(availFailures, subCheck.Message)
		}

		gvisorCheck := evaluateGVisorSandboxConfig(subStatus)
		res.Checks = append(res.Checks, gvisorCheck)
		if !gvisorCheck.Passed {
			capFailures = append(capFailures, gvisorCheck.Message)
		}
	}

	nodeStatus, err := c.probe.CheckNodeSysctl(ctx)
	if err != nil {
		res.Checks = append(res.Checks, backend.PreflightCheck{
			Name:        "node-proxy-arp",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("failed to verify node sysctl %s=1: %v", RequiredProxyARPSysctl, err),
			Remediation: "ensure worker nodes expose net.ipv4.conf.all.proxy_arp=1 (required for gVisor actor networking)",
		})
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeBackendUnavailable,
			"failed to inspect node sysctls",
			"verify node inspection permissions and ensure net.ipv4.conf.all.proxy_arp=1",
			err,
		)
	}

	sysctlCheck := evaluateNodeSysctl(nodeStatus)
	res.Checks = append(res.Checks, sysctlCheck)
	if !sysctlCheck.Passed {
		capFailures = append(capFailures, sysctlCheck.Message)
	}

	if hasSubStatus {
		dnsCheck := evaluateEgressDNSMode(subStatus, &nodeStatus)
		res.Checks = append(res.Checks, dnsCheck)
		if !dnsCheck.Passed {
			capFailures = append(capFailures, dnsCheck.Message)
		}
	}

	cniRes, err := c.probe.CheckCNIEnforcement(ctx)
	if err != nil {
		res.Checks = append(res.Checks, backend.PreflightCheck{
			Name:        "cni-networkpolicy-enforcement",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("live CNI NetworkPolicy negative probe failed: %v", err),
			Remediation: "use a CNI with active NetworkPolicy enforcement (GKE Dataplane V2, Cilium, Calico, or kindnetd nftables-sync)",
		})
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"CNI NetworkPolicy enforcement could not be verified",
			"verify live CNI NetworkPolicy enforcement with an active negative probe (NT-01 / C-06)",
			err,
		)
	}

	cniCheck := evaluateCNIEnforcement(cniRes)
	res.Checks = append(res.Checks, cniCheck)
	if !cniCheck.Passed {
		capFailures = append(capFailures, cniCheck.Message)
	}

	if len(capFailures) > 0 {
		allMsgs := append(append([]string{}, capFailures...), availFailures...)
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("cluster failed required security prerequisites (fail-closed, no runc fallback): %s", strings.Join(allMsgs, "; ")),
			collectRemediations(res.Checks),
			nil,
		)
	}

	if len(availFailures) > 0 {
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("Agent Substrate prerequisites not ready: %s", strings.Join(availFailures, "; ")),
			collectRemediations(res.Checks),
			nil,
		)
	}

	res.Ready = true
	return res, nil
}

func evaluateCertificateAPIs(st CertificateAPIsStatus) backend.PreflightCheck {
	var missing []string
	if !st.HasPodCertificateRequest {
		missing = append(missing, "PodCertificateRequest")
	}
	if !st.HasClusterTrustBundle {
		missing = append(missing, "ClusterTrustBundle")
	}
	if !st.HasClusterTrustBundleProjection {
		missing = append(missing, "ClusterTrustBundleProjection")
	}
	if len(missing) > 0 {
		return backend.PreflightCheck{
			Name:        "certificates-v1beta1-api",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("missing %s support: %s", certVersionOrDefault(st), strings.Join(missing, ", ")),
			Remediation: "enable Kubernetes v1.35+ certificates.k8s.io/v1 (or v1beta1) with PodCertificateRequest, ClusterTrustBundle, and ClusterTrustBundleProjection feature gates (Docker Desktop Kubernetes lacks these APIs)",
		}
	}
	return backend.PreflightCheck{
		Name:     "certificates-v1beta1-api",
		Passed:   true,
		Required: true,
		Message:  fmt.Sprintf("%s (PodCertificateRequest, ClusterTrustBundle, ClusterTrustBundleProjection) verified", certVersionOrDefault(st)),
	}
}

func certVersionOrDefault(st CertificateAPIsStatus) string {
	if st.APIGroupVersion != "" {
		return st.APIGroupVersion
	}
	return CertAPIGroupVersion
}

func evaluateTrustBundles(st CertificateAPIsStatus) backend.PreflightCheck {
	var missing []string
	for _, req := range RequiredTrustBundles() {
		if !hasTrustBundle(st.TrustBundles, req) {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return backend.PreflightCheck{
			Name:        "substrate-trust-bundles",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("missing required Substrate ClusterTrustBundles: %s", strings.Join(missing, ", ")),
			Remediation: "deploy Agent Substrate atecontroller and verify ClusterTrustBundle egress-mitm.ate.dev:mitm:primary-bundle exists (system-roots.ate.dev is built into atelet)",
		}
	}
	return backend.PreflightCheck{
		Name:     "substrate-trust-bundles",
		Passed:   true,
		Required: true,
		Message:  "Substrate ClusterTrustBundle " + TrustBundleEgressMITM + " present (system-roots.ate.dev is built into atelet)",
	}
}

// hasTrustBundle requires an exact bundle name match. Kubernetes ties a
// signer-scoped bundle name to its signer, so the exact name proves the signer;
// prefix or signer-only matches are not accepted (F1).
func hasTrustBundle(observed []string, required string) bool {
	return slices.Contains(observed, required)
}

func evaluateSubstrateControlPlane(st SubstrateControlPlaneStatus) backend.PreflightCheck {
	var missing []string
	if !st.AteAPIServerReady {
		missing = append(missing, "ate-api-server")
	}
	if !st.AteControllerReady {
		missing = append(missing, "ate-controller")
	}
	if !st.AteletDaemonSetReady {
		missing = append(missing, "atelet DaemonSet")
	}
	if !st.AtenetEgressReady {
		missing = append(missing, "atenet-egress")
	}
	if len(missing) > 0 {
		return backend.PreflightCheck{
			Name:        "substrate-control-plane",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("Agent Substrate v1.0.1 components not ready: %s", strings.Join(missing, ", ")),
			Remediation: "install or repair pinned Agent Substrate v1.0.1 components in ate-system (with AllowPrivilegedInstall=true for atelet)",
		}
	}
	return backend.PreflightCheck{
		Name:     "substrate-control-plane",
		Passed:   true,
		Required: true,
		Message:  "ate-api-server, ate-controller, atelet DaemonSet, and atenet-egress are ready",
	}
}

func evaluateGVisorSandboxConfig(st SubstrateControlPlaneStatus) backend.PreflightCheck {
	var missing []string
	if !st.GVisorSandboxConfigPresent {
		missing = append(missing, fmt.Sprintf("SandboxConfig %q not found", GVisorSandboxConfigName))
	} else if st.GVisorSandboxConfigName != "" && st.GVisorSandboxConfigName != GVisorSandboxConfigName {
		missing = append(missing, fmt.Sprintf("SandboxConfig resolved to %q, expected %q", st.GVisorSandboxConfigName, GVisorSandboxConfigName))
	}
	if !st.WorkerPoolSandboxClassResolved && !st.NoWorkerPools {
		missing = append(missing, "WorkerPool.status.sandboxClasses gvisor not Resolved=True")
	}
	if len(missing) > 0 {
		return backend.PreflightCheck{
			Name:        "gvisor-sandboxconfig",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("gVisor SandboxConfig prerequisite failed (never falling back to runc): %s", strings.Join(missing, "; ")),
			Remediation: "apply SandboxConfig gvisor-default (release-20261102.0) and verify WorkerPool.status.sandboxClasses resolves gvisor to gvisor-default",
		}
	}
	return backend.PreflightCheck{
		Name:     "gvisor-sandboxconfig",
		Passed:   true,
		Required: true,
		Message:  fmt.Sprintf("gVisor SandboxConfig %q (%s) resolved on WorkerPool.status.sandboxClasses", GVisorSandboxConfigName, GVisorVersion),
	}
}

func evaluateNodeSysctl(st NodeSysctlStatus) backend.PreflightCheck {
	if st.NodesChecked == 0 || !st.AllProxyARPEnabled {
		detail := "no nodes checked"
		if st.NodesChecked > 0 {
			detail = fmt.Sprintf("missing %s=1", RequiredProxyARPSysctl)
			if len(st.FailingNodes) > 0 {
				detail += fmt.Sprintf(" on nodes [%s]", strings.Join(st.FailingNodes, ", "))
			}
		}
		return backend.PreflightCheck{
			Name:        "node-proxy-arp",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("node sysctl check failed: %s", detail),
			Remediation: "set net.ipv4.conf.all.proxy_arp=1 on all worker nodes (mandatory for gVisor actor networking)",
		}
	}
	return backend.PreflightCheck{
		Name:     "node-proxy-arp",
		Passed:   true,
		Required: true,
		Message:  fmt.Sprintf("%s=1 verified on %d node(s)", RequiredProxyARPSysctl, st.NodesChecked),
	}
}

func evaluateCNIEnforcement(res CNIProbeResult) backend.PreflightCheck {
	if !res.NetworkPolicyAPIPresent || !res.ActiveProbeExecuted || !res.DefaultDenyBlockedEgress {
		var reasons []string
		if !res.NetworkPolicyAPIPresent {
			reasons = append(reasons, "networking.k8s.io/v1 NetworkPolicy API absent")
		}
		if !res.ActiveProbeExecuted {
			reasons = append(reasons, "active negative egress probe was not executed")
		} else if !res.DefaultDenyBlockedEgress {
			reasons = append(reasons, "active negative probe observed egress leak despite default-deny NetworkPolicy")
		}
		if res.Details != "" {
			reasons = append(reasons, res.Details)
		}
		return backend.PreflightCheck{
			Name:        "cni-networkpolicy-enforcement",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("CNI NetworkPolicy enforcement failed closed: %s", strings.Join(reasons, "; ")),
			Remediation: "configure a CNI that actively enforces Kubernetes NetworkPolicy (e.g., GKE Dataplane V2, Cilium, Calico, or kindnetd nftables-sync) and pass the NT-01 negative probe",
		}
	}
	return backend.PreflightCheck{
		Name:     "cni-networkpolicy-enforcement",
		Passed:   true,
		Required: true,
		Message:  fmt.Sprintf("live CNI NetworkPolicy enforcement verified by active negative probe (cni=%s)", valueOrDefault(res.CNIName, "verified")),
	}
}

func evaluateEgressDNSMode(sub SubstrateControlPlaneStatus, node *NodeSysctlStatus) backend.PreflightCheck {
	fam := sub.AtenetEgressDNSLookupFamily
	if fam == "" || fam == DNSLookupFamilyUnparsable {
		return backend.PreflightCheck{
			Name:        "egress-dns-lookup-family",
			Passed:      false,
			Required:    true,
			Message:     "atenet-egress dns_lookup_family is absent or unparsable (unknown is not safe)",
			Remediation: "verify ConfigMap ate-system/atenet-egress exists and is valid YAML, then run bootstrap ReconcileEnvironment",
		}
	}
	dualStack := node != nil && node.DualStackIPv6Verified
	if !dualStack && !strings.EqualFold(fam, DNSLookupFamilyV4Only) {
		return backend.PreflightCheck{
			Name:        "egress-dns-lookup-family",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("atenet-egress uses dns_lookup_family: %s on an IPv4-only cluster (causes 503 UF)", sub.AtenetEgressDNSLookupFamily),
			Remediation: "run bootstrap ReconcileEnvironment (sets dns_lookup_family: V4_ONLY in every atenet-egress dns_cache_config) until dual-stack IPv6 is verified",
		}
	}
	return backend.PreflightCheck{
		Name:     "egress-dns-lookup-family",
		Passed:   true,
		Required: true,
		Message:  "atenet-egress dns_lookup_family compatible with cluster IP family",
	}
}

func collectRemediations(checks []backend.PreflightCheck) string {
	var out []string
	seen := make(map[string]struct{})
	for _, ch := range checks {
		if ch.Required && !ch.Passed && ch.Remediation != "" {
			if _, ok := seen[ch.Remediation]; !ok {
				seen[ch.Remediation] = struct{}{}
				out = append(out, ch.Remediation)
			}
		}
	}
	return strings.Join(out, "; ")
}

func valueOrDefault(val, def string) string {
	if strings.TrimSpace(val) == "" {
		return def
	}
	return val
}
