package browser

import (
	"fmt"
	"regexp"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Exact approved production browser & sandbox constants sourced from
// docs/roadmap/COMPATIBILITY.md, W0-P05, W0-P08, ADR-008, ADR-012, and C-08.
const (
	// PinnedChromiumVersion is the exact Chromium version proven without --no-sandbox under gVisor.
	PinnedChromiumVersion = bootstrap.ChromiumVersion

	// PinnedChromiumImage is the immutable digest-pinned chromedp/headless-shell image (ADR-012 / C-10).
	PinnedChromiumImage = bootstrap.ChromiumImage

	// BrokerImageRepository is the only accepted repository for the :9443 CDP Broker image.
	BrokerImageRepository = "ghcr.io/imerica/kubeclaw-cdp-broker"

	// PinnedBrokerImageDigest is the signed release digest of the CDP Broker image. It is a REQUIRED
	// pin that is intentionally empty until the Wave 7 signed release (C-10): Compile then requires
	// Config.BrokerImage explicitly and ValidateReleaseReadiness fails. Never set a placeholder.
	PinnedBrokerImageDigest = ""

	// emptySHA256 is the digest of zero bytes; it is never a real image and is always rejected.
	emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	// PinnedWorkerImage is the digest-pinned Agent Substrate gVisor worker image (C-10).
	PinnedWorkerImage = bootstrap.SubstrateAteWorkerGVisorImage

	// GVisorVersion is the pinned gVisor release proven with Chromium 159 without --no-sandbox (W0-P05).
	GVisorVersion = bootstrap.GVisorVersion

	// GVisorPlatform is the pinned gVisor platform (systrap, no /dev/kvm required).
	GVisorPlatform = bootstrap.GVisorPlatform

	// GVisorSandboxClass is the mandatory Agent Substrate sandbox class (never runc).
	GVisorSandboxClass = bootstrap.GVisorSandboxClass

	// GVisorSandboxConfigName is the cluster-scoped gVisor SandboxConfig name.
	GVisorSandboxConfigName = bootstrap.GVisorSandboxConfigName

	// GVisorRuntimeClassName is the mandatory Kubernetes RuntimeClass for alternative Pod topology.
	GVisorRuntimeClassName = "gvisor"

	// GVisorRuntimeHandler is the only RuntimeClass handler accepted for the browser sandbox (never runc).
	GVisorRuntimeHandler = "runsc"

	// HeadlessShellBinary invokes Chromium directly, bypassing /headless-shell/run.sh which
	// hardcodes --no-sandbox and socat 0.0.0.0:9222 (W0-P08 / NT-10).
	HeadlessShellBinary = "/headless-shell/headless-shell"

	// ForbiddenRunScript is the upstream wrapper script that injects --no-sandbox and socat.
	ForbiddenRunScript = "/headless-shell/run.sh"

	// RawCDPAddress is the loopback address a TCP DevTools listener would use. No TCP DevTools
	// listener is ever configured (Revision 3): CDP runs over --remote-debugging-pipe only.
	RawCDPAddress = "127.0.0.1"

	// RawCDPPort is Chromium's default TCP DevTools port. It must never be configured or exposed.
	RawCDPPort int32 = 9222

	// CDPPipeVolumeName is the Memory-backed volume holding the two DevTools FIFOs. It is mounted
	// by the chromium launcher and the broker only, and never holds browser profile data.
	CDPPipeVolumeName = "cdp-pipe"

	// CDPPipeMountPath is where the DevTools FIFOs live.
	CDPPipeMountPath = "/run/kubeclaw/cdp"

	// CDPPipeSizeLimit bounds the FIFO volume (FIFOs hold no data on disk).
	CDPPipeSizeLimit = "1Mi"

	// CDPPipeSizeLimitBytes is 1 MiB in bytes.
	CDPPipeSizeLimitBytes int64 = 1024 * 1024

	// CDPPipeToChromium is the FIFO the broker writes and Chromium reads as fd 3.
	CDPPipeToChromium = CDPPipeMountPath + "/in"

	// CDPPipeFromChromium is the FIFO Chromium writes as fd 4 and the broker reads.
	CDPPipeFromChromium = CDPPipeMountPath + "/out"

	// ChromiumLauncherScript creates the FIFOs if absent, binds them to fds 3/4, and execs Chromium
	// with --remote-debugging-pipe. It is the only permitted Chromium entrypoint: no TCP listener,
	// no run.sh, no extra processes. Page JavaScript cannot open FIFOs, unlike a loopback TCP port.
	ChromiumLauncherScript = `set -eu
d=` + CDPPipeMountPath + `
[ -p "$d/in" ] || mkfifo -m 600 "$d/in"
[ -p "$d/out" ] || mkfifo -m 600 "$d/out"
exec 3<"$d/in" 4>"$d/out"
exec ` + HeadlessShellBinary + ` "$@"`

	// ChromiumLauncherName is $0 for the launcher shell.
	ChromiumLauncherName = "kubeclaw-chromium-launcher"

	// BrokerTLSVolumeName is the read-only projected volume with the broker's serving certificate
	// and client trust bundle. Mounted in the cdp-broker container only.
	BrokerTLSVolumeName = "broker-tls"

	// BrokerTLSMountPath is where the broker reads its TLS material.
	BrokerTLSMountPath = "/var/run/kubeclaw/broker-tls"

	// BrokerTLSSignerName issues the broker's serving certificate via PodCertificateRequest.
	BrokerTLSSignerName = "kubeclaw.ai/browser-broker"

	// BrokerClientTrustSignerName names the ClusterTrustBundle that issues owning-session SPIFFE client certs.
	BrokerClientTrustSignerName = "kubeclaw.ai/session-identity"

	// BrokerTLSKeyFile, BrokerTLSCertFile and BrokerTLSCAFile are the projected file names.
	BrokerTLSKeyFile  = "tls.key"
	BrokerTLSCertFile = "tls.crt"
	BrokerTLSCAFile   = "ca.crt"

	// BrokerMemoryLimit bounds the broker container; it must stay well above maxPipeFrameBytes.
	BrokerMemoryLimit = "256Mi"

	// BrokerCDPURLScheme is the cdpUrl scheme for the production broker. The Pod has no TLS
	// material (no PodCertificate issuer exists yet, ADR-016.2), so the capability crosses the pod
	// network in cleartext, restricted by NetworkPolicy to the owning workload.
	BrokerCDPURLScheme = "http"

	// BrokerPort is the authenticated, policy-filtering CDP Broker listener port (ADR-012 / C-08).
	BrokerPort int32 = 9443

	// NonRootUID enforces non-root execution (1000:1000) in all browser sandbox containers.
	NonRootUID int64 = 1000

	// NonRootGID enforces non-root group execution (1000:1000) in all browser sandbox containers.
	NonRootGID int64 = 1000

	// TmpVolumeName is the ephemeral /tmp volume name.
	TmpVolumeName = "tmp"

	// TmpMountPath is the ephemeral /tmp mount path.
	TmpMountPath = "/tmp"

	// TmpSizeLimit is the mandatory /tmp ephemeral size limit (ADR-012).
	TmpSizeLimit = "256Mi"

	// TmpSizeLimitBytes is 256 MiB in bytes.
	TmpSizeLimitBytes int64 = 256 * 1024 * 1024

	// DevShmVolumeName is the memory-backed /dev/shm volume name.
	DevShmVolumeName = "dshm"

	// DevShmMountPath is the memory-backed /dev/shm mount path.
	DevShmMountPath = "/dev/shm"

	// DevShmSizeLimit is the mandatory /dev/shm size limit (W0-P05 / ADR-012).
	DevShmSizeLimit = "512Mi"

	// DevShmSizeLimitBytes is 512 MiB in bytes.
	DevShmSizeLimitBytes int64 = 512 * 1024 * 1024

	// DefaultBrowserActorCPUMillicores is the default CPU limit for a browser sandbox Actor.
	DefaultBrowserActorCPUMillicores int64 = 2000

	// DefaultBrowserActorMemoryBytes is the default 2 GiB memory limit for a browser sandbox Actor.
	DefaultBrowserActorMemoryBytes int64 = 2 * 1024 * 1024 * 1024

	// MinWorkerPoolMemoryPaddingBytes enforces +256 MiB WorkerPool memory headroom (C-06 / W0-P04).
	MinWorkerPoolMemoryPaddingBytes int64 = substrate.MinWorkerPoolMemoryPaddingBytes

	// DefaultWorkerNamespacePrefix prefixes dedicated per-tenant browser WorkerPool namespaces.
	DefaultWorkerNamespacePrefix = "kubeclaw-browser-workers"

	// DefaultBrowserPodNamespacePrefix prefixes isolated namespaces for alternative Pod topology.
	DefaultBrowserPodNamespacePrefix = "kubeclaw-browser"

	// SubstrateNamespace is the Agent Substrate control-plane namespace.
	SubstrateNamespace = bootstrap.SubstrateNamespace

	// DefaultModelGatewayNamespace is the isolated Model Gateway namespace (C-05 / C-06).
	DefaultModelGatewayNamespace = "kubeclaw-model-gateway"

	// DefaultModelGatewayPort is Agentgateway's data-plane port (explicitly denied from browser).
	DefaultModelGatewayPort int32 = 4000

	// DefaultModelGatewayAdminPort is Agentgateway's admin port (explicitly denied from browser).
	DefaultModelGatewayAdminPort int32 = 15021

	// DefaultK8sAPIPort is the Kubernetes API server TLS port (explicitly denied from browser).
	DefaultK8sAPIPort int32 = 443

	// DefaultK8sAPISecurePort is the Kubernetes API server secure port (explicitly denied from browser).
	DefaultK8sAPISecurePort int32 = 6443

	// DefaultCredentialProviderPort is Agent Substrate k8s-credential-provider gRPC port (explicitly denied).
	DefaultCredentialProviderPort int32 = 9091

	// DefaultAtenetEgressPort is Agent Substrate atenet-egress proxy port.
	DefaultAtenetEgressPort int32 = 15001

	// DefaultAteAPIServerPort is Agent Substrate ate-api-server gRPC port.
	DefaultAteAPIServerPort int32 = 8443

	// DefaultDNSPort is standard cluster DNS port.
	DefaultDNSPort int32 = 53

	// LiveC08ProofStatusDeferred explicitly documents that live execution of Chromium 159
	// without --no-sandbox + /dev/shm: 512Mi + co-located :9443 CDP Broker inside an
	// ateworker-gvisor ActorTemplate is deferred to W4-P10 (no fabricated results).
	LiveC08ProofStatusDeferred = "deferred-to-W4-P10"

	// Internal labels and annotations applied to compiled browser sandbox resources.
	LabelComponent         = "kubeclaw.ai/component"
	LabelBrowserRole       = "kubeclaw.ai/browser-role"
	LabelOwningWorkload    = "kubeclaw.ai/owning-workload"
	LabelOwningNamespace   = "kubeclaw.ai/owning-namespace"
	LabelOwningSession     = "kubeclaw.ai/owning-session"
	LabelSandboxTopology   = "kubeclaw.ai/browser-topology"
	LabelSandboxClass      = substrate.LabelSandboxClass
	LabelTenant            = substrate.LabelTenant
	LabelWorkloadKey       = substrate.LabelWorkloadKey
	LabelWorkerPoolIso     = substrate.LabelWorkerPoolIsolation
	ComponentBrowserValue  = "browser-sandbox"
	BrowserRoleWorkerValue = "browser-workerpool"

	AnnotationLiveC08Proof   = "kubeclaw.ai/c08-live-actor-proof"
	AnnotationBrowserDigest  = "kubeclaw.ai/browser-spec-sha256"
	AnnotationSessionID      = "kubeclaw.ai/browser-session-id"
	AnnotationUserDataDir    = "kubeclaw.ai/browser-user-data-dir"
	AnnotationOwningSPIFFEID = "kubeclaw.ai/owning-actor-spiffe-id"
)

// ExplicitDeniedEgressCIDRs lists all internal, link-local, metadata, private, CGNAT, and
// IPv6 non-public CIDRs that browser egress MUST explicitly deny (ADR-008 / ADR-012 / C-06).
var ExplicitDeniedEgressCIDRs = []string{
	"169.254.169.254/32", // Cloud metadata endpoint
	"169.254.0.0/16",     // Link-local & cloud metadata
	"10.0.0.0/8",         // RFC 1918 / cluster pod/service CIDR
	"172.16.0.0/12",      // RFC 1918 / cluster pod/service CIDR
	"192.168.0.0/16",     // RFC 1918 / cluster pod/service CIDR
	"100.64.0.0/10",      // CGNAT (RFC 6598)
	"127.0.0.0/8",        // Loopback
	"fc00::/7",           // IPv6 ULA
	"fe80::/10",          // IPv6 link-local
	"::1/128",            // IPv6 loopback
}

// ExplicitDeniedServicePorts lists cluster-internal control-plane, model-gateway,
// credential-provider, and raw-CDP ports explicitly denied for browser outbound traffic.
var ExplicitDeniedServicePorts = []DeniedServiceTarget{
	{Name: "cloud-metadata", CIDRs: []string{"169.254.169.254/32", "169.254.0.0/16"}, Ports: []int32{80, 443}},
	{Name: "kubernetes-api", Hostnames: []string{"kubernetes.default.svc", "kubernetes.default.svc.cluster.local"}, Ports: []int32{DefaultK8sAPIPort, DefaultK8sAPISecurePort}},
	{Name: "model-gateway", Namespace: DefaultModelGatewayNamespace, Ports: []int32{DefaultModelGatewayPort, DefaultModelGatewayAdminPort}},
	{Name: "credential-provider", Namespace: SubstrateNamespace, Ports: []int32{DefaultCredentialProviderPort}},
	{Name: "raw-cdp", CIDRs: []string{"127.0.0.0/8", "::1/128"}, Ports: []int32{RawCDPPort}},
}

// ChromiumLauncherCommand is the exact Chromium container command (args follow as "$@").
var ChromiumLauncherCommand = []string{"/bin/sh", "-c", ChromiumLauncherScript, ChromiumLauncherName}

var brokerImageRegex = regexp.MustCompile(`^` + regexp.QuoteMeta(BrokerImageRepository) + `(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:([0-9a-f]{64})$`)

// PinnedBrokerImage returns the release-pinned broker image, or "" while the pin is unset.
func PinnedBrokerImage() string {
	if PinnedBrokerImageDigest == "" {
		return ""
	}
	return BrokerImageRepository + "@sha256:" + PinnedBrokerImageDigest
}

// validateBrokerImage requires the KubeClaw broker repository, a real-looking sha256 digest (never the
// empty-input digest) and, once the release pin is set, exactly that digest.
func validateBrokerImage(image string) error {
	m := brokerImageRegex.FindStringSubmatch(image)
	if m == nil {
		return auditViolation(fmt.Sprintf("cdp-broker image %q must be %s@sha256:<digest> (C-10)", image, BrokerImageRepository))
	}
	if m[1] == emptySHA256 {
		return auditViolation("cdp-broker image digest is the sha256 of empty input (placeholder digests are forbidden, C-10)")
	}
	if PinnedBrokerImageDigest != "" && m[1] != PinnedBrokerImageDigest {
		return auditViolation(fmt.Sprintf("cdp-broker image digest must equal the release pin %s (C-10)", PinnedBrokerImageDigest))
	}
	return nil
}

// ValidateReleaseReadiness fails until the signed CDP Broker release digest is pinned (C-10 follow-up).
func ValidateReleaseReadiness() error {
	if PinnedBrokerImageDigest == "" {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"CDP Broker release digest is not pinned (PinnedBrokerImageDigest is empty)",
			"publish and sign kubeclaw-cdp-broker, then set PinnedBrokerImageDigest (C-10)", nil,
		)
	}
	return validateBrokerImage(PinnedBrokerImage())
}
