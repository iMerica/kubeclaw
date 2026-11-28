package browser

import (
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

var (
	forbiddenMountSubstrings = []string{
		"/workspace",
		"/home/node/.openclaw",
		"docker.sock",
		"/var/run/docker",
		".ssh",
		".aws",
		".kube",
		".gnupg",
		"secret",
		"credential",
	}

	forbiddenEnvKeySubstrings = []string{
		"token",
		"secret",
		"password",
		"api_key",
		"apikey",
		"credential",
		"auth",
		"private_key",
		"signing_key",
	}

	secretLiteralPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-proj-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-live-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`),
		regexp.MustCompile(`\bghp_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgho_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY`),
		regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._-]{12,}`),
	}
)

// ValidateBrowserIsolationIntent verifies fail-closed that desired BrowserIsolationIntent
// does not weaken any ADR-012 / C-08 / NT-10 security invariant.
func ValidateBrowserIsolationIntent(policy *intent.BrowserIsolationIntent) error {
	if policy == nil {
		return nil
	}
	if policy.AllowNoSandbox {
		return auditViolation("tools.browserPolicy.allowNoSandbox must be false (ADR-012 / C-08 / NT-10)")
	}
	if !policy.SeparateSandbox {
		return auditViolation("tools.browserPolicy.separateSandbox must be true (ADR-012)")
	}
	if policy.WorkspaceAccess {
		return auditViolation("tools.browserPolicy.workspaceAccess must be false (zero /workspace mount, ADR-012)")
	}
	if policy.StateAccess {
		return auditViolation("tools.browserPolicy.stateAccess must be false (zero /home/node/.openclaw mount, ADR-012)")
	}
	if policy.CredentialAccess {
		return auditViolation("tools.browserPolicy.credentialAccess must be false (zero secrets in browser sandbox, ADR-012)")
	}
	if !policy.ReadOnlyRootFilesystem {
		return auditViolation("tools.browserPolicy.readOnlyRootFilesystem must be true (ADR-012 / NT-10)")
	}
	if !policy.RunAsNonRoot {
		return auditViolation("tools.browserPolicy.runAsNonRoot must be true (1000:1000, ADR-012 / NT-10)")
	}
	if !policy.DropAllCapabilities {
		return auditViolation("tools.browserPolicy.dropAllCapabilities must be true (capabilities.drop=[ALL], ADR-012 / NT-10)")
	}
	if policy.AllowPrivilegeEscalation {
		return auditViolation("tools.browserPolicy.allowPrivilegeEscalation must be false (ADR-012 / NT-10)")
	}
	if policy.AutomountServiceAccountToken {
		return auditViolation("tools.browserPolicy.automountServiceAccountToken must be false (ADR-012 / NT-10)")
	}
	if !policy.EgressFollowsNetworkPolicy {
		return auditViolation("tools.browserPolicy.egressFollowsNetworkPolicy must be true (ADR-012)")
	}
	return nil
}

// Browser sandbox container names. A browser workload contains exactly these two containers.
const (
	ChromiumContainerName = "chromium"
	BrokerContainerName   = "cdp-broker"
)

type mountBinding struct {
	volume   string
	path     string
	readOnly bool
}

// expectedContainerMounts is the exact volume binding per container (NT-10): Chromium gets dshm at
// /dev/shm, tmp (profile) at /tmp and the FIFO volume; the broker gets ONLY the FIFO volume and its
// read-only projected TLS volume (never the shared tmp that holds the Chromium profile).
var expectedActorContainerMounts = map[string][]mountBinding{
	ChromiumContainerName: {
		{DevShmVolumeName, DevShmMountPath, false},
		{TmpVolumeName, TmpMountPath, false},
		{CDPPipeVolumeName, CDPPipeMountPath, false},
	},
	BrokerContainerName: {
		{CDPPipeVolumeName, CDPPipeMountPath, false},
		{BrokerTLSVolumeName, BrokerTLSMountPath, true},
	},
}

// expectedPodContainerMounts is the ADR-016.2 standalone gVisor Pod binding: no secret or projected
// volume at all. The broker authenticates by capability URL (ADR-015) and mounts only the FIFOs.
var expectedPodContainerMounts = map[string][]mountBinding{
	ChromiumContainerName: expectedActorContainerMounts[ChromiumContainerName],
	BrokerContainerName:   {{CDPPipeVolumeName, CDPPipeMountPath, false}},
}

// allowedContainerEnv is the exact env allowlist per container (name -> required value).
var allowedContainerEnv = map[string]map[string]string{
	ChromiumContainerName: {"HOME": TmpMountPath, "XDG_CACHE_HOME": TmpMountPath, "XDG_CONFIG_HOME": TmpMountPath},
	BrokerContainerName:   {},
}

// forbiddenChromiumFlags lists sandbox-weakening or exposure-widening Chromium switches with an
// explicit audit reason. Every arg must ALSO match the exact allowlist in auditChromiumCommandAndArgs.
var forbiddenChromiumFlags = map[string]string{
	"no-sandbox":                     "disables the Chromium sandbox",
	"disable-setuid-sandbox":         "disables the setuid sandbox",
	"disable-seccomp-filter-sandbox": "disables the seccomp-BPF sandbox",
	"disable-namespace-sandbox":      "disables the namespace sandbox",
	"disable-gpu-sandbox":            "disables the GPU sandbox",
	"no-zygote":                      "disables the zygote (sandbox) process",
	"single-process":                 "collapses renderer isolation",
	"remote-allow-origins":           "widens DevTools Origin checks",
	"remote-debugging-port":          "opens a TCP DevTools listener reachable from page JavaScript (use --remote-debugging-pipe)",
	"remote-debugging-address":       "configures a TCP DevTools listener (use --remote-debugging-pipe)",
	"remote-debugging-socket-name":   "opens an abstract-socket DevTools listener",
	"remote-debugging-targets":       "configures remote DevTools target discovery",
	"disable-web-security":           "disables same-origin policy",
	"ignore-certificate-errors":      "disables TLS verification",
	"allow-running-insecure-content": "allows mixed content",
	"load-extension":                 "loads arbitrary extensions",
}

// AuditCompiledBrowser performs an exhaustive NT-10 / C-08 / C-10 static security audit
// over every resource in a CompiledBrowser bundle and fails closed on any violation.
func AuditCompiledBrowser(spec *CompiledBrowser) error {
	if spec == nil {
		return auditViolation("compiled browser spec must not be nil")
	}
	if !spec.Enabled {
		// Disabled browser must launch zero resources.
		if spec.Atespace != nil || spec.WorkerPool != nil || spec.ActorTemplate != nil ||
			spec.Actor != nil || spec.Pod != nil || spec.Service != nil || spec.ServiceAccount != nil ||
			spec.BrowserNetworkPolicy != nil || spec.WorkerNetworkPolicy != nil || spec.EgressPolicy != nil {
			return auditViolation("disabled browser spec (tools.browser=false) must contain zero resources")
		}
		return nil
	}

	if err := validateSessionSpec(spec.Session); err != nil {
		return err
	}

	var chromiumArgs, brokerArgs []string
	switch spec.Topology {
	case TopologySubstrateActor:
		if spec.Atespace == nil || spec.WorkerPool == nil || spec.ActorTemplate == nil || spec.Actor == nil {
			return auditViolation("substrate-actor topology requires Atespace, WorkerPool, ActorTemplate, and Actor")
		}
		if spec.Pod != nil || spec.ServiceAccount != nil {
			return auditViolation("substrate-actor topology must not emit standalone Pod or ServiceAccount")
		}
		if err := auditWorkerPool(spec.WorkerPool, spec.ActorTemplate.Resources); err != nil {
			return err
		}
		if err := AuditActorTemplate(spec.ActorTemplate); err != nil {
			return err
		}
		if spec.Actor.SandboxClass != GVisorSandboxClass {
			return auditViolation(fmt.Sprintf("browser Actor sandboxClass must be %q, got %q (never runc)", GVisorSandboxClass, spec.Actor.SandboxClass))
		}
		if spec.WorkerNetworkPolicy == nil {
			return auditViolation("substrate-actor topology requires WorkerPool egress NetworkPolicy (C-06 / ADR-008)")
		}
		if err := auditWorkerNetworkPolicy(spec.WorkerNetworkPolicy); err != nil {
			return err
		}
		workerSelector := selectLabels(spec.WorkerPool.Labels, ownership.LabelManagedBy, LabelTenant, LabelWorkloadKey, LabelSandboxClass, LabelBrowserRole)
		if spec.WorkerNetworkPolicy.Namespace != spec.WorkerPool.Namespace || spec.Actor.WorkerNamespace != spec.WorkerPool.Namespace ||
			!maps.Equal(spec.WorkerNetworkPolicy.Spec.PodSelector.MatchLabels, workerSelector) {
			return auditViolation("browser WorkerPool NetworkPolicy must select its compiled WorkerPool")
		}
		for _, c := range spec.ActorTemplate.Containers {
			switch c.Name {
			case ChromiumContainerName:
				chromiumArgs = c.Args
			case BrokerContainerName:
				brokerArgs = c.Args
			}
		}

	case TopologyRuntimeClassPod:
		if spec.Pod == nil || spec.ServiceAccount == nil {
			return auditViolation("runtimeclass-pod topology requires Pod and ServiceAccount")
		}
		if spec.ActorTemplate != nil || spec.Actor != nil || spec.WorkerPool != nil || spec.Atespace != nil || spec.WorkerNetworkPolicy != nil {
			return auditViolation("runtimeclass-pod topology must not emit Substrate Actor resources")
		}
		if spec.ServiceAccount.AutomountServiceAccountToken == nil || *spec.ServiceAccount.AutomountServiceAccountToken {
			return auditViolation("browser ServiceAccount must set automountServiceAccountToken=false (NT-10)")
		}
		if err := AuditPod(spec.Pod); err != nil {
			return err
		}
		for _, c := range spec.Pod.Spec.Containers {
			switch c.Name {
			case ChromiumContainerName:
				chromiumArgs = c.Args
			case BrokerContainerName:
				brokerArgs = c.Args
			}
		}

	default:
		return auditViolation(fmt.Sprintf("unsupported browser topology %q", spec.Topology))
	}

	if err := auditSessionBinding(spec.Session, chromiumArgs, brokerArgs); err != nil {
		return err
	}
	if err := AuditService(spec.Service); err != nil {
		return err
	}
	if err := AuditBrowserNetworkPolicy(spec.BrowserNetworkPolicy); err != nil {
		return err
	}
	tenant := sanitizeDNSLabel(spec.Session.OwningNamespace)
	workload := hashedDNSLabel(sanitizeDNSLabel(spec.Session.OwningWorkload), spec.Session.OwningWorkload, 63)
	subject := map[string]string{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelComponent:           ComponentBrowserValue,
		LabelOwningNamespace:     tenant,
		LabelOwningWorkload:      workload,
		LabelOwningSession:       hashedDNSLabel(sanitizeDNSLabel(spec.Session.SessionID), spec.Session.SessionID, 63),
	}
	if spec.BrowserNetworkPolicy.Namespace != spec.Service.Namespace ||
		!maps.Equal(spec.BrowserNetworkPolicy.Spec.PodSelector.MatchLabels, subject) || !maps.Equal(spec.Service.Spec.Selector, subject) {
		return auditViolation("browser NetworkPolicy and Service must select the compiled browser session")
	}
	if (spec.Pod != nil && (spec.Pod.Namespace != spec.Service.Namespace || !maps.Equal(selectLabels(spec.Pod.Labels, ownership.LabelManagedBy, LabelComponent, LabelOwningNamespace, LabelOwningWorkload, LabelOwningSession), subject))) ||
		(spec.Actor != nil && !maps.Equal(selectLabels(spec.Actor.Labels, ownership.LabelManagedBy, LabelComponent, LabelOwningNamespace, LabelOwningWorkload, LabelOwningSession), subject)) {
		return auditViolation("compiled browser workload must match its NetworkPolicy and Service")
	}
	client := map[string]string{ownership.LabelManagedBy: ownership.ManagedByValue, LabelTenant: tenant, LabelWorkloadKey: workload}
	for _, rule := range spec.BrowserNetworkPolicy.Spec.Ingress {
		for _, peer := range rule.From {
			if peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != spec.Session.OwningNamespace || !maps.Equal(peer.PodSelector.MatchLabels, client) {
				return auditViolation("browser NetworkPolicy ingress must match the owning workload selectors")
			}
		}
	}
	if err := AuditEgressPolicy(spec.EgressPolicy); err != nil {
		return err
	}

	return nil
}

func selectLabels(labels map[string]string, keys ...string) map[string]string {
	selected := make(map[string]string, len(keys))
	for _, key := range keys {
		if value := labels[key]; value != "" {
			selected[key] = value
		}
	}
	return selected
}

// auditSessionBinding cross-checks that container args are bound to THIS session's identity.
func auditSessionBinding(s SessionSpec, chromiumArgs, brokerArgs []string) error {
	if !slices.Contains(chromiumArgs, "--user-data-dir="+s.UserDataDir) {
		return auditViolation("chromium --user-data-dir must equal the session user-data-dir")
	}
	want := map[string]string{
		"session-id":         s.SessionID,
		"browser-context-id": s.BrowserContextID,
		"allowed-spiffe-id":  s.OwningSPIFFEID,
		"allowed-host":       s.BrokerHost,
	}
	for key, val := range want {
		if !slices.Contains(brokerArgs, "--"+key+"="+val) {
			return auditViolation(fmt.Sprintf("cdp-broker --%s must equal the session value", key))
		}
	}
	return nil
}

// AuditActorTemplate verifies every NT-10 / C-08 / C-10 invariant on a BrowserActorTemplate.
func AuditActorTemplate(tpl *BrowserActorTemplate) error {
	if tpl == nil {
		return auditViolation("browser ActorTemplate must not be nil")
	}
	if tpl.SandboxClass != GVisorSandboxClass {
		return auditViolation(fmt.Sprintf("browser ActorTemplate sandboxClass must be %q, got %q (never runc, NT-10)", GVisorSandboxClass, tpl.SandboxClass))
	}
	if tpl.AutomountServiceAccountToken {
		return auditViolation("browser ActorTemplate must set automountServiceAccountToken=false (NT-10)")
	}
	if tpl.EnableServiceLinks {
		return auditViolation("browser ActorTemplate must set enableServiceLinks=false")
	}
	if tpl.SnapshotConfig.PreferredFidelity != substrate.SnapshotFidelityNone || tpl.SnapshotConfig.GoldenSnapshot {
		return auditViolation("browser ActorTemplate must be ephemeral (SnapshotFidelityNone, GoldenSnapshot=false)")
	}
	if tpl.IngressPort != BrokerPort {
		return auditViolation(fmt.Sprintf("browser ActorTemplate ingress port must be %d, got %d (raw :9222 forbidden)", BrokerPort, tpl.IngressPort))
	}
	if len(tpl.IngressAllowedSPIFFEIDs) == 0 {
		return auditViolation("browser ActorTemplate must restrict ingress to owning session SPIFFE ID")
	}
	for _, id := range tpl.IngressAllowedSPIFFEIDs {
		if err := validateSPIFFEID(id); err != nil {
			return err
		}
	}

	if err := auditEphemeralVolumes(tpl.EphemeralVolumes); err != nil {
		return err
	}
	if tpl.BrokerTLS == nil || !reflect.DeepEqual(*tpl.BrokerTLS, *brokerTLSVolume()) {
		return auditViolation("browser ActorTemplate broker-tls must be exactly the read-only PodCertificate + ClusterTrustBundle projection (NT-10)")
	}

	names := make([]string, 0, len(tpl.Containers))
	for _, c := range tpl.Containers {
		names = append(names, c.Name)
	}
	if err := auditExactContainerSet("ActorTemplate", names); err != nil {
		return err
	}
	for _, c := range tpl.Containers {
		if err := auditActorContainer(c); err != nil {
			return err
		}
	}
	return nil
}

// auditExactContainerSet requires exactly one 'chromium' and one 'cdp-broker' container.
func auditExactContainerSet(kind string, names []string) error {
	if len(names) != 2 {
		return auditViolation(fmt.Sprintf("browser %s must contain exactly 2 containers (chromium, cdp-broker), got %d", kind, len(names)))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if n != ChromiumContainerName && n != BrokerContainerName {
			return auditViolation(fmt.Sprintf("unexpected container %q in browser %s", n, kind))
		}
		if seen[n] {
			return auditViolation(fmt.Sprintf("duplicate container %q in browser %s", n, kind))
		}
		seen[n] = true
	}
	return nil
}

// AuditPod verifies every NT-10 / C-08 / C-10 invariant on a standalone RuntimeClass:gvisor Pod.
func AuditPod(pod *corev1.Pod) error {
	if pod == nil {
		return auditViolation("browser Pod must not be nil")
	}
	if pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName != GVisorRuntimeClassName {
		got := ""
		if pod.Spec.RuntimeClassName != nil {
			got = *pod.Spec.RuntimeClassName
		}
		return auditViolation(fmt.Sprintf("browser Pod runtimeClassName must be %q, got %q (never runc, NT-10)", GVisorRuntimeClassName, got))
	}
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		return auditViolation("browser Pod must set automountServiceAccountToken=false (NT-10)")
	}
	if pod.Spec.EnableServiceLinks == nil || *pod.Spec.EnableServiceLinks {
		return auditViolation("browser Pod must set enableServiceLinks=false")
	}
	if pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC {
		return auditViolation("browser Pod must never enable hostNetwork/hostPID/hostIPC (NT-10)")
	}
	if pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace {
		return auditViolation("browser Pod must not share the process namespace (NT-10)")
	}
	if len(pod.Spec.InitContainers) != 0 {
		return auditViolation("browser Pod must not define initContainers (NT-10)")
	}
	if len(pod.Spec.EphemeralContainers) != 0 {
		return auditViolation("browser Pod must not define ephemeralContainers (NT-10)")
	}
	psc := pod.Spec.SecurityContext
	if psc == nil ||
		psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot ||
		psc.RunAsUser == nil || *psc.RunAsUser != NonRootUID ||
		psc.RunAsGroup == nil || *psc.RunAsGroup != NonRootGID {
		return auditViolation("browser Pod must enforce pod-level runAsNonRoot=true, 1000:1000 (NT-10)")
	}
	if psc.SeccompProfile == nil || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return auditViolation("browser Pod must set seccompProfile.type=RuntimeDefault (never Unconfined, NT-10)")
	}
	if psc.AppArmorProfile != nil && psc.AppArmorProfile.Type == corev1.AppArmorProfileTypeUnconfined {
		return auditViolation("browser Pod must not set AppArmor Unconfined (NT-10)")
	}
	if len(psc.Sysctls) != 0 {
		return auditViolation("browser Pod must not set sysctls (NT-10)")
	}
	if pod.Labels["atenet.ate.dev/egress-routing"] != "enforced" {
		return auditViolation("alternative RuntimeClass:gvisor Pod must assert atenet-egress routing label (ADR-012 / C-08)")
	}

	if err := auditPodVolumes(pod.Spec.Volumes); err != nil {
		return err
	}

	names := make([]string, 0, len(pod.Spec.Containers))
	for _, c := range pod.Spec.Containers {
		names = append(names, c.Name)
	}
	if err := auditExactContainerSet("Pod", names); err != nil {
		return err
	}
	for _, c := range pod.Spec.Containers {
		if err := auditPodContainer(c); err != nil {
			return err
		}
	}
	return nil
}

// AuditService ensures the browser Service exposes ONLY :9443 on ClusterIP and never :9222.
func AuditService(svc *corev1.Service) error {
	if svc == nil {
		return auditViolation("browser Service must not be nil")
	}
	if svc.Spec.Type != corev1.ServiceTypeClusterIP {
		return auditViolation(fmt.Sprintf("browser Service must be ClusterIP, got %q (never LoadBalancer/NodePort)", svc.Spec.Type))
	}
	if len(svc.Spec.Selector) == 0 || len(svc.Spec.ExternalIPs) != 0 {
		return auditViolation("browser Service must have a non-empty selector and no externalIPs")
	}
	if len(svc.Spec.Ports) != 1 {
		return auditViolation(fmt.Sprintf("browser Service must expose exactly one port (%d), got %d", BrokerPort, len(svc.Spec.Ports)))
	}
	p := svc.Spec.Ports[0]
	if p.Port != BrokerPort || p.TargetPort.Type != intstr.Int || p.TargetPort.IntVal != BrokerPort || p.NodePort != 0 {
		return auditViolation(fmt.Sprintf("browser Service must expose only port %d (got port=%d targetPort=%s; raw :9222 forbidden, NT-10)", BrokerPort, p.Port, p.TargetPort.String()))
	}
	return nil
}

type npPort struct {
	proto corev1.Protocol
	port  int32
}

type npDest struct {
	name      string
	namespace string
	pods      map[string]string
	ports     []npPort
}

var (
	npDestDNS = npDest{
		name: "cluster DNS", namespace: "kube-system",
		pods:  map[string]string{"k8s-app": "kube-dns"},
		ports: []npPort{{corev1.ProtocolUDP, DefaultDNSPort}, {corev1.ProtocolTCP, DefaultDNSPort}},
	}
	npDestAtenetEgress = npDest{
		name: "atenet-egress", namespace: SubstrateNamespace,
		pods:  map[string]string{"app.kubernetes.io/name": "atenet-egress"},
		ports: []npPort{{corev1.ProtocolTCP, DefaultAtenetEgressPort}},
	}
	npDestAteAPI = npDest{
		name: "ate-api-server", namespace: SubstrateNamespace,
		pods:  map[string]string{"app.kubernetes.io/name": "ate-api-server"},
		ports: []npPort{{corev1.ProtocolTCP, DefaultAteAPIServerPort}},
	}

	browserEgressDests = []npDest{npDestDNS, npDestAtenetEgress}
	workerEgressDests  = []npDest{npDestDNS, npDestAtenetEgress, npDestAteAPI}

	alwaysForbiddenEgressPorts = []int32{
		DefaultModelGatewayPort, DefaultModelGatewayAdminPort, DefaultCredentialProviderPort,
		DefaultK8sAPISecurePort, RawCDPPort,
	}
)

// auditNPPort validates a single NetworkPolicyPort: explicit numeric port, no EndPort range, TCP/UDP.
func auditNPPort(kind string, p networkingv1.NetworkPolicyPort) (npPort, error) {
	if p.Port == nil {
		return npPort{}, auditViolation(fmt.Sprintf("%s NetworkPolicy port must be explicit (nil port = all ports)", kind))
	}
	if p.Port.Type != intstr.Int {
		return npPort{}, auditViolation(fmt.Sprintf("%s NetworkPolicy named port %q is forbidden (must be numeric)", kind, p.Port.StrVal))
	}
	if p.EndPort != nil {
		return npPort{}, auditViolation(fmt.Sprintf("%s NetworkPolicy port ranges (endPort) are forbidden", kind))
	}
	proto := corev1.ProtocolTCP
	if p.Protocol != nil {
		proto = *p.Protocol
	}
	if proto != corev1.ProtocolTCP && proto != corev1.ProtocolUDP {
		return npPort{}, auditViolation(fmt.Sprintf("%s NetworkPolicy protocol %q is forbidden", kind, proto))
	}
	return npPort{proto: proto, port: p.Port.IntVal}, nil
}

// exactNamespaceName returns the namespace named by a selector that pins exactly
// kubernetes.io/metadata.name and nothing else.
func exactNamespaceName(sel *metav1.LabelSelector) (string, bool) {
	if sel == nil || len(sel.MatchExpressions) != 0 || len(sel.MatchLabels) != 1 {
		return "", false
	}
	ns, ok := sel.MatchLabels["kubernetes.io/metadata.name"]
	return ns, ok && ns != ""
}

// auditEgressRules enforces an exact (namespace, podSelector, ports) destination allowlist.
func auditEgressRules(kind string, rules []networkingv1.NetworkPolicyEgressRule, allowed []npDest) error {
	for _, rule := range rules {
		if len(rule.To) == 0 {
			return auditViolation(fmt.Sprintf("%s NetworkPolicy egress must never allow unrestricted destinations", kind))
		}
		if len(rule.Ports) == 0 {
			return auditViolation(fmt.Sprintf("%s NetworkPolicy egress must specify explicit ports (empty = all ports)", kind))
		}
		ports := make([]npPort, 0, len(rule.Ports))
		for _, p := range rule.Ports {
			np, err := auditNPPort(kind, p)
			if err != nil {
				return err
			}
			if slices.Contains(alwaysForbiddenEgressPorts, np.port) {
				return auditViolation(fmt.Sprintf("%s NetworkPolicy egress port %d is forbidden (model-gateway/credential-provider/k8s-api/raw-cdp denied)", kind, np.port))
			}
			ports = append(ports, np)
		}
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				return auditViolation(fmt.Sprintf("%s NetworkPolicy egress must not allow direct IPBlock egress (must route via atenet-egress)", kind))
			}
			ns, ok := exactNamespaceName(peer.NamespaceSelector)
			if !ok {
				return auditViolation(fmt.Sprintf("%s NetworkPolicy egress must pin namespaceSelector to exactly kubernetes.io/metadata.name", kind))
			}
			if peer.PodSelector == nil || len(peer.PodSelector.MatchExpressions) != 0 || len(peer.PodSelector.MatchLabels) == 0 {
				return auditViolation(fmt.Sprintf("%s NetworkPolicy egress must pin a non-empty podSelector (empty selects every pod in %q)", kind, ns))
			}
			var dest *npDest
			for i := range allowed {
				if allowed[i].namespace == ns && maps.Equal(allowed[i].pods, peer.PodSelector.MatchLabels) {
					dest = &allowed[i]
					break
				}
			}
			if dest == nil {
				return auditViolation(fmt.Sprintf("%s NetworkPolicy egress destination %q %v is not allowlisted", kind, ns, peer.PodSelector.MatchLabels))
			}
			for _, p := range ports {
				if !slices.Contains(dest.ports, p) {
					return auditViolation(fmt.Sprintf("%s NetworkPolicy egress port %s/%d is not permitted to %s", kind, p.proto, p.port, dest.name))
				}
			}
		}
	}
	return nil
}

// AuditBrowserNetworkPolicy ensures strict default-deny ingress (owning session -> :9443 only)
// and egress (DNS + atenet-egress only, never raw metadata/cluster/API/model-gateway/credential-provider).
func AuditBrowserNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if np == nil {
		return auditViolation("browser NetworkPolicy must not be nil")
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) ||
		!slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return auditViolation("browser NetworkPolicy must enforce both Ingress and Egress PolicyTypes (NT-10)")
	}
	if len(np.Spec.PodSelector.MatchLabels) == 0 || len(np.Spec.PodSelector.MatchExpressions) != 0 {
		return auditViolation("browser NetworkPolicy must select the browser pods explicitly")
	}
	if len(np.Spec.Ingress) == 0 {
		return auditViolation("browser NetworkPolicy must define owning-session ingress rule to :9443")
	}
	for _, rule := range np.Spec.Ingress {
		if len(rule.From) == 0 {
			return auditViolation("browser NetworkPolicy ingress rule must restrict 'from' to owning session (never allow-all)")
		}
		for _, peer := range rule.From {
			if peer.IPBlock != nil {
				return auditViolation("browser NetworkPolicy ingress must match owning session podSelector, not IPBlock")
			}
			if _, ok := exactNamespaceName(peer.NamespaceSelector); !ok ||
				peer.PodSelector == nil || len(peer.PodSelector.MatchExpressions) != 0 || len(peer.PodSelector.MatchLabels) == 0 {
				return auditViolation("browser NetworkPolicy ingress must scope both namespaceSelector and podSelector to owning session")
			}
		}
		if len(rule.Ports) == 0 {
			return auditViolation("browser NetworkPolicy ingress must explicitly restrict ports to :9443")
		}
		for _, p := range rule.Ports {
			np, err := auditNPPort("browser", p)
			if err != nil {
				return err
			}
			if np.port != BrokerPort || np.proto != corev1.ProtocolTCP {
				return auditViolation(fmt.Sprintf("browser NetworkPolicy ingress may only allow TCP port %d (raw :9222 forbidden, NT-10)", BrokerPort))
			}
		}
	}
	return auditEgressRules("browser", np.Spec.Egress, browserEgressDests)
}

func auditWorkerNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return auditViolation("browser WorkerPool NetworkPolicy must enforce Egress PolicyType (C-06)")
	}
	if len(np.Spec.PodSelector.MatchLabels) == 0 || len(np.Spec.PodSelector.MatchExpressions) != 0 {
		return auditViolation("browser WorkerPool NetworkPolicy must select the worker pods explicitly")
	}
	return auditEgressRules("browser WorkerPool", np.Spec.Egress, workerEgressDests)
}

func auditActorContainer(c BrowserActorContainer) error {
	if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
		return err
	}
	if err := auditSecurityContext(c.Name, c.SecurityContext); err != nil {
		return err
	}
	if err := auditMounts(c.Name, c.VolumeMounts, expectedActorContainerMounts); err != nil {
		return err
	}
	names := make([]string, 0, len(c.Env))
	values := make([]string, 0, len(c.Env))
	for _, ev := range c.Env {
		if err := auditEnvPair(c.Name, ev.Name, ev.Value); err != nil {
			return err
		}
		names = append(names, ev.Name)
		values = append(values, ev.Value)
	}
	if err := auditEnvAllowlist(c.Name, names, values); err != nil {
		return err
	}
	return auditContainerCommandArgsPorts(c.Name, c.Image, c.Command, c.Args, c.Ports)
}

func auditContainerCommandArgsPorts(name, image string, command, args []string, ports []corev1.ContainerPort) error {
	switch name {
	case ChromiumContainerName:
		return auditChromiumCommandAndArgs(image, command, args, ports)
	case BrokerContainerName:
		if len(command) != 0 {
			return auditViolation(fmt.Sprintf("cdp-broker must use the digest-pinned image entrypoint (command override %v forbidden)", command))
		}
		if err := validateBrokerImage(image); err != nil {
			return err
		}
		return auditBrokerArgsAndPorts(args, ports)
	default:
		return auditViolation(fmt.Sprintf("unexpected container %q in browser sandbox", name))
	}
}

func auditEnvAllowlist(container string, names, values []string) error {
	allowed := allowedContainerEnv[container]
	seen := map[string]bool{}
	for i, n := range names {
		want, ok := allowed[n]
		if !ok {
			return auditViolation(fmt.Sprintf("container %q env %q is not on the browser env allowlist (NT-10)", container, n))
		}
		if values[i] != want {
			return auditViolation(fmt.Sprintf("container %q env %q must equal %q", container, n, want))
		}
		if seen[n] {
			return auditViolation(fmt.Sprintf("container %q duplicate env %q", container, n))
		}
		seen[n] = true
	}
	return nil
}

func auditPodContainer(c corev1.Container) error {
	if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
		return err
	}
	if len(c.EnvFrom) > 0 {
		return auditViolation(fmt.Sprintf("browser container %q must never use envFrom (zero credentials, NT-10)", c.Name))
	}
	if len(c.VolumeDevices) > 0 {
		return auditViolation(fmt.Sprintf("browser container %q must not use volumeDevices (NT-10)", c.Name))
	}
	if c.Lifecycle != nil {
		return auditViolation(fmt.Sprintf("browser container %q must not define lifecycle hooks (NT-10)", c.Name))
	}
	if c.SecurityContext == nil {
		return auditViolation(fmt.Sprintf("browser container %q missing SecurityContext (NT-10)", c.Name))
	}
	if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
		return auditViolation(fmt.Sprintf("browser container %q must never run privileged (NT-10)", c.Name))
	}
	if c.SecurityContext.ProcMount != nil && *c.SecurityContext.ProcMount != corev1.DefaultProcMount {
		return auditViolation(fmt.Sprintf("browser container %q must use the default procMount (NT-10)", c.Name))
	}
	if c.SecurityContext.AppArmorProfile != nil && c.SecurityContext.AppArmorProfile.Type == corev1.AppArmorProfileTypeUnconfined {
		return auditViolation(fmt.Sprintf("browser container %q must not set AppArmor Unconfined (NT-10)", c.Name))
	}
	var drop, add []string
	if c.SecurityContext.Capabilities != nil {
		for _, cap := range c.SecurityContext.Capabilities.Drop {
			drop = append(drop, string(cap))
		}
		for _, cap := range c.SecurityContext.Capabilities.Add {
			add = append(add, string(cap))
		}
	}
	var seccompType corev1.SeccompProfileType
	if c.SecurityContext.SeccompProfile != nil {
		seccompType = c.SecurityContext.SeccompProfile.Type
	}
	sc := BrowserContainerSecurityContext{
		RunAsNonRoot:             c.SecurityContext.RunAsNonRoot != nil && *c.SecurityContext.RunAsNonRoot,
		AllowPrivilegeEscalation: c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation,
		ReadOnlyRootFilesystem:   c.SecurityContext.ReadOnlyRootFilesystem != nil && *c.SecurityContext.ReadOnlyRootFilesystem,
		CapabilitiesDrop:         drop,
		CapabilitiesAdd:          add,
		SeccompProfileType:       seccompType,
	}
	if c.SecurityContext.RunAsUser != nil {
		sc.RunAsUser = *c.SecurityContext.RunAsUser
	}
	if c.SecurityContext.RunAsGroup != nil {
		sc.RunAsGroup = *c.SecurityContext.RunAsGroup
	}
	if err := auditSecurityContext(c.Name, sc); err != nil {
		return err
	}

	mounts := make([]substrate.VolumeMount, 0, len(c.VolumeMounts))
	for _, vm := range c.VolumeMounts {
		if vm.SubPath != "" || vm.SubPathExpr != "" || vm.MountPropagation != nil {
			return auditViolation(fmt.Sprintf("browser container %q mount %q must not use subPath or mountPropagation", c.Name, vm.Name))
		}
		mounts = append(mounts, substrate.VolumeMount{Name: vm.Name, MountPath: vm.MountPath, ReadOnly: vm.ReadOnly})
	}
	if err := auditMounts(c.Name, mounts, expectedPodContainerMounts); err != nil {
		return err
	}

	names := make([]string, 0, len(c.Env))
	values := make([]string, 0, len(c.Env))
	for _, ev := range c.Env {
		if ev.ValueFrom != nil {
			return auditViolation(fmt.Sprintf("browser container %q env %q must not use valueFrom (Secret/ConfigMap/field/resource refs forbidden, NT-10)", c.Name, ev.Name))
		}
		if err := auditEnvPair(c.Name, ev.Name, ev.Value); err != nil {
			return err
		}
		names = append(names, ev.Name)
		values = append(values, ev.Value)
	}
	if err := auditEnvAllowlist(c.Name, names, values); err != nil {
		return err
	}
	return auditContainerCommandArgsPorts(c.Name, c.Image, c.Command, c.Args, c.Ports)
}

// parseFlagName strips up to two leading dashes and lowercases the switch name (Chromium accepts
// both -flag and --flag, and switch names are matched case-insensitively for this audit).
func parseFlagName(arg string) (string, bool) {
	if !strings.HasPrefix(arg, "-") {
		return "", false
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
	name, _, _ := strings.Cut(trimmed, "=")
	return strings.ToLower(name), true
}

func validUserDataDir(dir string) bool {
	if dir != filepath.Clean(dir) || !strings.HasPrefix(dir, TmpMountPath+"/") {
		return false
	}
	leaf := strings.TrimPrefix(dir, TmpMountPath+"/")
	return leaf != "" && leaf != "." && leaf != ".." && spiffePathSegmentRegex.MatchString(leaf)
}

// auditChromiumCommandAndArgs enforces an EXACT Chromium arg allowlist: each permitted switch appears
// once, in canonical `--name[=value]` form. Anything else (single-dash, space-separated values,
// duplicates/last-wins overrides, positional args, unknown switches) is rejected.
func auditChromiumCommandAndArgs(image string, command, args []string, ports []corev1.ContainerPort) error {
	if image != PinnedChromiumImage {
		return auditViolation(fmt.Sprintf("chromium container image must be exactly %s, got %q (NT-10 / C-10)", PinnedChromiumImage, image))
	}
	if !slices.Equal(command, ChromiumLauncherCommand) {
		return auditViolation(fmt.Sprintf("chromium command must be exactly the FIFO launcher for --remote-debugging-pipe (never run.sh, never a TCP listener), got %v (NT-10)", command))
	}
	if len(ports) > 0 {
		return auditViolation("chromium container must not declare any containerPorts (no DevTools TCP listener, NT-10)")
	}

	seen := map[string]bool{}
	for _, arg := range args {
		if containsSecretLiteral(arg) {
			return auditViolation("chromium args contain secret-like literal (NT-10)")
		}
		if strings.Contains(strings.ToLower(arg), "run.sh") {
			return auditViolation(fmt.Sprintf("forbidden wrapper %q in chromium args (NT-10)", arg))
		}
		name, isFlag := parseFlagName(arg)
		if !isFlag {
			return auditViolation(fmt.Sprintf("positional chromium arg %q is forbidden (NT-10)", arg))
		}
		if reason, bad := forbiddenChromiumFlags[name]; bad {
			return auditViolation(fmt.Sprintf("forbidden flag %q in chromium args: %s (NT-10 / C-08)", arg, reason))
		}
		if seen[name] {
			return auditViolation(fmt.Sprintf("duplicate chromium switch %q (last-wins overrides forbidden, NT-10)", name))
		}
		seen[name] = true
		switch {
		case arg == "--disable-gpu":
		case arg == "--remote-debugging-pipe":
		case strings.HasPrefix(arg, "--user-data-dir="):
			if !validUserDataDir(strings.TrimPrefix(arg, "--user-data-dir=")) {
				return auditViolation(fmt.Sprintf("chromium --user-data-dir %q must be a single isolated subdirectory under /tmp", arg))
			}
		default:
			return auditViolation(fmt.Sprintf("chromium arg %q is not on the exact allowlist (NT-10)", arg))
		}
	}
	if !seen["remote-debugging-pipe"] {
		return auditViolation("chromium args must serve CDP only over --remote-debugging-pipe (NT-10)")
	}
	if !seen["user-data-dir"] {
		return auditViolation("chromium args must set an isolated per-session --user-data-dir under /tmp (ADR-012)")
	}
	return nil
}

// Broker flags: fixed singletons with required exact values, required singletons with free values,
// and repeatable list flags. Every arg must be `--key=value` with a known lowercase key.
var (
	brokerFixedFlags = map[string]string{
		"listen":       fmt.Sprintf("0.0.0.0:%d", BrokerPort),
		"cdp-pipe-dir": CDPPipeMountPath,
		"require-auth": "true",
	}
	brokerRequiredFlags   = []string{"session-id", "browser-context-id", "allowed-host", "allowed-spiffe-id", "capability-sha256"}
	brokerRepeatableFlags = []string{"allowed-origin", "allowed-target-host"}
)

func auditBrokerArgsAndPorts(args []string, ports []corev1.ContainerPort) error {
	if len(ports) != 1 || ports[0].ContainerPort != BrokerPort || ports[0].HostPort != 0 || ports[0].HostIP != "" ||
		(ports[0].Protocol != "" && ports[0].Protocol != corev1.ProtocolTCP) {
		return auditViolation(fmt.Sprintf("cdp-broker container must expose only TCP port %d without hostPort (NT-10)", BrokerPort))
	}
	seen := map[string]int{}
	for _, arg := range args {
		if containsSecretLiteral(arg) {
			return auditViolation("cdp-broker args must not contain inline secret literals (NT-10)")
		}
		if !strings.HasPrefix(arg, "--") || strings.HasPrefix(arg, "---") {
			return auditViolation(fmt.Sprintf("cdp-broker arg %q must use canonical --key=value form", arg))
		}
		key, val, hasVal := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !hasVal || val == "" || strings.ContainsAny(val, " \t\r\n") {
			return auditViolation(fmt.Sprintf("cdp-broker arg %q must use canonical --key=value form", arg))
		}
		seen[key]++
		if key == "capability-sha256" && !capabilityDigestRegex.MatchString(val) {
			return auditViolation("cdp-broker --capability-sha256 must be a lowercase hex SHA-256 (never the capability itself)")
		}
		if want, fixed := brokerFixedFlags[key]; fixed {
			if val != want {
				return auditViolation(fmt.Sprintf("cdp-broker --%s must be %q, got %q", key, want, val))
			}
		} else if !slices.Contains(brokerRequiredFlags, key) && !slices.Contains(brokerRepeatableFlags, key) {
			return auditViolation(fmt.Sprintf("cdp-broker arg %q is not on the allowlist", arg))
		}
		if seen[key] > 1 && !slices.Contains(brokerRepeatableFlags, key) {
			return auditViolation(fmt.Sprintf("duplicate cdp-broker flag --%s (last-wins overrides forbidden)", key))
		}
	}
	for key := range brokerFixedFlags {
		if seen[key] != 1 {
			return auditViolation("cdp-broker must listen on :9443, use the cdp-pipe FIFOs, and enforce --require-auth=true")
		}
	}
	for _, key := range brokerRequiredFlags {
		if seen[key] != 1 {
			return auditViolation(fmt.Sprintf("cdp-broker must set exactly one --%s", key))
		}
	}
	return nil
}

func auditEphemeralVolumes(vols []BrowserEphemeralVolume) error {
	if len(vols) != 3 {
		return auditViolation("browser sandbox must define exactly the tmp (256Mi), dshm (512Mi Memory) and cdp-pipe (1Mi Memory) ephemeral volumes")
	}
	seen := map[string]bool{}
	for _, v := range vols {
		if seen[v.Name] {
			return auditViolation(fmt.Sprintf("duplicate browser ephemeral volume %q", v.Name))
		}
		seen[v.Name] = true
		switch v.Name {
		case TmpVolumeName:
			if v.MountPath != TmpMountPath || v.Medium != corev1.StorageMediumDefault || v.SizeBytes != TmpSizeLimitBytes || v.SizeLimit != TmpSizeLimit {
				return auditViolation(fmt.Sprintf("browser tmp volume must be %s at /tmp, got path=%q medium=%q size=%s", TmpSizeLimit, v.MountPath, v.Medium, v.SizeLimit))
			}
		case DevShmVolumeName:
			if v.MountPath != DevShmMountPath || v.Medium != corev1.StorageMediumMemory || v.SizeBytes != DevShmSizeLimitBytes || v.SizeLimit != DevShmSizeLimit {
				return auditViolation(fmt.Sprintf("browser dshm volume must be Memory %s at /dev/shm, got path=%q medium=%q size=%s", DevShmSizeLimit, v.MountPath, v.Medium, v.SizeLimit))
			}
		case CDPPipeVolumeName:
			if v.MountPath != CDPPipeMountPath || v.Medium != corev1.StorageMediumMemory || v.SizeBytes != CDPPipeSizeLimitBytes || v.SizeLimit != CDPPipeSizeLimit {
				return auditViolation(fmt.Sprintf("browser cdp-pipe volume must be Memory %s at %s", CDPPipeSizeLimit, CDPPipeMountPath))
			}
		default:
			return auditViolation(fmt.Sprintf("unexpected ephemeral volume %q (%q) in browser sandbox (only tmp, dshm and cdp-pipe permitted, NT-10)", v.Name, v.MountPath))
		}
	}
	return nil
}

func auditPodVolumes(vols []corev1.Volume) error {
	if len(vols) != 3 {
		return auditViolation("browser Pod must define exactly the tmp, dshm and cdp-pipe emptyDir volumes (no Secret, projected or other source, ADR-016.2)")
	}
	seen := map[string]bool{}
	for _, v := range vols {
		if seen[v.Name] {
			return auditViolation(fmt.Sprintf("duplicate browser Pod volume %q", v.Name))
		}
		seen[v.Name] = true
		other := v.VolumeSource
		other.EmptyDir = nil
		if v.EmptyDir == nil || !reflect.DeepEqual(other, corev1.VolumeSource{}) {
			return auditViolation(fmt.Sprintf("browser Pod volume %q must be emptyDir only (zero hostPath/Secret/PVC/CSI/NFS/downwardAPI/etc., NT-10)", v.Name))
		}
		if v.EmptyDir.SizeLimit == nil {
			return auditViolation(fmt.Sprintf("browser Pod volume %q must be a size-bounded emptyDir", v.Name))
		}
		switch v.Name {
		case TmpVolumeName:
			if v.EmptyDir.Medium != corev1.StorageMediumDefault || v.EmptyDir.SizeLimit.Value() != TmpSizeLimitBytes {
				return auditViolation(fmt.Sprintf("browser Pod /tmp emptyDir must be %s, got %s", TmpSizeLimit, v.EmptyDir.SizeLimit.String()))
			}
		case DevShmVolumeName:
			if v.EmptyDir.Medium != corev1.StorageMediumMemory || v.EmptyDir.SizeLimit.Value() != DevShmSizeLimitBytes {
				return auditViolation(fmt.Sprintf("browser Pod /dev/shm emptyDir must be Memory %s", DevShmSizeLimit))
			}
		case CDPPipeVolumeName:
			if v.EmptyDir.Medium != corev1.StorageMediumMemory || v.EmptyDir.SizeLimit.Value() != CDPPipeSizeLimitBytes {
				return auditViolation(fmt.Sprintf("browser Pod cdp-pipe emptyDir must be Memory %s", CDPPipeSizeLimit))
			}
		default:
			return auditViolation(fmt.Sprintf("unexpected Pod volume %q in browser sandbox (NT-10)", v.Name))
		}
	}
	return nil
}

// auditMounts requires the container's mounts to equal its expected (volume, path) bindings exactly.
func auditMounts(containerName string, mounts []substrate.VolumeMount, expected map[string][]mountBinding) error {
	for _, m := range mounts {
		lower := strings.ToLower(m.MountPath)
		for _, bad := range forbiddenMountSubstrings {
			if strings.Contains(lower, bad) {
				return auditViolation(fmt.Sprintf("container %q has forbidden mount %q (%s, ADR-012 / NT-10)", containerName, m.MountPath, bad))
			}
		}
	}
	want := expected[containerName]
	if len(mounts) != len(want) {
		return auditViolation(fmt.Sprintf("container %q must mount exactly %v (NT-10)", containerName, want))
	}
	got := map[mountBinding]bool{}
	for _, m := range mounts {
		b := mountBinding{volume: m.Name, path: m.MountPath, readOnly: m.ReadOnly}
		if got[b] || !slices.Contains(want, b) {
			return auditViolation(fmt.Sprintf("container %q has unexpected mount %q -> %q (only %v permitted, NT-10)", containerName, m.Name, m.MountPath, want))
		}
		got[b] = true
	}
	return nil
}

// AuditEgressPolicy ensures default-deny, zero credential injection, and explicit internal denies.
func AuditEgressPolicy(ep *BrowserEgressPolicy) error {
	if ep == nil {
		return auditViolation("browser EgressPolicy must not be nil")
	}
	if ep.DefaultAction != "deny" {
		return auditViolation(fmt.Sprintf("browser EgressPolicy defaultAction must be 'deny', got %q", ep.DefaultAction))
	}
	if ep.CredentialRulesCount != 0 {
		return auditViolation("browser EgressPolicy must carry zero credential injection rules (ADR-012)")
	}
	for _, requiredCIDR := range []string{
		"169.254.169.254/32",
		"169.254.0.0/16",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
		"fe80::/10",
	} {
		if !slices.Contains(ep.ExplicitDeniedCIDRs, requiredCIDR) {
			return auditViolation(fmt.Sprintf("browser EgressPolicy missing explicit deny CIDR %q", requiredCIDR))
		}
	}

	requiredServices := map[string]bool{
		"cloud-metadata":      false,
		"kubernetes-api":      false,
		"model-gateway":       false,
		"credential-provider": false,
	}
	for _, ds := range ep.ExplicitDeniedServices {
		if _, tracked := requiredServices[ds.Name]; tracked {
			requiredServices[ds.Name] = true
		}
	}
	for name, ok := range requiredServices {
		if !ok {
			return auditViolation(fmt.Sprintf("browser EgressPolicy missing explicit deny for %q", name))
		}
	}
	return nil
}

func auditWorkerPool(pool *substrate.WorkerPool, actorRes substrate.ActorResourceRequirements) error {
	if err := bootstrap.ValidateImageReference(pool.WorkerImage, true); err != nil {
		return err
	}
	if len(pool.SandboxClasses) != 1 || pool.SandboxClasses[0].Name != GVisorSandboxClass {
		return auditViolation("browser WorkerPool must use exclusively gvisor SandboxClass (never runc)")
	}
	minMem := actorRes.MemoryBytes + MinWorkerPoolMemoryPaddingBytes
	if pool.MemoryLimitBytes < minMem {
		return auditViolation(fmt.Sprintf("browser WorkerPool memory (%d) must be >= actor memory + 256 MiB (%d) (C-06)", pool.MemoryLimitBytes, minMem))
	}
	return nil
}

func auditSecurityContext(containerName string, sc BrowserContainerSecurityContext) error {
	if !sc.RunAsNonRoot || sc.RunAsUser != NonRootUID || sc.RunAsGroup != NonRootGID {
		return auditViolation(fmt.Sprintf("container %q must run as non-root %d:%d (got nonRoot=%v %d:%d, NT-10)",
			containerName, NonRootUID, NonRootGID, sc.RunAsNonRoot, sc.RunAsUser, sc.RunAsGroup))
	}
	if sc.AllowPrivilegeEscalation {
		return auditViolation(fmt.Sprintf("container %q must set allowPrivilegeEscalation=false (NT-10)", containerName))
	}
	if !sc.ReadOnlyRootFilesystem {
		return auditViolation(fmt.Sprintf("container %q must set readOnlyRootFilesystem=true (NT-10)", containerName))
	}
	if len(sc.CapabilitiesAdd) > 0 {
		return auditViolation(fmt.Sprintf("container %q must not add any Linux capabilities (%v forbidden, including CAP_SYS_ADMIN, NT-10)", containerName, sc.CapabilitiesAdd))
	}
	hasDropAll := false
	for _, cap := range sc.CapabilitiesDrop {
		if strings.EqualFold(cap, "ALL") {
			hasDropAll = true
			break
		}
	}
	if !hasDropAll {
		return auditViolation(fmt.Sprintf("container %q must drop ALL capabilities (NT-10)", containerName))
	}
	if sc.SeccompProfileType == corev1.SeccompProfileTypeUnconfined || sc.SeccompProfileType != corev1.SeccompProfileTypeRuntimeDefault {
		return auditViolation(fmt.Sprintf("container %q must use seccompProfile=RuntimeDefault (got %q; Unconfined forbidden, NT-10)", containerName, sc.SeccompProfileType))
	}
	return nil
}

func auditEnvPair(containerName, key, val string) error {
	if containsSecretLiteral(val) || containsSecretLiteral(key) {
		return auditViolation(fmt.Sprintf("container %q env %q contains secret-like literal (NT-10)", containerName, key))
	}
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	for _, frag := range forbiddenEnvKeySubstrings {
		if strings.Contains(lowerKey, frag) {
			return auditViolation(fmt.Sprintf("container %q must not receive credential env %q (ADR-012 / NT-10)", containerName, key))
		}
	}
	return nil
}

func validateSessionSpec(s SessionSpec) error {
	if err := validateSessionID(s.SessionID); err != nil {
		return err
	}
	if strings.TrimSpace(s.BrowserContextID) == "" {
		return auditViolation("browser session missing isolated browserContextId")
	}
	cleanedDir := filepath.Clean(s.UserDataDir)
	if !strings.HasPrefix(cleanedDir, TmpMountPath+"/") {
		return auditViolation(fmt.Sprintf("browser session user-data-dir %q must live in isolated /tmp subdirectory", s.UserDataDir))
	}
	if err := validateSPIFFEID(s.OwningSPIFFEID); err != nil {
		return err
	}
	if strings.Contains(s.BrokerEndpoint, ":9222") || !strings.HasSuffix(s.BrokerHost, fmt.Sprintf(":%d", BrokerPort)) {
		return auditViolation(fmt.Sprintf("browser broker endpoint %q must target port %d (never :9222)", s.BrokerEndpoint, BrokerPort))
	}
	return nil
}

func containsSecretLiteral(s string) bool {
	if s == "" {
		return false
	}
	for _, pat := range secretLiteralPatterns {
		if pat.MatchString(s) {
			return true
		}
	}
	return false
}

func auditViolation(msg string) *backend.BackendError {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentRuntime,
		backend.ErrorCodePolicyViolation,
		msg,
		"enforce ADR-012 / C-08 / NT-10 production browser sandbox isolation invariants",
		backend.ErrPolicyViolation,
	)
}
