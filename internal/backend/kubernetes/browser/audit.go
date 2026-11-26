package browser

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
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

// AuditCompiledBrowser performs an exhaustive NT-10 / C-08 / C-10 static security audit
// over every resource in a CompiledBrowser bundle and fails closed on any violation.
func AuditCompiledBrowser(spec *CompiledBrowser) error {
	if spec == nil {
		return auditViolation("compiled browser spec must not be nil")
	}
	if !spec.Enabled {
		// Disabled browser must launch zero resources.
		if spec.Atespace != nil || spec.WorkerPool != nil || spec.ActorTemplate != nil ||
			spec.Actor != nil || spec.Pod != nil || spec.Service != nil ||
			spec.BrowserNetworkPolicy != nil || spec.WorkerNetworkPolicy != nil || spec.EgressPolicy != nil {
			return auditViolation("disabled browser spec (tools.browser=false) must contain zero resources")
		}
		return nil
	}

	if err := validateSessionSpec(spec.Session); err != nil {
		return err
	}

	switch spec.Topology {
	case TopologySubstrateActor:
		if spec.Atespace == nil || spec.WorkerPool == nil || spec.ActorTemplate == nil || spec.Actor == nil {
			return auditViolation("substrate-actor topology requires Atespace, WorkerPool, ActorTemplate, and Actor")
		}
		if spec.Pod != nil {
			return auditViolation("substrate-actor topology must not emit standalone Pod")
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

	case TopologyRuntimeClassPod:
		if spec.Pod == nil || spec.ServiceAccount == nil {
			return auditViolation("runtimeclass-pod topology requires Pod and ServiceAccount")
		}
		if spec.ActorTemplate != nil || spec.Actor != nil || spec.WorkerPool != nil {
			return auditViolation("runtimeclass-pod topology must not emit Substrate Actor resources")
		}
		if spec.ServiceAccount.AutomountServiceAccountToken == nil || *spec.ServiceAccount.AutomountServiceAccountToken {
			return auditViolation("browser ServiceAccount must set automountServiceAccountToken=false (NT-10)")
		}
		if err := AuditPod(spec.Pod); err != nil {
			return err
		}

	default:
		return auditViolation(fmt.Sprintf("unsupported browser topology %q", spec.Topology))
	}

	if err := AuditService(spec.Service); err != nil {
		return err
	}
	if err := AuditBrowserNetworkPolicy(spec.BrowserNetworkPolicy); err != nil {
		return err
	}
	if err := AuditEgressPolicy(spec.EgressPolicy); err != nil {
		return err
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

	var hasChromium, hasBroker bool
	for _, c := range tpl.Containers {
		if err := auditActorContainer(c); err != nil {
			return err
		}
		switch c.Name {
		case "chromium":
			hasChromium = true
		case "cdp-broker":
			hasBroker = true
		default:
			return auditViolation(fmt.Sprintf("unexpected container %q in browser ActorTemplate", c.Name))
		}
	}
	if !hasChromium || !hasBroker {
		return auditViolation("browser ActorTemplate must contain both 'chromium' and 'cdp-broker' containers")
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
	if pod.Spec.SecurityContext == nil ||
		pod.Spec.SecurityContext.RunAsNonRoot == nil || !*pod.Spec.SecurityContext.RunAsNonRoot ||
		pod.Spec.SecurityContext.RunAsUser == nil || *pod.Spec.SecurityContext.RunAsUser != NonRootUID ||
		pod.Spec.SecurityContext.RunAsGroup == nil || *pod.Spec.SecurityContext.RunAsGroup != NonRootGID {
		return auditViolation("browser Pod must enforce pod-level runAsNonRoot=true, 1000:1000 (NT-10)")
	}
	if pod.Spec.SecurityContext.SeccompProfile == nil ||
		pod.Spec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return auditViolation("browser Pod must set seccompProfile.type=RuntimeDefault (never Unconfined, NT-10)")
	}
	if pod.Labels["atenet.ate.dev/egress-routing"] != "enforced" {
		return auditViolation("alternative RuntimeClass:gvisor Pod must assert atenet-egress routing label (ADR-012 / C-08)")
	}

	if err := auditPodVolumes(pod.Spec.Volumes); err != nil {
		return err
	}

	var hasChromium, hasBroker bool
	for _, c := range pod.Spec.Containers {
		if err := auditPodContainer(c); err != nil {
			return err
		}
		switch c.Name {
		case "chromium":
			hasChromium = true
		case "cdp-broker":
			hasBroker = true
		default:
			return auditViolation(fmt.Sprintf("unexpected container %q in browser Pod", c.Name))
		}
	}
	if !hasChromium || !hasBroker {
		return auditViolation("browser Pod must contain both 'chromium' and 'cdp-broker' containers")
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
	if len(svc.Spec.Ports) != 1 {
		return auditViolation(fmt.Sprintf("browser Service must expose exactly one port (%d), got %d", BrokerPort, len(svc.Spec.Ports)))
	}
	p := svc.Spec.Ports[0]
	if p.Port != BrokerPort || p.TargetPort.IntVal != BrokerPort {
		return auditViolation(fmt.Sprintf("browser Service must expose only port %d (got port=%d targetPort=%d; raw :9222 forbidden, NT-10)", BrokerPort, p.Port, p.TargetPort.IntVal))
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
			if peer.PodSelector == nil || len(peer.PodSelector.MatchLabels) == 0 ||
				peer.NamespaceSelector == nil || len(peer.NamespaceSelector.MatchLabels) == 0 {
				return auditViolation("browser NetworkPolicy ingress must scope both namespaceSelector and podSelector to owning session")
			}
		}
		if len(rule.Ports) == 0 {
			return auditViolation("browser NetworkPolicy ingress must explicitly restrict ports to :9443")
		}
		for _, p := range rule.Ports {
			if p.Port == nil || p.Port.IntVal != BrokerPort {
				return auditViolation(fmt.Sprintf("browser NetworkPolicy ingress may only allow port %d (raw :9222 forbidden, NT-10)", BrokerPort))
			}
		}
	}

	for _, rule := range np.Spec.Egress {
		if len(rule.To) == 0 {
			return auditViolation("browser NetworkPolicy egress must never allow unrestricted destinations")
		}
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				return auditViolation("browser NetworkPolicy egress must not allow direct IPBlock egress (must route via atenet-egress)")
			}
			if peer.NamespaceSelector == nil || peer.PodSelector == nil {
				return auditViolation("browser NetworkPolicy egress must restrict both namespaceSelector and podSelector")
			}
			ns := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
			if ns != "kube-system" && ns != SubstrateNamespace {
				return auditViolation(fmt.Sprintf("browser NetworkPolicy egress target namespace %q is forbidden (only kube-system DNS and ate-system atenet-egress allowed)", ns))
			}
		}
		for _, p := range rule.Ports {
			if p.Port == nil {
				return auditViolation("browser NetworkPolicy egress must specify explicit ports")
			}
			portNum := p.Port.IntVal
			if portNum == DefaultModelGatewayPort || portNum == DefaultModelGatewayAdminPort ||
				portNum == DefaultCredentialProviderPort || portNum == DefaultK8sAPISecurePort || portNum == RawCDPPort {
				return auditViolation(fmt.Sprintf("browser NetworkPolicy egress port %d is forbidden (model-gateway/credential-provider/k8s-api/raw-cdp denied)", portNum))
			}
		}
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

func auditWorkerNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return auditViolation("browser WorkerPool NetworkPolicy must enforce Egress PolicyType (C-06)")
	}
	for _, rule := range np.Spec.Egress {
		if len(rule.To) == 0 {
			return auditViolation("browser WorkerPool NetworkPolicy must never allow unrestricted egress")
		}
		for _, p := range rule.Ports {
			if p.Port != nil && (p.Port.IntVal == DefaultModelGatewayPort || p.Port.IntVal == DefaultCredentialProviderPort) {
				return auditViolation(fmt.Sprintf("browser WorkerPool egress must not allow port %d", p.Port.IntVal))
			}
		}
	}
	return nil
}

func auditActorContainer(c BrowserActorContainer) error {
	if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
		return err
	}
	if err := auditSecurityContext(c.Name, c.SecurityContext); err != nil {
		return err
	}
	if err := auditMounts(c.Name, c.VolumeMounts); err != nil {
		return err
	}
	for _, ev := range c.Env {
		if err := auditEnvPair(c.Name, ev.Name, ev.Value); err != nil {
			return err
		}
	}
	for _, p := range c.Ports {
		if p.ContainerPort == RawCDPPort {
			return auditViolation(fmt.Sprintf("container %q must never expose raw CDP port %d (NT-10)", c.Name, RawCDPPort))
		}
	}
	if c.Name == "chromium" {
		if err := auditChromiumCommandAndArgs(c.Image, c.Command, c.Args, c.Ports); err != nil {
			return err
		}
	}
	if c.Name == "cdp-broker" {
		if err := auditBrokerArgsAndPorts(c.Args, c.Ports); err != nil {
			return err
		}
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
	if c.SecurityContext == nil {
		return auditViolation(fmt.Sprintf("browser container %q missing SecurityContext (NT-10)", c.Name))
	}
	if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
		return auditViolation(fmt.Sprintf("browser container %q must never run privileged (NT-10)", c.Name))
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
		mounts = append(mounts, substrate.VolumeMount{Name: vm.Name, MountPath: vm.MountPath, ReadOnly: vm.ReadOnly})
	}
	if err := auditMounts(c.Name, mounts); err != nil {
		return err
	}

	for _, ev := range c.Env {
		if ev.ValueFrom != nil && ev.ValueFrom.SecretKeyRef != nil {
			return auditViolation(fmt.Sprintf("browser container %q must never mount SecretKeyRef env %q (NT-10)", c.Name, ev.Name))
		}
		if err := auditEnvPair(c.Name, ev.Name, ev.Value); err != nil {
			return err
		}
	}
	for _, p := range c.Ports {
		if p.ContainerPort == RawCDPPort {
			return auditViolation(fmt.Sprintf("browser container %q must never expose raw CDP port %d (NT-10)", c.Name, RawCDPPort))
		}
	}
	if c.Name == "chromium" {
		if err := auditChromiumCommandAndArgs(c.Image, c.Command, c.Args, c.Ports); err != nil {
			return err
		}
	}
	if c.Name == "cdp-broker" {
		if err := auditBrokerArgsAndPorts(c.Args, c.Ports); err != nil {
			return err
		}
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

func auditChromiumCommandAndArgs(image string, command, args []string, ports []corev1.ContainerPort) error {
	if !strings.HasPrefix(image, "chromedp/headless-shell@sha256:") &&
		!strings.Contains(image, "/chromedp/headless-shell@sha256:") {
		return auditViolation(fmt.Sprintf("chromium container must use digest-pinned chromedp/headless-shell, got %q (NT-10)", image))
	}
	if len(command) != 1 || command[0] != HeadlessShellBinary {
		return auditViolation(fmt.Sprintf("chromium command must invoke %q directly (never run.sh or shell wrapper, got %v, NT-10)", HeadlessShellBinary, command))
	}
	if len(ports) > 0 {
		return auditViolation("chromium container must not declare any exposed containerPorts (CDP bound 127.0.0.1:9222 only, NT-10)")
	}

	var hasLoopbackAddr, hasPort9222, hasUserDataDir bool
	for _, arg := range args {
		lower := strings.ToLower(strings.TrimSpace(arg))
		if containsSecretLiteral(arg) {
			return auditViolation("chromium args contain secret-like literal (NT-10)")
		}
		if lower == "--no-sandbox" || strings.HasPrefix(lower, "--no-sandbox=") ||
			lower == "--disable-setuid-sandbox" || strings.HasPrefix(lower, "--disable-setuid-sandbox=") {
			return auditViolation(fmt.Sprintf("forbidden flag %q in chromium args (NT-10 / C-08)", arg))
		}
		if strings.Contains(lower, "run.sh") {
			return auditViolation(fmt.Sprintf("forbidden wrapper %q in chromium args (NT-10)", arg))
		}
		if strings.HasPrefix(lower, "--remote-debugging-address=") {
			addr := strings.TrimPrefix(lower, "--remote-debugging-address=")
			if addr != RawCDPAddress {
				return auditViolation(fmt.Sprintf("chromium --remote-debugging-address must be %s, got %q (NT-10)", RawCDPAddress, addr))
			}
			hasLoopbackAddr = true
		}
		if lower == fmt.Sprintf("--remote-debugging-port=%d", RawCDPPort) {
			hasPort9222 = true
		}
		if strings.HasPrefix(arg, "--user-data-dir=") {
			dir := strings.TrimPrefix(arg, "--user-data-dir=")
			cleaned := filepath.Clean(dir)
			if !strings.HasPrefix(cleaned, TmpMountPath+"/") {
				return auditViolation(fmt.Sprintf("chromium --user-data-dir %q must be an isolated subdirectory under /tmp", dir))
			}
			hasUserDataDir = true
		}
	}
	if !hasLoopbackAddr || !hasPort9222 {
		return auditViolation("chromium args must bind CDP strictly to --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 (NT-10)")
	}
	if !hasUserDataDir {
		return auditViolation("chromium args must set an isolated per-session --user-data-dir under /tmp (ADR-012)")
	}
	return nil
}

func auditBrokerArgsAndPorts(args []string, ports []corev1.ContainerPort) error {
	if len(ports) != 1 || ports[0].ContainerPort != BrokerPort {
		return auditViolation(fmt.Sprintf("cdp-broker container must expose only port %d (NT-10)", BrokerPort))
	}
	var hasListen9443, hasLoopbackUpstream, hasRequireAuth bool
	for _, arg := range args {
		if containsSecretLiteral(arg) {
			return auditViolation("cdp-broker args must not contain inline secret literals (NT-10)")
		}
		lower := strings.ToLower(strings.TrimSpace(arg))
		if lower == "--no-sandbox" || strings.Contains(lower, "run.sh") {
			return auditViolation(fmt.Sprintf("forbidden flag %q in cdp-broker args", arg))
		}
		if arg == fmt.Sprintf("--listen=0.0.0.0:%d", BrokerPort) {
			hasListen9443 = true
		}
		if arg == fmt.Sprintf("--upstream=http://%s:%d", RawCDPAddress, RawCDPPort) {
			hasLoopbackUpstream = true
		}
		if arg == "--require-auth=true" {
			hasRequireAuth = true
		}
	}
	if !hasListen9443 || !hasLoopbackUpstream || !hasRequireAuth {
		return auditViolation("cdp-broker must listen on :9443, upstream to 127.0.0.1:9222, and enforce --require-auth=true")
	}
	return nil
}

func auditEphemeralVolumes(vols []BrowserEphemeralVolume) error {
	var hasTmp, hasShm bool
	for _, v := range vols {
		lowerPath := strings.ToLower(v.MountPath)
		for _, bad := range forbiddenMountSubstrings {
			if strings.Contains(lowerPath, bad) {
				return auditViolation(fmt.Sprintf("forbidden mount path %q in browser sandbox (NT-10)", v.MountPath))
			}
		}
		switch v.MountPath {
		case TmpMountPath:
			if v.SizeBytes != TmpSizeLimitBytes || v.SizeLimit != TmpSizeLimit {
				return auditViolation(fmt.Sprintf("browser /tmp must be bounded to %s, got %s (%d bytes)", TmpSizeLimit, v.SizeLimit, v.SizeBytes))
			}
			hasTmp = true
		case DevShmMountPath:
			if v.Medium != corev1.StorageMediumMemory || v.SizeBytes != DevShmSizeLimitBytes || v.SizeLimit != DevShmSizeLimit {
				return auditViolation(fmt.Sprintf("browser /dev/shm must be Memory medium %s, got medium=%q size=%s", DevShmSizeLimit, v.Medium, v.SizeLimit))
			}
			hasShm = true
		default:
			return auditViolation(fmt.Sprintf("unexpected volume mount %q in browser sandbox (only /tmp and /dev/shm permitted, NT-10)", v.MountPath))
		}
	}
	if !hasTmp || !hasShm {
		return auditViolation("browser sandbox must define both /tmp (256Mi) and /dev/shm (512Mi Memory) ephemeral volumes")
	}
	return nil
}

func auditPodVolumes(vols []corev1.Volume) error {
	var hasTmp, hasShm bool
	for _, v := range vols {
		if v.HostPath != nil || v.Secret != nil || v.PersistentVolumeClaim != nil || v.Projected != nil || v.ConfigMap != nil {
			return auditViolation(fmt.Sprintf("browser Pod volume %q must be emptyDir only (zero hostPath/Secret/PVC mounts, NT-10)", v.Name))
		}
		if v.EmptyDir == nil || v.EmptyDir.SizeLimit == nil {
			return auditViolation(fmt.Sprintf("browser Pod volume %q must be a size-bounded emptyDir", v.Name))
		}
		switch v.Name {
		case TmpVolumeName:
			if v.EmptyDir.SizeLimit.Value() != TmpSizeLimitBytes {
				return auditViolation(fmt.Sprintf("browser Pod /tmp emptyDir must be %s, got %s", TmpSizeLimit, v.EmptyDir.SizeLimit.String()))
			}
			hasTmp = true
		case DevShmVolumeName:
			if v.EmptyDir.Medium != corev1.StorageMediumMemory || v.EmptyDir.SizeLimit.Value() != DevShmSizeLimitBytes {
				return auditViolation(fmt.Sprintf("browser Pod /dev/shm emptyDir must be Memory %s", DevShmSizeLimit))
			}
			hasShm = true
		default:
			return auditViolation(fmt.Sprintf("unexpected Pod volume %q in browser sandbox (NT-10)", v.Name))
		}
	}
	if !hasTmp || !hasShm {
		return auditViolation("browser Pod must define both /tmp (256Mi) and /dev/shm (512Mi Memory) emptyDir volumes")
	}
	return nil
}

func auditMounts(containerName string, mounts []substrate.VolumeMount) error {
	for _, m := range mounts {
		cleaned := filepath.Clean(m.MountPath)
		lower := strings.ToLower(cleaned)
		for _, bad := range forbiddenMountSubstrings {
			if strings.Contains(lower, bad) {
				return auditViolation(fmt.Sprintf("container %q has forbidden mount %q (%s, ADR-012 / NT-10)", containerName, m.MountPath, bad))
			}
		}
		if cleaned != TmpMountPath && cleaned != DevShmMountPath {
			return auditViolation(fmt.Sprintf("container %q has unexpected mount %q (only /tmp and /dev/shm permitted, NT-10)", containerName, m.MountPath))
		}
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
