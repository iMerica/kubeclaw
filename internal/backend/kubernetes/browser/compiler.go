package browser

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// Compile compiles a backend-neutral OpenClawIntent into a hardened Separate Brokered Browser
// Sandbox specification enforcing ADR-008, ADR-012, C-06, C-08, C-10, and NT-10 fail-closed.
//
// When desired.Tools.Browser is false, Compile returns Enabled=false with zero resources.
// When desired.Tools.Browser is true, Compile defaults to the preferred Agent Substrate Actor
// topology; TopologyRuntimeClassPod is permitted ONLY when cfg.AtenetEgressRoutingAsserted is true.
func Compile(desired *intent.OpenClawIntent, cfg Config, opts backend.ApplyOptions) (*CompiledBrowser, error) {
	if desired == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"desired OpenClaw intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != intent.TargetKubernetes {
		return nil, backend.NewError(
			desired.Runtime.Target, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes browser backend cannot execute target %q", desired.Runtime.Target),
			"set spec.runtime.target to 'kubernetes'",
			nil,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	if desired.Isolation.Level != intent.IsolationSandboxed && desired.Isolation.Level != intent.IsolationStrict {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported isolation level %q (must be 'sandboxed' or 'strict')", desired.Isolation.Level),
			"set spec.isolation.level to 'sandboxed' or 'strict'",
			intent.ErrValidation,
		)
	}
	if desired.Network.Default != "" && desired.Network.Default != "deny" {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("network.default=%q violates mandatory default-deny egress invariant", desired.Network.Default),
			"set spec.network.default to 'deny'",
			intent.ErrValidation,
		)
	}

	// tools.browser=false launches NOTHING.
	if !desired.Tools.Browser {
		return &CompiledBrowser{
			Enabled:  false,
			Topology: normalizeTopologyDefault(cfg.Topology),
			Ref:      ref,
		}, nil
	}

	if err := ValidateBrowserIsolationIntent(desired.Tools.BrowserPolicy); err != nil {
		return nil, err
	}

	normCfg, err := normalizeAndValidateConfig(cfg)
	if err != nil {
		return nil, err
	}

	rawNS := strings.TrimSpace(desired.Namespace)
	if rawNS == "" {
		rawNS = "default"
	}
	tenant := sanitizeDNSLabel(rawNS)
	if tenant == "" {
		tenant = "default"
	}
	workloadLabel := hashedDNSLabel(sanitizeDNSLabel(desired.Name), desired.Name, 63)
	if workloadLabel == "" {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("workload name %q cannot be mapped to a valid DNS label", desired.Name),
			"use a valid RFC 1123 workload name",
			intent.ErrValidation,
		)
	}

	sessionID := strings.TrimSpace(normCfg.OwningSessionID)
	if sessionID == "" {
		sessionID = deriveDeterministicSessionID(rawNS, desired.Name, desired.Generation)
	}
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}

	owningSPIFFE := strings.TrimSpace(normCfg.OwningSPIFFEID)
	if owningSPIFFE == "" {
		owningSPIFFE = defaultOwningSPIFFEID(rawNS, workloadLabel, sessionID)
	}
	if err := validateSPIFFEID(owningSPIFFE); err != nil {
		return nil, err
	}

	serviceNS := browserServiceNamespace(normCfg, rawNS, tenant)
	serviceName := hashedDNSLabel("kc-browser-"+workloadLabel, rawNS+"/"+desired.Name+"/browser", 63)
	brokerHost := fmt.Sprintf("%s.%s.svc.cluster.local:%d", serviceName, serviceNS, BrokerPort)
	brokerEndpoint := fmt.Sprintf("%s://%s", BrokerCDPURLScheme, brokerHost)
	userDataDir := fmt.Sprintf("%s/chrome-session-%s", TmpMountPath, sessionHash(sessionID))
	browserContextID := "bc-" + sessionHash(sessionID)

	allowedHosts := compileAllowedTargetHosts(desired)
	sessionSpec := SessionSpec{
		SessionID:        sessionID,
		BrowserContextID: browserContextID,
		UserDataDir:      userDataDir,
		OwningWorkload:   desired.Name,
		OwningNamespace:  rawNS,
		OwningSPIFFEID:   owningSPIFFE,
		BrokerHost:       brokerHost,
		BrokerEndpoint:   brokerEndpoint,
		AllowedOrigins:   slices.Clone(normCfg.AllowedBrokerOrigins),
		AllowedHosts:     allowedHosts,
	}

	baseLabels := buildBrowserLabels(ref, tenant, workloadLabel, sessionID, normCfg.Topology, opts.OwnershipLabels)
	selectorLabels := map[string]string{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelComponent:           ComponentBrowserValue,
		LabelOwningNamespace:     tenant,
		LabelOwningWorkload:      workloadLabel,
		LabelOwningSession:       hashedDNSLabel(sanitizeDNSLabel(sessionID), sessionID, 63),
	}

	egressPolicy, err := compileBrowserEgressPolicy(desired, normCfg, serviceName, serviceNS)
	if err != nil {
		return nil, err
	}

	svc := buildBrokerService(serviceName, serviceNS, baseLabels, selectorLabels)
	browserNP := buildBrowserNetworkPolicy(serviceName, serviceNS, rawNS, tenant, workloadLabel, baseLabels, selectorLabels, normCfg)

	liveNote := "C-08 live proof of Chromium 159 without --no-sandbox + /dev/shm: 512Mi + co-located :9443 CDP Broker inside an ateworker-gvisor ActorTemplate is deferred to W4-P10"

	compiled := &CompiledBrowser{
		Enabled:              true,
		Topology:             normCfg.Topology,
		Ref:                  ref,
		Session:              sessionSpec,
		Service:              svc,
		BrowserNetworkPolicy: browserNP,
		EgressPolicy:         egressPolicy,
		LiveC08ProofNote:     liveNote,
	}

	switch normCfg.Topology {
	case TopologySubstrateActor:
		compileActorTopology(compiled, desired, normCfg, rawNS, tenant, workloadLabel, baseLabels, selectorLabels)
	case TopologyRuntimeClassPod:
		compilePodTopology(compiled, desired, normCfg, serviceNS, serviceName, baseLabels, selectorLabels)
	default:
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported browser topology %q", normCfg.Topology),
			"use 'substrate-actor' (preferred) or 'runtimeclass-pod' with atenet-egress routing asserted",
			nil,
		)
	}

	digest, err := computeCompiledDigest(compiled)
	if err != nil {
		return nil, err
	}
	compiled.SpecSHA256 = digest
	if compiled.ActorTemplate != nil {
		compiled.ActorTemplate.Annotations[AnnotationBrowserDigest] = digest
	}
	if compiled.Pod != nil {
		compiled.Pod.Annotations[AnnotationBrowserDigest] = digest
		// The capability is generated per compile and excluded from SpecSHA256 so the spec identity
		// is stable; the live client keeps the running pod's capability when the digest matches.
		capability, capDigest, err := GenerateCapability()
		if err != nil {
			return nil, err
		}
		compiled.capability = &brokerCapability{value: capability}
		compiled.Session.CapabilitySHA256 = capDigest
		setBrokerCapabilityDigest(compiled.Pod, capDigest)
	}

	if err := AuditCompiledBrowser(compiled); err != nil {
		return nil, err
	}
	return compiled, nil
}

func compileActorTopology(
	compiled *CompiledBrowser,
	desired *intent.OpenClawIntent,
	cfg Config,
	rawNS, tenant, workloadLabel string,
	baseLabels, selectorLabels map[string]string,
) {
	atespaceName := hashedDNSLabel("kc-browser-"+tenant, rawNS+"/browser-atespace", 63)
	workerNS := workerNamespaceForTenant(cfg.WorkerNamespacePrefix, rawNS)
	workerPoolName := hashedDNSLabel("kc-browser-wp-"+workloadLabel, rawNS+"/"+desired.Name+"/browser-wp", 63)
	actorName := hashedDNSLabel("kc-browser-"+workloadLabel, rawNS+"/"+desired.Name+"/browser-actor", 63)
	templateName := hashedDNSLabel(actorName+"-g"+strconv.FormatInt(desired.Generation, 10),
		fmt.Sprintf("%s/%s/%s/%s/%d", atespaceName, actorName, cfg.ChromiumImage, cfg.BrokerImage, desired.Generation), 63)

	compiled.EgressPolicy.Atespace = atespaceName

	atespace := &substrate.Atespace{
		Name:                    atespaceName,
		TenantID:                tenant,
		Labels:                  cloneStringMap(baseLabels),
		Annotations:             map[string]string{ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10)},
		IngressAllowedSPIFFEIDs: []string{compiled.Session.OwningSPIFFEID},
	}

	wpLabels := cloneStringMap(baseLabels)
	wpLabels[LabelWorkerPoolIso] = substrate.WorkerPoolIsolationValue
	wpLabels[LabelSandboxClass] = cfg.SandboxClass
	wpLabels[LabelTenant] = tenant
	wpLabels[LabelWorkloadKey] = workloadLabel
	wpLabels[LabelBrowserRole] = BrowserRoleWorkerValue

	workerSelector := map[string]string{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelTenant:              tenant,
		LabelWorkloadKey:         workloadLabel,
		LabelSandboxClass:        cfg.SandboxClass,
		LabelBrowserRole:         BrowserRoleWorkerValue,
	}

	workerMem := cfg.ActorMemoryBytes + cfg.WorkerPoolMemoryPaddingBytes
	workerPool := &substrate.WorkerPool{
		APIVersion:           substrate.AteAPIGroupVersion,
		Kind:                 "WorkerPool",
		Name:                 workerPoolName,
		Namespace:            workerNS,
		TenantID:             tenant,
		Labels:               wpLabels,
		Annotations:          map[string]string{ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10)},
		Replicas:             1,
		WorkerImage:          cfg.WorkerImage,
		SandboxClasses:       []substrate.SandboxClassRef{{Name: cfg.SandboxClass}},
		CPURequestMillicores: maxInt64(cfg.ActorCPUMillicores/4, 250),
		CPULimitMillicores:   cfg.ActorCPUMillicores,
		MemoryRequestBytes:   cfg.ActorMemoryBytes,
		MemoryLimitBytes:     workerMem,
	}

	chromiumArgs := buildChromiumArgs(compiled.Session.UserDataDir)
	brokerArgs := buildBrokerArgs(compiled.Session)
	hardenedSC := BrowserContainerSecurityContext{
		RunAsNonRoot:             true,
		RunAsUser:                NonRootUID,
		RunAsGroup:               NonRootGID,
		AllowPrivilegeEscalation: false,
		ReadOnlyRootFilesystem:   true,
		CapabilitiesDrop:         []string{"ALL"},
		SeccompProfileType:       corev1.SeccompProfileTypeRuntimeDefault,
	}

	actorTemplate := &BrowserActorTemplate{
		Atespace: atespaceName,
		Name:     templateName,
		Labels:   cloneStringMap(baseLabels),
		Annotations: map[string]string{
			ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10),
			AnnotationLiveC08Proof:         LiveC08ProofStatusDeferred,
			AnnotationSessionID:            compiled.Session.SessionID,
			AnnotationUserDataDir:          compiled.Session.UserDataDir,
			AnnotationOwningSPIFFEID:       compiled.Session.OwningSPIFFEID,
		},
		WorkerSelector:               workerSelector,
		SandboxClass:                 cfg.SandboxClass,
		AutomountServiceAccountToken: false,
		EnableServiceLinks:           false,
		Containers: []BrowserActorContainer{
			{
				Name:    "chromium",
				Image:   cfg.ChromiumImage,
				Command: slices.Clone(ChromiumLauncherCommand),
				Args:    chromiumArgs,
				Env: []substrate.EnvVar{
					{Name: "HOME", Value: TmpMountPath},
					{Name: "XDG_CACHE_HOME", Value: TmpMountPath},
					{Name: "XDG_CONFIG_HOME", Value: TmpMountPath},
				},
				// No DevTools TCP listener exists at all (--remote-debugging-pipe only).
				Ports: nil,
				VolumeMounts: []substrate.VolumeMount{
					{Name: DevShmVolumeName, MountPath: DevShmMountPath},
					{Name: TmpVolumeName, MountPath: TmpMountPath},
					{Name: CDPPipeVolumeName, MountPath: CDPPipeMountPath},
				},
				SecurityContext: hardenedSC,
			},
			{
				Name:  "cdp-broker",
				Image: cfg.BrokerImage,
				Args:  brokerArgs,
				Ports: []corev1.ContainerPort{
					{
						Name:          "cdp-broker",
						ContainerPort: BrokerPort,
						Protocol:      corev1.ProtocolTCP,
					},
				},
				// The broker never mounts the shared tmp volume that holds the Chromium profile.
				VolumeMounts: []substrate.VolumeMount{
					{Name: CDPPipeVolumeName, MountPath: CDPPipeMountPath},
					{Name: BrokerTLSVolumeName, MountPath: BrokerTLSMountPath, ReadOnly: true},
				},
				SecurityContext: hardenedSC,
				WakeupProbe: &substrate.HTTPProbe{
					Path:           "/healthz",
					Port:           BrokerPort,
					TimeoutSeconds: 10,
				},
			},
		},
		EphemeralVolumes: []BrowserEphemeralVolume{
			{
				Name:      DevShmVolumeName,
				MountPath: DevShmMountPath,
				Medium:    corev1.StorageMediumMemory,
				SizeLimit: DevShmSizeLimit,
				SizeBytes: DevShmSizeLimitBytes,
			},
			{
				Name:      TmpVolumeName,
				MountPath: TmpMountPath,
				Medium:    corev1.StorageMediumDefault,
				SizeLimit: TmpSizeLimit,
				SizeBytes: TmpSizeLimitBytes,
			},
			{
				Name:      CDPPipeVolumeName,
				MountPath: CDPPipeMountPath,
				Medium:    corev1.StorageMediumMemory,
				SizeLimit: CDPPipeSizeLimit,
				SizeBytes: CDPPipeSizeLimitBytes,
			},
		},
		BrokerTLS: brokerTLSVolume(),
		Resources: substrate.ActorResourceRequirements{
			CPUMillicores: cfg.ActorCPUMillicores,
			MemoryBytes:   cfg.ActorMemoryBytes,
		},
		// Browser sandboxes are strictly ephemeral — never snapshot cookies/DOM/renderer state.
		SnapshotConfig: substrate.SnapshotConfig{
			PreferredFidelity: substrate.SnapshotFidelityNone,
			GoldenSnapshot:    false,
		},
		IngressAllowedSPIFFEIDs: []string{compiled.Session.OwningSPIFFEID},
		IngressPort:             BrokerPort,
	}

	actorLabels := cloneStringMap(baseLabels)
	maps.Copy(actorLabels, selectorLabels)

	actor := &BrowserActor{
		Atespace:     atespaceName,
		Name:         actorName,
		TemplateName: templateName,
		SessionID:    compiled.Session.SessionID,
		UserDataDir:  compiled.Session.UserDataDir,
		Labels:       actorLabels,
		Annotations: map[string]string{
			ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10),
			AnnotationLiveC08Proof:         LiveC08ProofStatusDeferred,
			AnnotationSessionID:            compiled.Session.SessionID,
			AnnotationUserDataDir:          compiled.Session.UserDataDir,
			AnnotationOwningSPIFFEID:       compiled.Session.OwningSPIFFEID,
		},
		SandboxClass:            cfg.SandboxClass,
		WorkerPoolName:          workerPoolName,
		WorkerNamespace:         workerNS,
		IngressAllowedSPIFFEIDs: []string{compiled.Session.OwningSPIFFEID},
		BrokerEndpoint:          compiled.Session.BrokerEndpoint,
	}

	compiled.Atespace = atespace
	compiled.WorkerPool = workerPool
	compiled.ActorTemplate = actorTemplate
	compiled.Actor = actor
	compiled.WorkerNetworkPolicy = buildWorkerPoolEgressNetworkPolicy(workerPoolName, workerNS, wpLabels, workerSelector)
}

func compilePodTopology(
	compiled *CompiledBrowser,
	desired *intent.OpenClawIntent,
	cfg Config,
	podNS, podName string,
	baseLabels, selectorLabels map[string]string,
) {
	automountFalse := false
	enableSvcLinksFalse := false
	runAsNonRoot := true
	uid := NonRootUID
	gid := NonRootGID
	allowPrivEsc := false
	readOnlyRootFS := true
	runtimeClass := cfg.RuntimeClassName

	sa := &corev1.ServiceAccount{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: podNS,
			Labels:    cloneStringMap(baseLabels),
		},
		AutomountServiceAccountToken: &automountFalse,
	}

	podLabels := cloneStringMap(baseLabels)
	maps.Copy(podLabels, selectorLabels)
	podLabels["atenet.ate.dev/egress-routing"] = "enforced"

	containerSC := &corev1.SecurityContext{
		RunAsNonRoot:             &runAsNonRoot,
		RunAsUser:                &uid,
		RunAsGroup:               &gid,
		AllowPrivilegeEscalation: &allowPrivEsc,
		ReadOnlyRootFilesystem:   &readOnlyRootFS,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}

	dshmLimit := resource.MustParse(DevShmSizeLimit)
	tmpLimit := resource.MustParse(TmpSizeLimit)
	pipeLimit := resource.MustParse(CDPPipeSizeLimit)
	brokerMemLimit := resource.MustParse(BrokerMemoryLimit)

	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: podNS,
			Labels:    podLabels,
			Annotations: map[string]string{
				ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10),
				AnnotationLiveC08Proof:         LiveC08ProofStatusDeferred,
				AnnotationSessionID:            compiled.Session.SessionID,
				AnnotationUserDataDir:          compiled.Session.UserDataDir,
				AnnotationOwningSPIFFEID:       compiled.Session.OwningSPIFFEID,
			},
		},
		Spec: corev1.PodSpec{
			RuntimeClassName:             &runtimeClass,
			ServiceAccountName:           sa.Name,
			AutomountServiceAccountToken: &automountFalse,
			EnableServiceLinks:           &enableSvcLinksFalse,
			RestartPolicy:                corev1.RestartPolicyNever,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: &runAsNonRoot,
				RunAsUser:    &uid,
				RunAsGroup:   &gid,
				FSGroup:      &gid,
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeRuntimeDefault,
				},
			},
			Containers: []corev1.Container{
				{
					Name:            "chromium",
					Image:           cfg.ChromiumImage,
					ImagePullPolicy: corev1.PullIfNotPresent,
					Command:         slices.Clone(ChromiumLauncherCommand),
					Args:            buildChromiumArgs(compiled.Session.UserDataDir),
					Env: []corev1.EnvVar{
						{Name: "HOME", Value: TmpMountPath},
						{Name: "XDG_CACHE_HOME", Value: TmpMountPath},
						{Name: "XDG_CONFIG_HOME", Value: TmpMountPath},
					},
					SecurityContext: containerSC.DeepCopy(),
					VolumeMounts: []corev1.VolumeMount{
						{Name: DevShmVolumeName, MountPath: DevShmMountPath},
						{Name: TmpVolumeName, MountPath: TmpMountPath},
						{Name: CDPPipeVolumeName, MountPath: CDPPipeMountPath},
					},
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("250m"),
							corev1.ResourceMemory: resource.MustParse("512Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    *resource.NewMilliQuantity(cfg.ActorCPUMillicores, resource.DecimalSI),
							corev1.ResourceMemory: *resource.NewQuantity(cfg.ActorMemoryBytes, resource.BinarySI),
						},
					},
				},
				{
					Name:            "cdp-broker",
					Image:           cfg.BrokerImage,
					ImagePullPolicy: corev1.PullIfNotPresent,
					Args:            buildBrokerArgs(compiled.Session),
					Ports: []corev1.ContainerPort{
						{
							Name:          "cdp-broker",
							ContainerPort: BrokerPort,
							Protocol:      corev1.ProtocolTCP,
						},
					},
					SecurityContext: containerSC.DeepCopy(),
					// ADR-016.2: FIFOs only. No TLS/Secret/projected mount; auth is the ADR-015 capability.
					VolumeMounts: []corev1.VolumeMount{
						{Name: CDPPipeVolumeName, MountPath: CDPPipeMountPath},
					},
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("50m"),
							corev1.ResourceMemory: resource.MustParse("64Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("250m"),
							corev1.ResourceMemory: brokerMemLimit,
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: DevShmVolumeName,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: &dshmLimit,
						},
					},
				},
				{
					Name: TmpVolumeName,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							SizeLimit: &tmpLimit,
						},
					},
				},
				{
					Name: CDPPipeVolumeName,
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: &pipeLimit,
						},
					},
				},
			},
		},
	}

	compiled.ServiceAccount = sa
	compiled.Pod = pod
}

// setBrokerCapabilityDigest replaces (or adds) the single --capability-sha256 broker arg.
func setBrokerCapabilityDigest(pod *corev1.Pod, digest string) {
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if c.Name != BrokerContainerName {
			continue
		}
		args := c.Args[:0:0]
		for _, a := range c.Args {
			if !strings.HasPrefix(a, "--capability-sha256=") {
				args = append(args, a)
			}
		}
		c.Args = append(args, "--capability-sha256="+digest)
	}
}

func buildChromiumArgs(userDataDir string) []string {
	// Zero --no-sandbox and zero TCP DevTools listener: CDP is served only over fds 3/4
	// (--remote-debugging-pipe) bound by ChromiumLauncherScript to FIFOs on the cdp-pipe volume.
	return []string{
		"--disable-gpu",
		"--remote-debugging-pipe",
		"--user-data-dir=" + userDataDir,
	}
}

func buildBrokerArgs(session SessionSpec) []string {
	args := []string{
		fmt.Sprintf("--listen=0.0.0.0:%d", BrokerPort),
		"--cdp-pipe-dir=" + CDPPipeMountPath,
		"--session-id=" + session.SessionID,
		"--browser-context-id=" + session.BrowserContextID,
		"--allowed-host=" + session.BrokerHost,
		"--allowed-spiffe-id=" + session.OwningSPIFFEID,
		"--require-auth=true",
	}
	for _, origin := range session.AllowedOrigins {
		args = append(args, "--allowed-origin="+origin)
	}
	for _, host := range session.AllowedHosts {
		args = append(args, "--allowed-target-host="+host)
	}
	return args
}

func compileBrowserEgressPolicy(
	desired *intent.OpenClawIntent,
	cfg Config,
	serviceName, serviceNS string,
) (*BrowserEgressPolicy, error) {
	if desired.Network.Extensions != nil {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeCapabilityUnsupported,
			"non-portable network extensions cannot be enforced on production browser egress",
			"remove spec.network.extensions for kubernetes target",
			nil,
		)
	}

	dnsFamily := bootstrap.DNSLookupFamilyV4Only
	if cfg.DualStackIPv6Enabled {
		dnsFamily = bootstrap.DNSLookupFamilyDualStack
	}

	deniedHosts := []string{
		"localhost",
		"metadata.google.internal",
		"kubernetes.default.svc",
		"kubernetes.default.svc.cluster.local",
	}
	denyRegionalVertex := false
	if desired.Model.Gateway.Required && !desired.Model.Gateway.UnsafeAllowDirectEgress {
		var providerHosts []string
		providerHosts, denyRegionalVertex = gatewayProviderHosts(desired.Model)
		deniedHosts = append(deniedHosts, providerHosts...)
	}
	slices.Sort(deniedHosts)
	deniedHosts = slices.Compact(deniedHosts)

	allowRules := make([]BrowserEgressRule, 0, len(desired.Network.Allow))
	for _, r := range desired.Network.Allow {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" || host == "*" {
			return nil, backend.NewError(
				intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid browser egress allow host %q (C-01)", r.Host),
				"use explicit FQDN or single-label *.domain allow rules",
				intent.ErrValidation,
			)
		}
		if err := validateBrowserAllowHost(host, deniedHosts, denyRegionalVertex); err != nil {
			return nil, err
		}
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto == "" {
			proto = "https"
		}
		port := r.Port
		if port == 0 {
			switch proto {
			case "http":
				port = 80
			case "https":
				port = 443
			default:
				return nil, backend.NewError(
					intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
					fmt.Sprintf("browser egress rule %q (%s) requires an explicit port", host, proto),
					"set explicit port on tls allow rules",
					intent.ErrValidation,
				)
			}
		}
		allowRules = append(allowRules, BrowserEgressRule{
			Host:     host,
			Port:     port,
			Protocol: proto,
		})
	}

	deniedCIDRs := slices.Clone(ExplicitDeniedEgressCIDRs)
	for _, cidr := range cfg.K8sAPIServerCIDRs {
		if trimmed := strings.TrimSpace(cidr); trimmed != "" && !slices.Contains(deniedCIDRs, trimmed) {
			deniedCIDRs = append(deniedCIDRs, trimmed)
		}
	}

	deniedServices := make([]DeniedServiceTarget, 0, len(ExplicitDeniedServicePorts))
	for _, ds := range ExplicitDeniedServicePorts {
		entry := DeniedServiceTarget{
			Name:      ds.Name,
			Namespace: ds.Namespace,
			Hostnames: slices.Clone(ds.Hostnames),
			CIDRs:     slices.Clone(ds.CIDRs),
			Ports:     slices.Clone(ds.Ports),
		}
		if entry.Name == "model-gateway" && cfg.ModelGatewayNamespace != "" {
			entry.Namespace = cfg.ModelGatewayNamespace
		}
		if entry.Name == "kubernetes-api" && len(cfg.K8sAPIServerCIDRs) > 0 {
			entry.CIDRs = append(entry.CIDRs, cfg.K8sAPIServerCIDRs...)
		}
		deniedServices = append(deniedServices, entry)
	}

	return &BrowserEgressPolicy{
		Name:                   serviceName + "-egress",
		Atespace:               serviceNS,
		DefaultAction:          "deny",
		DNSLookupFamily:        dnsFamily,
		Allow:                  allowRules,
		ExplicitDeniedCIDRs:    deniedCIDRs,
		ExplicitDeniedHosts:    deniedHosts,
		ExplicitDeniedServices: deniedServices,
		CredentialRulesCount:   0,
	}, nil
}

func buildBrokerService(name, namespace string, baseLabels, selectorLabels map[string]string) *corev1.Service {
	return &corev1.Service{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    cloneStringMap(baseLabels),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: cloneStringMap(selectorLabels),
			Ports: []corev1.ServicePort{
				{
					Name:       "cdp-broker",
					Protocol:   corev1.ProtocolTCP,
					Port:       BrokerPort,
					TargetPort: intstr.FromInt32(BrokerPort),
				},
			},
		},
	}
}

// buildBrowserNetworkPolicy constructs a strict default-deny Ingress + Egress NetworkPolicy:
//   - Ingress: ONLY from the owning OpenClaw session podSelector in the owning namespace to TCP :9443.
//   - Egress: ONLY to kube-system DNS (:53) and ate-system atenet-egress (:15001) so ALL outbound
//     traffic obeys default-deny atenet-egress policy, while metadata, cluster CIDRs, K8s API,
//     Model Gateway, and credential provider ports are denied by default-deny.
func buildBrowserNetworkPolicy(
	name, namespace, owningRawNS, owningTenant, owningWorkload string,
	baseLabels, selectorLabels map[string]string,
	cfg Config,
) *networkingv1.NetworkPolicy {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	brokerPort := intstr.FromInt32(BrokerPort)
	dnsPort := intstr.FromInt32(DefaultDNSPort)
	egressProxyPort := intstr.FromInt32(DefaultAtenetEgressPort)

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: bootstrap.NetworkPolicyGroupVer, Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name + "-guard",
			Namespace: namespace,
			Labels:    cloneStringMap(baseLabels),
			Annotations: map[string]string{
				"kubeclaw.ai/denied-egress-targets": "metadata,cluster-cidrs,kubernetes-api,model-gateway,credential-provider",
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: cloneStringMap(selectorLabels),
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": owningRawNS,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									ownership.LabelManagedBy: ownership.ManagedByValue,
									LabelTenant:              owningTenant,
									LabelWorkloadKey:         owningWorkload,
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{
							Protocol: &tcp,
							Port:     &brokerPort,
						},
					},
				},
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": "kube-system",
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"k8s-app": "kube-dns",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &udp, Port: &dnsPort},
						{Protocol: &tcp, Port: &dnsPort},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": SubstrateNamespace,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app.kubernetes.io/name": "atenet-egress",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &egressProxyPort},
					},
				},
			},
		},
	}
}

// buildWorkerPoolEgressNetworkPolicy closes ate-controller's ingress-only WorkerPool NetworkPolicy gap
// (ADR-008 / C-06), locking browser WorkerPool pods to DNS and minimal ate-system endpoints only
// (never Model Gateway, never credential provider, never metadata, never arbitrary cluster/internet IPs).
func buildWorkerPoolEgressNetworkPolicy(
	workerPoolName, workerNS string,
	labels, workerSelector map[string]string,
) *networkingv1.NetworkPolicy {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	dnsPort := intstr.FromInt32(DefaultDNSPort)
	egressProxyPort := intstr.FromInt32(DefaultAtenetEgressPort)
	ateAPIPort := intstr.FromInt32(DefaultAteAPIServerPort)

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: bootstrap.NetworkPolicyGroupVer, Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      workerPoolName + "-egress-guard",
			Namespace: workerNS,
			Labels:    cloneStringMap(labels),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: cloneStringMap(workerSelector),
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": "kube-system",
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"k8s-app": "kube-dns",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &udp, Port: &dnsPort},
						{Protocol: &tcp, Port: &dnsPort},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": SubstrateNamespace,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app.kubernetes.io/name": "atenet-egress",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &egressProxyPort},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": SubstrateNamespace,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"app.kubernetes.io/name": "ate-api-server",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &ateAPIPort},
					},
				},
			},
		},
	}
}

func normalizeTopologyDefault(t Topology) Topology {
	if strings.TrimSpace(string(t)) == "" {
		return TopologyRuntimeClassPod
	}
	return t
}

func normalizeAndValidateConfig(cfg Config) (Config, error) {
	out := cfg
	out.Topology = normalizeTopologyDefault(out.Topology)

	switch out.Topology {
	case TopologySubstrateActor:
		// ADR-016.2: ateapi v1.0.1 ActorTemplates cannot set runAsUser/runAsGroup, readOnlyRootFilesystem,
		// seccomp or Memory emptyDir volumes, so the browser contract (F8, B3) cannot be expressed.
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"substrate-actor browser topology is unsupported on Agent Substrate v1.0.1 (no runAsUser or Memory emptyDir, ADR-016.2)",
			"use the default runtimeclass-pod topology (standalone gVisor Pod)",
			nil,
		)
	case TopologyRuntimeClassPod:
		// Alternative RuntimeClass:gvisor Pod topology is permitted ONLY if atenet-egress routing is asserted.
		if !out.AtenetEgressRoutingAsserted {
			return Config{}, backend.NewError(
				intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodeCapabilityUnsupported,
				"alternative RuntimeClass:gvisor Pod topology requires atenet-egress routing to be asserted (ADR-012 / C-08)",
				"prefer TopologySubstrateActor or assert AtenetEgressRoutingAsserted=true",
				nil,
			)
		}
		if strings.TrimSpace(out.RuntimeClassName) == "" {
			out.RuntimeClassName = GVisorRuntimeClassName
		}
		if out.RuntimeClassName != GVisorRuntimeClassName {
			return Config{}, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("browser RuntimeClass %q is forbidden (only %q allowed, never runc)", out.RuntimeClassName, GVisorRuntimeClassName),
				"set RuntimeClassName to 'gvisor'",
				nil,
			)
		}
	default:
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported browser topology %q", out.Topology),
			"use TopologySubstrateActor (preferred) or TopologyRuntimeClassPod",
			nil,
		)
	}

	if strings.TrimSpace(out.ChromiumImage) == "" {
		out.ChromiumImage = PinnedChromiumImage
	}
	if out.ChromiumImage != PinnedChromiumImage {
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("browser image %q must be exactly the pinned %s (ADR-012 / C-10)", out.ChromiumImage, PinnedChromiumImage),
			"leave ChromiumImage empty to use PinnedChromiumImage",
			intent.ErrValidation,
		)
	}
	if err := bootstrap.ValidateImageReference(out.ChromiumImage, true); err != nil {
		return Config{}, err
	}
	if !strings.HasPrefix(out.ChromiumImage, "chromedp/headless-shell@sha256:") &&
		!strings.Contains(out.ChromiumImage, "/chromedp/headless-shell@sha256:") {
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("browser image %q must be digest-pinned chromedp/headless-shell (Chromium 159+, ADR-012)", out.ChromiumImage),
			"use PinnedChromiumImage (chromedp/headless-shell@sha256:...)",
			intent.ErrValidation,
		)
	}

	if strings.TrimSpace(out.BrokerImage) == "" {
		out.BrokerImage = PinnedBrokerImage()
	}
	if out.BrokerImage == "" {
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"CDP Broker image digest is not pinned yet (required pin, C-10)",
			"set Config.BrokerImage to a signed "+BrokerImageRepository+"@sha256:<digest> or set PinnedBrokerImageDigest at release",
			nil,
		)
	}
	if err := bootstrap.ValidateImageReference(out.BrokerImage, true); err != nil {
		return Config{}, err
	}
	if err := validateBrokerImage(out.BrokerImage); err != nil {
		return Config{}, err
	}

	if strings.TrimSpace(out.WorkerNamespacePrefix) == "" {
		out.WorkerNamespacePrefix = DefaultWorkerNamespacePrefix
	}
	if strings.TrimSpace(out.PodNamespacePrefix) == "" {
		out.PodNamespacePrefix = DefaultBrowserPodNamespacePrefix
	}
	if strings.TrimSpace(out.ModelGatewayNamespace) == "" {
		out.ModelGatewayNamespace = DefaultModelGatewayNamespace
	}
	if out.ActorCPUMillicores <= 0 {
		out.ActorCPUMillicores = DefaultBrowserActorCPUMillicores
	}
	if out.ActorMemoryBytes <= 0 {
		out.ActorMemoryBytes = DefaultBrowserActorMemoryBytes
	}
	if out.WorkerPoolMemoryPaddingBytes == 0 {
		out.WorkerPoolMemoryPaddingBytes = MinWorkerPoolMemoryPaddingBytes
	}
	if out.WorkerPoolMemoryPaddingBytes < MinWorkerPoolMemoryPaddingBytes {
		return Config{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("browser WorkerPool memory padding (%d bytes) must be at least +%d bytes (+256 MiB, C-06)", out.WorkerPoolMemoryPaddingBytes, MinWorkerPoolMemoryPaddingBytes),
			"set WorkerPoolMemoryPaddingBytes >= 268435456",
			intent.ErrValidation,
		)
	}

	return out, nil
}

func browserServiceNamespace(cfg Config, rawNS, tenant string) string {
	if cfg.Topology == TopologyRuntimeClassPod {
		return workerNamespaceForTenant(cfg.PodNamespacePrefix, rawNS)
	}
	return workerNamespaceForTenant(cfg.WorkerNamespacePrefix, rawNS)
}

func workerNamespaceForTenant(prefix, rawNS string) string {
	basePrefix := sanitizeDNSLabel(prefix)
	if basePrefix == "" {
		basePrefix = DefaultWorkerNamespacePrefix
	}
	tenant := sanitizeDNSLabel(rawNS)
	if tenant == "" {
		tenant = "default"
	}
	combined := basePrefix + "-" + tenant
	return hashedDNSLabel(combined, prefix+"/"+rawNS, 63)
}

func buildBrowserLabels(
	ref backend.WorkloadRef,
	tenant, workloadLabel, sessionID string,
	topology Topology,
	extra map[string]string,
) map[string]string {
	labels := map[string]string{
		ownership.LabelManagedBy:    ownership.ManagedByValue,
		ownership.LabelAppManagedBy: ownership.ManagedByValue,
		ownership.LabelAppName:      ownership.AppNameValue,
		ownership.LabelTarget:       string(intent.TargetKubernetes),
		LabelComponent:              ComponentBrowserValue,
		LabelOwningNamespace:        tenant,
		LabelOwningWorkload:         workloadLabel,
		LabelOwningSession:          hashedDNSLabel(sanitizeDNSLabel(sessionID), sessionID, 63),
		LabelSandboxTopology:        string(topology),
	}
	for k, v := range extra {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			if _, reserved := labels[k]; !reserved {
				labels[k] = v
			}
		}
	}
	return labels
}

func compileAllowedTargetHosts(desired *intent.OpenClawIntent) []string {
	seen := make(map[string]struct{}, len(desired.Network.Allow))
	out := make([]string, 0, len(desired.Network.Allow))
	for _, r := range desired.Network.Allow {
		h := strings.ToLower(strings.TrimSpace(r.Host))
		if h == "" {
			continue
		}
		if _, exists := seen[h]; !exists {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

// vertexRegionalHostRegex matches regional Vertex AI endpoints (`<region>-aiplatform.googleapis.com`).
var vertexRegionalHostRegex = regexp.MustCompile(`^[a-z0-9-]+-aiplatform\.googleapis\.com$`)

// vertexRegionalSampleHost is a representative regional Vertex host used for wildcard coverage checks.
const vertexRegionalSampleHost = "us-central1-aiplatform.googleapis.com"

// gatewayProviderHosts returns every direct upstream host of the primary and fallback providers plus
// the custom Model.BaseURL host (C-02), and whether regional Vertex endpoints must be denied.
func gatewayProviderHosts(model intent.ModelIntent) ([]string, bool) {
	providers := []intent.ModelProvider{model.Provider}
	for _, fb := range model.Fallbacks {
		providers = append(providers, fb.Provider)
	}
	var hosts []string
	regionalVertex := false
	for _, p := range providers {
		hosts = append(hosts, directModelProviderHosts(p)...)
		if p == intent.ModelProviderVertex {
			regionalVertex = true
		}
	}
	if base := strings.TrimSpace(model.BaseURL); base != "" {
		if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
			hosts = append(hosts, strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")))
		}
	}
	return hosts, regionalVertex
}

// allowHostCovers reports whether allow rule host (exact FQDN or `*.suffix`) matches or wildcard-covers host.
func allowHostCovers(rule, host string) bool {
	if rule == host {
		return true
	}
	if strings.HasPrefix(rule, "*.") {
		return strings.HasSuffix(host, rule[1:])
	}
	return false
}

// validateBrowserAllowHost rejects allow rules that are malformed wildcards, internal/SSRF hosts, or
// that match or wildcard-cover any denied internal or direct model-provider host (C-02).
func validateBrowserAllowHost(host string, deniedHosts []string, denyRegionalVertex bool) error {
	reject := func(msg string) error {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			msg, "remove internal or direct model-provider hosts from spec.network.allow", intent.ErrValidation,
		)
	}
	if strings.Count(host, "*") > 1 || (strings.Contains(host, "*") && !strings.HasPrefix(host, "*.")) {
		return reject(fmt.Sprintf("browser egress allow host %q must be an FQDN or single leading *.domain wildcard (C-01)", host))
	}
	sample := host
	if strings.HasPrefix(host, "*.") {
		sample = "x" + host[1:]
	}
	if err := checkHostSSRF(sample); err != nil || isNonCanonicalNumericHost(sample) {
		return reject(fmt.Sprintf("browser egress allow host %q targets an internal or SSRF-sensitive destination (ADR-012)", host))
	}
	for _, d := range deniedHosts {
		if allowHostCovers(host, d) {
			return reject(fmt.Sprintf("browser egress allow rule %q matches or covers denied internal/model-provider host %q (C-02 / ADR-012)", host, d))
		}
	}
	if denyRegionalVertex && (vertexRegionalHostRegex.MatchString(host) || allowHostCovers(host, vertexRegionalSampleHost)) {
		return reject(fmt.Sprintf("browser egress allow rule %q matches or covers regional Vertex AI hosts *-aiplatform.googleapis.com (C-02)", host))
	}
	return nil
}

func directModelProviderHosts(provider intent.ModelProvider) []string {
	switch provider {
	case intent.ModelProviderAnthropic:
		return []string{"api.anthropic.com"}
	case intent.ModelProviderOpenAI:
		return []string{"api.openai.com"}
	case intent.ModelProviderGemini:
		return []string{"generativelanguage.googleapis.com"}
	case intent.ModelProviderVertex:
		return []string{"aiplatform.googleapis.com"}
	default:
		return []string{"api.anthropic.com", "api.openai.com"}
	}
}

func deriveDeterministicSessionID(namespace, name string, generation int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/gen/%d", namespace, name, generation)))
	return "sess-" + hex.EncodeToString(sum[:8])
}

func sessionHash(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:8])
}

func defaultOwningSPIFFEID(namespace, workloadLabel, sessionID string) string {
	ns := sanitizeDNSLabel(namespace)
	if ns == "" {
		ns = "default"
	}
	sa := hashedDNSLabel("openclaw-"+workloadLabel, namespace+"/"+workloadLabel+"/"+sessionID, 63)
	return fmt.Sprintf("spiffe://cluster.local/ns/%s/sa/%s", ns, sa)
}

func validateSessionID(id string) error {
	if id == "" || len(id) > 64 {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid browser session ID %q", id),
			"use an alphanumeric session ID up to 64 characters",
			intent.ErrValidation,
		)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("browser session ID %q contains invalid character %q", id, c),
				"use only [a-zA-Z0-9_-] in session IDs",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

func computeCompiledDigest(compiled *CompiledBrowser) (string, error) {
	raw, err := json.Marshal(compiled)
	if err != nil {
		return "", fmt.Errorf("marshal compiled browser spec: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func hashedDNSLabel(sanitized, canonicalInput string, maxLen int) string {
	if sanitized == "" {
		return ""
	}
	needsHash := len(sanitized) > maxLen || sanitized != strings.ToLower(strings.TrimSpace(canonicalInput))
	if !needsHash {
		return sanitized
	}
	sum := sha256.Sum256([]byte(canonicalInput))
	suffix := hex.EncodeToString(sum[:5]) // 10 hex chars
	prefixMax := maxLen - len(suffix) - 1
	if prefixMax < 1 {
		return suffix[:min(len(suffix), maxLen)]
	}
	prefix := sanitized
	if len(prefix) > prefixMax {
		prefix = strings.TrimRight(prefix[:prefixMax], "-")
	}
	if prefix == "" {
		return "b-" + suffix
	}
	return prefix + "-" + suffix
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// brokerTLSVolume is the projected broker TLS volume for the Actor topology.
func brokerTLSVolume() *BrowserProjectedTLSVolume {
	return &BrowserProjectedTLSVolume{
		Name:            BrokerTLSVolumeName,
		MountPath:       BrokerTLSMountPath,
		SignerName:      BrokerTLSSignerName,
		KeyType:         "ECDSAP256",
		KeyPath:         BrokerTLSKeyFile,
		CertChainPath:   BrokerTLSCertFile,
		TrustSignerName: BrokerClientTrustSignerName,
		TrustBundlePath: BrokerTLSCAFile,
		DefaultMode:     0o440,
	}
}

// brokerTLSPodVolume renders brokerTLSVolume as a read-only projected Pod volume
// (PodCertificate serving key/chain + ClusterTrustBundle client CA).
func brokerTLSPodVolume() corev1.Volume {
	v := brokerTLSVolume()
	mode := v.DefaultMode
	return corev1.Volume{
		Name: v.Name,
		VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{
				DefaultMode: &mode,
				Sources: []corev1.VolumeProjection{
					{PodCertificate: &corev1.PodCertificateProjection{
						SignerName:           v.SignerName,
						KeyType:              v.KeyType,
						KeyPath:              v.KeyPath,
						CertificateChainPath: v.CertChainPath,
					}},
					{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{
						SignerName:    &v.TrustSignerName,
						LabelSelector: &metav1.LabelSelector{},
						Path:          v.TrustBundlePath,
					}},
				},
			},
		},
	}
}
