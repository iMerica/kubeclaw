package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// ManifestBundle contains the complete set of hardened Kubernetes resources
// reconciled for a workload's Agentgateway v1.7.0 deployment (zero CRDs, zero RBAC).
type ManifestBundle struct {
	Namespace      *corev1.Namespace
	ServiceAccount *corev1.ServiceAccount
	ConfigMap      *corev1.ConfigMap
	Deployment     *appsv1.Deployment
	Service        *corev1.Service
	NetworkPolicy  *networkingv1.NetworkPolicy

	Config       *AgentgatewayConfig
	ConfigYAML   []byte
	ConfigSHA256 string
	Endpoint     string
}

// ManifestOptions controls Kubernetes manifest rendering for Agentgateway v1.7.0.
type ManifestOptions struct {
	GatewayNamespace          string
	Image                     string
	Port                      int32
	AdminPort                 int32
	EgressNamespace           string
	EgressPodLabels           map[string]string
	OTLPNamespace             string
	OTLPPodLabels             map[string]string
	OTLPEnabled               bool
	UseSecretSessionKey       bool
	SessionKeySecretName      string
	SessionKeySecretKey       string
	ClientKeySecretName       string
	ClientKeySecretKey        string
	OwnershipLabels           map[string]string
	AuthorizedAgentNamespaces []string
}

// ResourceName returns the deterministic RFC 1123 Kubernetes resource name for a
// workload's model gateway objects inside the isolated gateway namespace.
func ResourceName(ref backend.WorkloadRef) string {
	ns := sanitizeDNSName(ref.Namespace, "default")
	name := sanitizeDNSName(ref.Name, "openclaw")
	combined := fmt.Sprintf("kc-gw-%s-%s", ns, name)
	if len(combined) > 63 {
		sum := sha256.Sum256([]byte(ref.Key()))
		suffix := hex.EncodeToString(sum[:4])
		combined = strings.TrimRight(combined[:54], "-") + "-" + suffix
	}
	return combined
}

// ClientKeySecretNameFor returns the per-workload client key Secret name in the
// isolated gateway namespace (created and owned by ClientSetApplier, F3).
func ClientKeySecretNameFor(ref backend.WorkloadRef) string {
	return ResourceName(ref) + ClientKeySecretSuffix
}

// BuildManifests renders and validates the full hardened Kubernetes ManifestBundle
// for desired using Agentgateway v1.7.0 (C-05, C-06, C-07, C-10).
func BuildManifests(
	desired *intent.OpenClawIntent,
	cfg *AgentgatewayConfig,
	configYAML []byte,
	opts ManifestOptions,
) (*ManifestBundle, error) {
	if desired == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}

	gwNS := strings.TrimSpace(opts.GatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}
	if err := ValidateNamespaceIsolation(gwNS, desired.Namespace, opts.AuthorizedAgentNamespaces); err != nil {
		return nil, err
	}

	image := strings.TrimSpace(opts.Image)
	if image == "" {
		image = DefaultAgentgatewayImage
	}
	if err := ValidatePinnedImage(image); err != nil {
		return nil, err
	}

	port := opts.Port
	if port <= 0 {
		port = DefaultGatewayPort
	}
	adminPort := opts.AdminPort
	if adminPort <= 0 {
		adminPort = DefaultAdminPort
	}

	ref := backend.WorkloadRefFromIntent(desired)
	resName := ResourceName(ref)

	sum := sha256.Sum256(configYAML)
	cfgDigest := hex.EncodeToString(sum[:])

	baseLabels := buildResourceLabels(resName, desired, opts.OwnershipLabels)
	selectorLabels := map[string]string{
		"app.kubernetes.io/name":       "kubeclaw-model-gateway",
		"app.kubernetes.io/instance":   resName,
		"app.kubernetes.io/component":  string(backend.ComponentModelGateway),
		"app.kubernetes.io/managed-by": ownership.ManagedByValue,
	}

	// C-05: Isolated namespace with PodSecurityAdmission restricted enforcement.
	namespaceObj := &corev1.Namespace{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{
			Name: gwNS,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":       ownership.ManagedByValue,
				"kubeclaw.ai/component":              string(backend.ComponentModelGateway),
				LabelCredentialProviderAuthorized:    "false",
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/audit":   "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
				"kubernetes.io/metadata.name":        gwNS,
			},
		},
	}

	// C-06 / C-10: ServiceAccount with automountServiceAccountToken: false and zero RBAC.
	automountFalse := false
	saObj := &corev1.ServiceAccount{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: gwNS,
			Labels:    maps.Clone(baseLabels),
		},
		AutomountServiceAccountToken: &automountFalse,
	}

	// C-05 / C-07: ConfigMap holds ONLY validated YAML referencing env vars, zero plaintext secrets.
	cmObj := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName + "-config",
			Namespace: gwNS,
			Labels:    maps.Clone(baseLabels),
			Annotations: map[string]string{
				AnnotationConfigSHA256: cfgDigest,
			},
		},
		Data: map[string]string{
			ConfigFileName: string(configYAML),
		},
	}

	envVars := buildContainerEnvVars(desired, opts)
	replicas := int32(1)
	runAsNonRoot := true
	runAsUser := DefaultNonRootUID
	runAsGroup := DefaultNonRootGID
	fsGroup := DefaultNonRootGID
	readOnlyRootFS := true
	allowPrivEsc := false
	tmpSizeLimit := resource.MustParse("16Mi")

	podLabels := maps.Clone(baseLabels)
	maps.Copy(podLabels, selectorLabels)

	// C-06 / C-07 / C-10: Hardened stateless Agentgateway v1.7.0 Deployment.
	deployObj := &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: gwNS,
			Labels:    maps.Clone(baseLabels),
			Annotations: map[string]string{
				AnnotationConfigSHA256:       cfgDigest,
				AnnotationGatewayImageDigest: extractImageDigest(image),
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: maps.Clone(selectorLabels),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: podLabels,
					Annotations: map[string]string{
						AnnotationConfigSHA256: cfgDigest,
					},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:           saObj.Name,
					AutomountServiceAccountToken: &automountFalse,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: &runAsNonRoot,
						RunAsUser:    &runAsUser,
						RunAsGroup:   &runAsGroup,
						FSGroup:      &fsGroup,
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{
						{
							Name:            "agentgateway",
							Image:           image,
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args: []string{
								"-f",
								ConfigMountPath + "/" + ConfigFileName,
							},
							Ports: []corev1.ContainerPort{
								{
									Name:          "http",
									ContainerPort: port,
									Protocol:      corev1.ProtocolTCP,
								},
								{
									Name:          "admin",
									ContainerPort: adminPort,
									Protocol:      corev1.ProtocolTCP,
								},
							},
							Env: envVars,
							SecurityContext: &corev1.SecurityContext{
								RunAsNonRoot:             &runAsNonRoot,
								RunAsUser:                &runAsUser,
								RunAsGroup:               &runAsGroup,
								ReadOnlyRootFilesystem:   &readOnlyRootFS,
								AllowPrivilegeEscalation: &allowPrivEsc,
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
								},
								SeccompProfile: &corev1.SeccompProfile{
									Type: corev1.SeccompProfileTypeRuntimeDefault,
								},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "config",
									MountPath: ConfigMountPath,
									ReadOnly:  true,
								},
								{
									Name:      "tmp",
									MountPath: "/tmp",
								},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									TCPSocket: &corev1.TCPSocketAction{
										Port: intstr.FromInt32(port),
									},
								},
								InitialDelaySeconds: 2,
								PeriodSeconds:       10,
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									TCPSocket: &corev1.TCPSocketAction{
										Port: intstr.FromInt32(port),
									},
								},
								InitialDelaySeconds: 5,
								PeriodSeconds:       15,
							},
							Resources: corev1.ResourceRequirements{
								Requests: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("50m"),
									corev1.ResourceMemory: resource.MustParse("64Mi"),
								},
								Limits: corev1.ResourceList{
									corev1.ResourceCPU:    resource.MustParse("500m"),
									corev1.ResourceMemory: resource.MustParse("256Mi"),
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "config",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{Name: cmObj.Name},
								},
							},
						},
						{
							Name: "tmp",
							VolumeSource: corev1.VolumeSource{
								EmptyDir: &corev1.EmptyDirVolumeSource{
									SizeLimit: &tmpSizeLimit,
								},
							},
						},
					},
				},
			},
		},
	}

	// C-06: ClusterIP-only internal Service (never LoadBalancer or NodePort).
	svcObj := &corev1.Service{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: gwNS,
			Labels:    maps.Clone(baseLabels),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: maps.Clone(selectorLabels),
			Ports: []corev1.ServicePort{
				{
					Name:       "http",
					Protocol:   corev1.ProtocolTCP,
					Port:       port,
					TargetPort: intstr.FromInt32(port),
				},
			},
		},
	}

	// C-06: Default-deny Ingress + Egress NetworkPolicy.
	netPolObj := buildNetworkPolicy(resName, gwNS, port, selectorLabels, baseLabels, desired, opts)

	endpoint := EndpointFor(ref, gwNS, port)

	bundle := &ManifestBundle{
		Namespace:      namespaceObj,
		ServiceAccount: saObj,
		ConfigMap:      cmObj,
		Deployment:     deployObj,
		Service:        svcObj,
		NetworkPolicy:  netPolObj,
		Config:         cfg,
		ConfigYAML:     slices.Clone(configYAML),
		ConfigSHA256:   cfgDigest,
		Endpoint:       endpoint,
	}

	if err := ValidateManifestBundle(bundle, desired.Namespace, opts.AuthorizedAgentNamespaces); err != nil {
		return nil, err
	}

	return bundle, nil
}

// ValidatePinnedImage enforces C-10: container images must be digest-pinned
// with @sha256: and must never use the mutable :latest tag.
func ValidatePinnedImage(image string) error {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-10 violation: model gateway container image must not be empty",
			"pin image to "+DefaultAgentgatewayImage,
			intent.ErrValidation,
		)
	}
	if strings.Contains(strings.ToLower(trimmed), ":latest") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-10 violation: model gateway image %q must not use :latest tag", trimmed),
			"pin image by immutable @sha256: digest",
			intent.ErrValidation,
		)
	}
	parts := strings.Split(trimmed, "@sha256:")
	if len(parts) != 2 || len(parts[1]) != 64 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-10 violation: model gateway image %q must be pinned with a 64-hex-char @sha256: digest", trimmed),
			"pin image to "+DefaultAgentgatewayImage,
			intent.ErrValidation,
		)
	}
	for _, ch := range parts[1] {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-10 violation: model gateway image %q has malformed sha256 digest", trimmed),
				"provide a valid lowercase hex @sha256: digest",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// ValidateManifestBundle audits a rendered ManifestBundle against all binding
// security conditions (C-05, C-06, C-07, C-10).
func ValidateManifestBundle(bundle *ManifestBundle, workloadNS string, authorizedAgentNamespaces []string) error {
	if bundle == nil || bundle.Namespace == nil || bundle.ServiceAccount == nil ||
		bundle.ConfigMap == nil || bundle.Deployment == nil || bundle.Service == nil || bundle.NetworkPolicy == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"incomplete model gateway manifest bundle",
			"render all required Kubernetes resources (Namespace, ServiceAccount, ConfigMap, Deployment, Service, NetworkPolicy)",
			intent.ErrValidation,
		)
	}

	gwNS := bundle.Namespace.Name
	if err := ValidateNamespaceIsolation(gwNS, workloadNS, authorizedAgentNamespaces); err != nil {
		return err
	}
	if bundle.Namespace.Labels[LabelCredentialProviderAuthorized] != "false" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05 violation: gateway namespace %q must label %s=false", gwNS, LabelCredentialProviderAuthorized),
			"mark the isolated gateway namespace as unauthorized for k8s-credential-provider",
			intent.ErrValidation,
		)
	}

	// Ensure every namespaced object resides strictly in the isolated gateway namespace.
	for kind, objNS := range map[string]string{
		"ServiceAccount": bundle.ServiceAccount.Namespace,
		"ConfigMap":      bundle.ConfigMap.Namespace,
		"Deployment":     bundle.Deployment.Namespace,
		"Service":        bundle.Service.Namespace,
		"NetworkPolicy":  bundle.NetworkPolicy.Namespace,
	} {
		if objNS != gwNS {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05 violation: %s namespace %q does not match isolated gateway namespace %q", kind, objNS, gwNS),
				"place all model gateway resources in the dedicated gateway namespace",
				intent.ErrValidation,
			)
		}
	}

	// C-06 / C-10: ServiceAccount automountServiceAccountToken must be false.
	if bundle.ServiceAccount.AutomountServiceAccountToken == nil || *bundle.ServiceAccount.AutomountServiceAccountToken {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-10 violation: ServiceAccount automountServiceAccountToken must be false",
			"set automountServiceAccountToken: false on the model gateway ServiceAccount",
			intent.ErrValidation,
		)
	}

	// C-07 / C-05: Validate ConfigMap YAML content and secret hygiene.
	rawCfg, ok := bundle.ConfigMap.Data[ConfigFileName]
	if !ok || strings.TrimSpace(rawCfg) == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"ConfigMap is missing "+ConfigFileName,
			"populate ConfigMap with validated Agentgateway v1.7.0 config.yaml",
			intent.ErrValidation,
		)
	}
	if err := ValidateConfigYAML([]byte(rawCfg)); err != nil {
		return err
	}

	// C-06 / C-07 / C-10: Deployment PodSpec and Container security hardening.
	podSpec := bundle.Deployment.Spec.Template.Spec
	if podSpec.HostNetwork || podSpec.HostPID || podSpec.HostIPC {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06/C-10 violation: Deployment podSpec must not enable hostNetwork, hostPID, or hostIPC",
			"disable hostNetwork, hostPID, and hostIPC on the model gateway pod",
			intent.ErrValidation,
		)
	}
	for _, vol := range podSpec.Volumes {
		if vol.HostPath != nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06/C-10 violation: Deployment volume %q must not use hostPath", vol.Name),
				"use read-only ConfigMap and size-bounded emptyDir volumes only",
				intent.ErrValidation,
			)
		}
	}
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-10 violation: Deployment podSpec.automountServiceAccountToken must be false",
			"set automountServiceAccountToken: false on the Agentgateway pod template",
			intent.ErrValidation,
		)
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-10 violation: pod securityContext.runAsNonRoot must be true",
			"set pod securityContext.runAsNonRoot: true",
			intent.ErrValidation,
		)
	}
	if podSpec.SecurityContext.SeccompProfile == nil || podSpec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-10 violation: pod securityContext.seccompProfile.type must be RuntimeDefault",
			"set pod securityContext.seccompProfile.type: RuntimeDefault",
			intent.ErrValidation,
		)
	}
	if len(podSpec.Containers) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"Deployment must declare at least one container",
			"configure the agentgateway container",
			intent.ErrValidation,
		)
	}
	for _, c := range podSpec.Containers {
		if err := ValidatePinnedImage(c.Image); err != nil {
			return err
		}
		sc := c.SecurityContext
		if sc == nil ||
			(sc.Privileged != nil && *sc.Privileged) ||
			sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
			sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
			sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
			sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
			sc.Capabilities == nil || !slices.Contains(sc.Capabilities.Drop, corev1.Capability("ALL")) ||
			len(sc.Capabilities.Add) > 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06/C-07/C-10 violation: container %q missing required hardened securityContext (privileged=false, runAsNonRoot, readOnlyRootFilesystem, allowPrivilegeEscalation=false, capabilities.drop=[ALL], capabilities.add=[], seccompProfile=RuntimeDefault)", c.Name),
				"enforce full hardened container securityContext",
				intent.ErrValidation,
			)
		}
		// C-05: Never place literal secret values in container env vars.
		for _, env := range c.Env {
			if env.Value != "" {
				if err := ValidateNoSecretLeaks(env.Value); err != nil {
					return err
				}
				if strings.Contains(strings.ToUpper(env.Name), "KEY") || strings.Contains(strings.ToUpper(env.Name), "SECRET") || strings.Contains(strings.ToUpper(env.Name), "TOKEN") {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentModelGateway,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("C-05 violation: secret env var %q must use SecretKeyRef, never literal Value", env.Name),
						"source credential env vars strictly via valueFrom.secretKeyRef in the isolated gateway namespace",
						intent.ErrValidation,
					)
				}
			}
		}
	}

	// C-06: Service must be ClusterIP only with zero externalIPs (zero external exposure).
	if bundle.Service.Spec.Type != corev1.ServiceTypeClusterIP {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-06 violation: Service type %q is forbidden; must be ClusterIP (zero external exposure)", bundle.Service.Spec.Type),
			"set Service.spec.type to ClusterIP",
			intent.ErrValidation,
		)
	}
	if len(bundle.Service.Spec.ExternalIPs) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: Service must not declare externalIPs (zero external exposure)",
			"remove spec.externalIPs from the model gateway Service",
			intent.ErrValidation,
		)
	}

	// C-06: Validate default-deny NetworkPolicy.
	if err := ValidateNetworkPolicy(bundle.NetworkPolicy); err != nil {
		return err
	}

	return nil
}

// forbiddenPrivatePrefixes covers all IPv4 and IPv6 private, link-local/metadata,
// CGNAT, and loopback address ranges that model gateway IPBlock egress must never reach (C-06).
var forbiddenPrivatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("::1/128"),
}

func isSelectorNonEmpty(sel *metav1.LabelSelector) bool {
	return sel != nil && (len(sel.MatchLabels) > 0 || len(sel.MatchExpressions) > 0)
}

func validateIPBlockNoPrivateOverlap(block *networkingv1.IPBlock, path string) error {
	cidr, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-06 violation: %s has invalid CIDR %q: %v", path, block.CIDR, err),
			"provide a valid CIDR prefix in ipBlock.cidr",
			intent.ErrValidation,
		)
	}
	cidr = cidr.Masked()

	excepts := make([]netip.Prefix, 0, len(block.Except))
	for xi, rawEx := range block.Except {
		ex, err := netip.ParsePrefix(strings.TrimSpace(rawEx))
		if err != nil {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: %s.except[%d] has invalid CIDR %q: %v", path, xi, rawEx, err),
				"provide valid CIDR prefixes in ipBlock.except",
				intent.ErrValidation,
			)
		}
		excepts = append(excepts, ex.Masked())
	}

	for _, forbidden := range forbiddenPrivatePrefixes {
		if !cidr.Overlaps(forbidden) {
			continue
		}
		// Because both are CIDR prefixes and they overlap, the intersection is
		// whichever prefix is more specific (larger bit length).
		intersection := forbidden
		if cidr.Bits() > forbidden.Bits() {
			intersection = cidr
		}
		covered := false
		for _, ex := range excepts {
			if ex.Overlaps(intersection) && ex.Bits() <= intersection.Bits() {
				covered = true
				break
			}
		}
		if !covered {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: %s CIDR %q overlaps forbidden private/metadata/loopback range %q without exclusion in except", path, cidr.String(), forbidden.String()),
				"exclude all IPv4 and IPv6 RFC 1918, link-local, CGNAT, and loopback CIDRs from IPBlock egress",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// ValidateNetworkPolicy enforces Security Condition C-06 on the model gateway NetworkPolicy:
//   - policyTypes must contain both Ingress and Egress (default-deny).
//   - Ingress must declare explicit ports and non-empty namespaceSelector + podSelector (never {} or ipBlock).
//   - Egress must declare explicit ports and must never overlap IPv4/IPv6 private, link-local/metadata,
//     CGNAT, or loopback ranges unless excluded in ipBlock.except.
func ValidateNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if np == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: model gateway NetworkPolicy must not be nil",
			"attach a default-deny Ingress+Egress NetworkPolicy",
			intent.ErrValidation,
		)
	}

	hasIngressType := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
	hasEgressType := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)
	if !hasIngressType || !hasEgressType {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: NetworkPolicy must declare both Ingress and Egress policyTypes for default-deny enforcement",
			"set spec.policyTypes: [Ingress, Egress]",
			intent.ErrValidation,
		)
	}

	if len(np.Spec.Ingress) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: NetworkPolicy must explicitly allow ingress from atenet-egress/agent path",
			"add a restricted ingress rule matching atenet-egress",
			intent.ErrValidation,
		)
	}
	for ii, rule := range np.Spec.Ingress {
		if len(rule.Ports) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: NetworkPolicy ingress[%d] must specify explicit ports (empty ports exposes admin port %d)", ii, DefaultAdminPort),
				"restrict ingress ports strictly to the model gateway listener port",
				intent.ErrValidation,
			)
		}
		if len(rule.From) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: NetworkPolicy ingress[%d] has empty 'from' (permits all sources)", ii),
				"restrict ingress strictly to atenet-egress namespaceSelector + podSelector",
				intent.ErrValidation,
			)
		}
		for pi, peer := range rule.From {
			if peer.IPBlock != nil {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-06 violation: NetworkPolicy ingress[%d].from[%d] uses ipBlock (external exposure forbidden)", ii, pi),
					"restrict ingress strictly via namespaceSelector + podSelector for atenet-egress",
					intent.ErrValidation,
				)
			}
			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-06 violation: NetworkPolicy ingress[%d].from[%d] must specify non-empty matchLabels/matchExpressions on both namespaceSelector and podSelector", ii, pi),
					"scope ingress strictly to atenet-egress pods in ate-system (never empty {} selectors)",
					intent.ErrValidation,
				)
			}
		}
	}

	if len(np.Spec.Egress) == 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: NetworkPolicy must declare explicit DNS and LLM provider egress rules",
			"allow egress strictly to DNS, configured LLM providers (excluding private CIDRs), and OTLP",
			intent.ErrValidation,
		)
	}
	for ei, rule := range np.Spec.Egress {
		if len(rule.Ports) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: NetworkPolicy egress[%d] must specify explicit ports (empty ports permits all ports/protocols)", ei),
				"restrict egress ports strictly to DNS (53), LLM HTTPS (443), and OTLP (4317/4318)",
				intent.ErrValidation,
			)
		}
		if len(rule.To) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentModelGateway,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: NetworkPolicy egress[%d] has empty 'to' (permits unrestricted egress)", ei),
				"explicitly scope every egress rule",
				intent.ErrValidation,
			)
		}
		for pi, peer := range rule.To {
			if peer.IPBlock != nil {
				if err := validateIPBlockNoPrivateOverlap(peer.IPBlock, fmt.Sprintf("NetworkPolicy egress[%d].to[%d]", ei, pi)); err != nil {
					return err
				}
				continue
			}
			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentModelGateway,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-06 violation: NetworkPolicy egress[%d].to[%d] must specify non-empty matchLabels/matchExpressions on namespaceSelector and podSelector", ei, pi),
					"explicitly scope cluster egress targets (e.g. kube-dns, otel-collector)",
					intent.ErrValidation,
				)
			}
		}
	}

	return nil
}

func buildResourceLabels(resName string, desired *intent.OpenClawIntent, ownershipLabels map[string]string) map[string]string {
	labels := map[string]string{
		"app.kubernetes.io/name":       "kubeclaw-model-gateway",
		"app.kubernetes.io/instance":   resName,
		"app.kubernetes.io/component":  string(backend.ComponentModelGateway),
		"app.kubernetes.io/managed-by": ownership.ManagedByValue,
		ownership.LabelManagedBy:       ownership.ManagedByValue,
		ownership.LabelComponent:       string(backend.ComponentModelGateway),
		ownership.LabelTarget:          string(intent.TargetKubernetes),
	}
	for k, v := range ownershipLabels {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			labels[k] = v
		}
	}
	if desired != nil {
		if _, ok := labels[ownership.LabelOwnerName]; !ok && desired.Name != "" {
			labels[ownership.LabelOwnerName] = sanitizeDNSName(desired.Name, "openclaw")
		}
		if _, ok := labels[ownership.LabelOwnerNamespace]; !ok && desired.Namespace != "" {
			labels[ownership.LabelOwnerNamespace] = sanitizeDNSName(desired.Namespace, "default")
		}
	}
	return labels
}

func buildContainerEnvVars(desired *intent.OpenClawIntent, opts ManifestOptions) []corev1.EnvVar {
	clientSecretName := strings.TrimSpace(opts.ClientKeySecretName)
	if clientSecretName == "" {
		clientSecretName = ClientKeySecretNameFor(backend.WorkloadRefFromIntent(desired))
	}
	clientSecretKey := strings.TrimSpace(opts.ClientKeySecretKey)
	if clientSecretKey == "" {
		clientSecretKey = ClientAPIKeySecretKey
	}

	envs := []corev1.EnvVar{
		{
			Name: ClientAPIKeyEnvVar,
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: clientSecretName},
					Key:                  clientSecretKey,
				},
			},
		},
	}

	if opts.UseSecretSessionKey {
		sessSecret := strings.TrimSpace(opts.SessionKeySecretName)
		if sessSecret == "" {
			sessSecret = "kubeclaw-gateway-session"
		}
		sessKey := strings.TrimSpace(opts.SessionKeySecretKey)
		if sessKey == "" {
			sessKey = "session-key"
		}
		envs = append(envs, corev1.EnvVar{
			Name: SessionKeyEnvVar,
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: sessSecret},
					Key:                  sessKey,
				},
			},
		})
	}

	// Collect active providers (primary + fallbacks) deterministically.
	providers := []intent.ModelProvider{desired.Model.Provider}
	for _, fb := range desired.Model.Fallbacks {
		if !slices.Contains(providers, fb.Provider) {
			providers = append(providers, fb.Provider)
		}
	}

	// Match workload gateway credentials to providers when declared; default to
	// isolated-namespace provider Secret names otherwise.
	gwCredByName := make(map[string]intent.CredentialIntent)
	for _, c := range desired.Credentials {
		if c.Expose == intent.CredentialExposeGateway {
			gwCredByName[strings.ToLower(c.Name)] = c
		}
	}

	for _, p := range providers {
		secretName := DefaultProviderSecretName(p)
		secretKey := "api-key"
		if cred, ok := gwCredByName[strings.ToLower(string(p))]; ok {
			if strings.TrimSpace(cred.SecretName) != "" {
				secretName = cred.SecretName
			}
			if strings.TrimSpace(cred.SecretKey) != "" {
				secretKey = cred.SecretKey
			}
		}
		envs = append(envs, corev1.EnvVar{
			Name: ProviderEnvVar(p),
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
					Key:                  secretKey,
				},
			},
		})
	}

	return envs
}

func buildNetworkPolicy(
	resName string,
	gwNS string,
	port int32,
	selectorLabels map[string]string,
	baseLabels map[string]string,
	desired *intent.OpenClawIntent,
	opts ManifestOptions,
) *networkingv1.NetworkPolicy {
	egressNS := strings.TrimSpace(opts.EgressNamespace)
	if egressNS == "" {
		egressNS = DefaultEgressNamespace
	}
	egressLabels := opts.EgressPodLabels
	if len(egressLabels) == 0 {
		egressLabels = map[string]string{
			DefaultEgressPodLabelKey: DefaultEgressPodLabelVal,
		}
	}

	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	gwPort := intstr.FromInt32(port)
	dnsPort := intstr.FromInt32(DefaultDNSPort)

	egressPorts := []networkingv1.NetworkPolicyPort{
		{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: DefaultHTTPSPort}},
	}
	if customPort := extractCustomBasePort(desired.Model.BaseURL); customPort > 0 && customPort != DefaultHTTPSPort {
		egressPorts = append(egressPorts, networkingv1.NetworkPolicyPort{
			Protocol: &tcp,
			Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: customPort},
		})
	}

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		// 1. DNS strictly to kube-system CoreDNS.
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": DefaultDNSNamespace,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							DefaultDNSPodLabelKey: DefaultDNSPodLabelVal,
						},
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
		// 2. HTTPS to external LLM provider APIs ONLY (all private/metadata/CGNAT CIDRs denied).
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					IPBlock: &networkingv1.IPBlock{
						CIDR:   "0.0.0.0/0",
						Except: slices.Clone(PrivateCIDRs),
					},
				},
			},
			Ports: egressPorts,
		},
	}

	// 3. Optional OTLP export strictly to the cluster OTel collector.
	if opts.OTLPEnabled {
		otlpNS := strings.TrimSpace(opts.OTLPNamespace)
		if otlpNS == "" {
			otlpNS = DefaultOTLPNamespace
		}
		otlpLabels := opts.OTLPPodLabels
		if len(otlpLabels) == 0 {
			otlpLabels = map[string]string{
				DefaultOTLPLabelKey: DefaultOTLPLabelVal,
			}
		}
		otlpGRPC := intstr.FromInt32(DefaultOTLPGRPCPort)
		otlpHTTP := intstr.FromInt32(DefaultOTLPHTTPPort)
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": otlpNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(otlpLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &otlpGRPC},
				{Protocol: &tcp, Port: &otlpHTTP},
			},
		})
	}

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: gwNS,
			Labels:    maps.Clone(baseLabels),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: maps.Clone(selectorLabels),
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
									"kubernetes.io/metadata.name": egressNS,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: maps.Clone(egressLabels),
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &gwPort},
					},
				},
			},
			Egress: egressRules,
		},
	}
}

func extractCustomBasePort(rawBaseURL string) int32 {
	trimmed := strings.TrimSpace(rawBaseURL)
	if trimmed == "" {
		return 0
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return 0
	}
	p := parsed.Port()
	if p == "" {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return int32(n)
}

func extractImageDigest(image string) string {
	idx := strings.Index(image, "@sha256:")
	if idx < 0 {
		return ""
	}
	return image[idx+1:]
}

// EndpointFor returns the in-cluster Model Gateway URL for ref. It is the single source of the
// per-workload gateway address used by manifests and the runtime renderer.
func EndpointFor(ref backend.WorkloadRef, gatewayNamespace string, port int32) string {
	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", ResourceName(ref), gatewayNamespace, port)
}
