package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// collectorHeaderValueRegex accepts only "${env:VAR}" with an optional allowlisted auth-scheme prefix.
var collectorHeaderValueRegex = regexp.MustCompile(`^(?:(?:Bearer|Basic|ApiKey|Api-Key|Token|Splunk) )?\$\{env:[A-Z][A-Z0-9_]*\}$`)

// Allowed collector component types (the part before an optional "/name" suffix).
var (
	allowedReceiverTypes  = []string{"otlp"}
	allowedExporterTypes  = []string{"debug", "nop", "otlp", "otlphttp"}
	allowedExtensionTypes = []string{"health_check"}
)

// WorkloadTelemetryConfig holds the rendered OTLP configuration, stable attributes,
// and ConfigMap for a single OpenClaw workload.
type WorkloadTelemetryConfig struct {
	Enabled       bool
	Endpoint      string
	Protocol      string
	ServiceName   string
	ResourceAttrs map[string]string
	// Env is the ordered container env for OTel SDKs. SecretKeyRef entries precede the
	// plain entries that reference them through Kubernetes $(VAR) expansion.
	Env          []corev1.EnvVar
	ConfigYAML   []byte
	ConfigSHA256 string
	ConfigMap    *corev1.ConfigMap
}

// CollectorManifestOptions configures rendering of the hardened gateway-mode
// OTel Collector Deployment. OTLP ports are fixed at 4317/4318 (normalized contract).
type CollectorManifestOptions struct {
	Namespace             string
	Name                  string
	Image                 string
	Forward               ForwardConfig
	OwnershipLabels       map[string]string
	ClusterServiceAliases []string
	ExtraCanaries         []string
}

// CollectorManifestBundle holds the complete set of hardened Kubernetes resources
// for the cluster OTel Collector gateway (zero CRDs, zero RBAC, zero DaemonSet).
type CollectorManifestBundle struct {
	Namespace      *corev1.Namespace
	ServiceAccount *corev1.ServiceAccount
	ConfigMap      *corev1.ConfigMap
	Deployment     *appsv1.Deployment
	Service        *corev1.Service
	NetworkPolicy  *networkingv1.NetworkPolicy
}

// ResourceName returns the deterministic RFC 1123 ConfigMap name for a workload's
// OTLP telemetry configuration. A hash of the full ref key prevents collisions
// between names that sanitize or truncate to the same prefix.
func ResourceName(ref backend.WorkloadRef) string {
	sum := sha256.Sum256([]byte(ref.Key()))
	return "kc-otel-" + sanitizeDNSName(ref.Name, "openclaw") + "-" + hex.EncodeToString(sum[:4])
}

// BuildWorkloadTelemetryConfig validates cfg against desired and produces a deterministic,
// secret-free WorkloadTelemetryConfig and ConfigMap.
func BuildWorkloadTelemetryConfig(
	desired *intent.OpenClawIntent,
	cfg backend.TelemetryConfig,
	applyOpts backend.ApplyOptions,
	valOpts ValidationOptions,
) (*WorkloadTelemetryConfig, error) {
	if desired == nil {
		return nil, policyErr("desired intent must not be nil", "provide a normalized OpenClawIntent")
	}
	parsed, normProto, err := ValidateConfig(cfg, valOpts)
	if err != nil {
		return nil, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = DefaultServiceNamePrefix + "-" + sanitizeDNSName(ref.Name, "workload")
	}

	attrs := buildStableResourceAttributes(desired, cfg.ResourceAttrs)
	if err := validateResourceAttributes(attrs, valOpts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}

	var env []corev1.EnvVar
	plain := map[string]string{
		"OTEL_SERVICE_NAME":        serviceName,
		"OTEL_RESOURCE_ATTRIBUTES": formatOTelResourceAttributes(attrs),
	}
	if cfg.Enabled {
		// Workloads export unauthenticated to the in-cluster collector. Backend
		// credentials live only in the collector (ForwardConfig.Headers); a workload
		// env var would be readable by the agent and captured in snapshots (ADR-009, C-03).
		plain["OTEL_EXPORTER_OTLP_ENDPOINT"] = parsed.Raw
		plain["OTEL_EXPORTER_OTLP_PROTOCOL"] = normProto
		plain["OTEL_TRACES_EXPORTER"] = exporterFlag(cfg.TracesEnabled)
		plain["OTEL_METRICS_EXPORTER"] = exporterFlag(cfg.MetricsEnabled)
		plain["OTEL_LOGS_EXPORTER"] = exporterFlag(cfg.LogsEnabled)
	} else {
		plain["OTEL_SDK_DISABLED"] = "true"
		plain["OTEL_TRACES_EXPORTER"] = "none"
		plain["OTEL_METRICS_EXPORTER"] = "none"
		plain["OTEL_LOGS_EXPORTER"] = "none"
	}
	for _, k := range slices.Sorted(maps.Keys(plain)) {
		env = append(env, corev1.EnvVar{Name: k, Value: plain[k]})
	}

	doc := map[string]any{
		"apiVersion": "telemetry.kubeclaw.ai/v1alpha1",
		"kind":       "WorkloadOTLPConfig",
		"enabled":    cfg.Enabled,
		"endpoint":   parsed.Raw,
		"protocol":   normProto,
		"signals": map[string]bool{
			"traces":  cfg.Enabled && cfg.TracesEnabled,
			"metrics": cfg.Enabled && cfg.MetricsEnabled,
			"logs":    cfg.Enabled && cfg.LogsEnabled,
		},
		"serviceName":        serviceName,
		"resourceAttributes": attrs,
		"env":                plain,
	}
	rawYAML, err := sigsyaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode workload telemetry yaml: %w", err)
	}
	if err := ValidateNoSecretLeaks(string(rawYAML), valOpts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rawYAML)
	cfgSHA := hex.EncodeToString(sum[:])

	resName := ResourceName(ref)
	cm := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        resName,
			Namespace:   desired.Namespace,
			Labels:      buildWorkloadLabels(resName, desired, applyOpts.OwnershipLabels),
			Annotations: map[string]string{AnnotationConfigSHA256: cfgSHA},
		},
		Data: map[string]string{WorkloadConfigFileName: string(rawYAML)},
	}

	return &WorkloadTelemetryConfig{
		Enabled:       cfg.Enabled,
		Endpoint:      parsed.Raw,
		Protocol:      normProto,
		ServiceName:   serviceName,
		ResourceAttrs: attrs,
		Env:           env,
		ConfigYAML:    rawYAML,
		ConfigSHA256:  cfgSHA,
		ConfigMap:     cm,
	}, nil
}

// RenderCollectorConfig renders the hardened OpenTelemetry Collector configuration.
// The default exporter is "debug" (basic verbosity), so no storage UI is required.
// When Forward.Enabled, an OTLP exporter is added with verified TLS (plaintext only
// to cluster-local or explicitly allowed hosts) and Secret-backed ${env:...} headers.
func RenderCollectorConfig(opts CollectorManifestOptions) ([]byte, []corev1.EnvVar, error) {
	valOpts := ValidationOptions{
		ClusterServiceAliases: opts.ClusterServiceAliases,
		ExtraSecretCanaries:   opts.ExtraCanaries,
	}
	parsedFwd, fwdProto, err := ValidateForwardConfig(opts.Forward, valOpts)
	if err != nil {
		return nil, nil, err
	}

	exporters := map[string]any{
		"debug": map[string]any{"verbosity": "basic"},
	}
	pipelineExporters := []string{"debug"}

	var secretEnv []corev1.EnvVar
	if opts.Forward.Enabled {
		exporterName := "otlp/forward"
		if fwdProto == ProtocolHTTPProtobuf {
			exporterName = "otlphttp/forward"
		}
		fwdCfg := map[string]any{
			"endpoint": parsedFwd.Raw,
			"tls":      map[string]any{"insecure": parsedFwd.Plaintext},
		}
		if len(opts.Forward.Headers) > 0 {
			headers := make(map[string]string, len(opts.Forward.Headers))
			for _, h := range opts.Forward.Headers {
				envName := headerEnvVarName(h.HeaderName)
				headers[h.HeaderName] = h.Prefix + "${env:" + envName + "}"
				secretEnv = append(secretEnv, corev1.EnvVar{
					Name: envName,
					ValueFrom: &corev1.EnvVarSource{
						SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: h.SecretName},
							Key:                  h.SecretKey,
						},
					},
				})
			}
			fwdCfg["headers"] = headers
		}
		exporters[exporterName] = fwdCfg
		pipelineExporters = append(pipelineExporters, exporterName)
	}

	pipeline := func() map[string]any {
		return map[string]any{
			"receivers":  []string{"otlp"},
			"processors": []string{"memory_limiter", "batch"},
			"exporters":  slices.Clone(pipelineExporters),
		}
	}
	doc := map[string]any{
		"receivers": map[string]any{
			"otlp": map[string]any{
				"protocols": map[string]any{
					"grpc": map[string]any{"endpoint": fmt.Sprintf("0.0.0.0:%d", DefaultOTLPGRPCPort)},
					"http": map[string]any{"endpoint": fmt.Sprintf("0.0.0.0:%d", DefaultOTLPHTTPPort)},
				},
			},
		},
		"processors": map[string]any{
			"memory_limiter": map[string]any{"check_interval": "1s", "limit_mib": 400, "spike_limit_mib": 100},
			"batch":          map[string]any{"send_batch_size": 1024, "timeout": "5s"},
		},
		"exporters": exporters,
		"extensions": map[string]any{
			"health_check": map[string]any{"endpoint": fmt.Sprintf("0.0.0.0:%d", DefaultHealthPort)},
		},
		"service": map[string]any{
			"extensions": []string{"health_check"},
			"pipelines": map[string]any{
				"traces":  pipeline(),
				"metrics": pipeline(),
				"logs":    pipeline(),
			},
			"telemetry": map[string]any{"logs": map[string]any{"level": "info"}},
		},
	}

	raw, err := sigsyaml.Marshal(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("encode collector config yaml: %w", err)
	}
	fwdValOpts := valOpts
	fwdValOpts.AllowPlaintextNonClusterHTTP = opts.Forward.AllowPlaintextNonCluster
	if err := ValidateCollectorConfigYAML(raw, fwdValOpts); err != nil {
		return nil, nil, err
	}
	return raw, secretEnv, nil
}

// BuildCollectorManifests constructs and validates the hardened cluster OTel Collector
// gateway bundle (Namespace, ServiceAccount, ConfigMap, Deployment, Service, NetworkPolicy).
func BuildCollectorManifests(opts CollectorManifestOptions) (*CollectorManifestBundle, error) {
	ns := strings.TrimSpace(opts.Namespace)
	if ns == "" {
		ns = DefaultTelemetryNamespace
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = DefaultCollectorName
	}
	if !rfc1123LabelRegex.MatchString(ns) || !rfc1123LabelRegex.MatchString(name) || len(name) > 50 {
		return nil, policyErr("collector namespace and name must be RFC 1123 labels (name at most 50 characters)", "use names such as otel-system / otel-collector")
	}
	if err := ValidateClusterServiceAliases(opts.ClusterServiceAliases); err != nil {
		return nil, err
	}
	image := opts.Image
	if image == "" {
		image = OTelCollectorImage
	}
	if err := ValidatePinnedImage(image); err != nil {
		return nil, err
	}

	cfgYAML, secretEnv, err := RenderCollectorConfig(opts)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cfgYAML)
	cfgSHA := hex.EncodeToString(sum[:])

	selectorLabels := map[string]string{
		ownership.LabelAppName:        name,
		"app.kubernetes.io/component": string(backend.ComponentTelemetry),
	}
	baseLabels := map[string]string{
		ownership.LabelAppName:        name,
		"app.kubernetes.io/component": string(backend.ComponentTelemetry),
		ownership.LabelAppManagedBy:   ownership.ManagedByValue,
	}
	for k, v := range opts.OwnershipLabels {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			if _, reserved := selectorLabels[k]; !reserved {
				baseLabels[k] = v
			}
		}
	}

	f, t := false, true
	uid, gid := DefaultNonRootUID, DefaultNonRootGID
	replicas := int32(1)
	tmpSizeLimit := resource.MustParse("16Mi")
	runtimeDefault := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}

	nsObj := &corev1.Namespace{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{
			Name: ns,
			Labels: map[string]string{
				ownership.LabelAppManagedBy:          ownership.ManagedByValue,
				ownership.LabelComponent:             string(backend.ComponentTelemetry),
				"kubernetes.io/metadata.name":        ns,
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/audit":   "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
			},
		},
	}
	saObj := &corev1.ServiceAccount{
		TypeMeta:                     metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta:                   metav1.ObjectMeta{Name: name, Namespace: ns, Labels: maps.Clone(baseLabels)},
		AutomountServiceAccountToken: &f,
	}
	cmObj := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        name + "-config",
			Namespace:   ns,
			Labels:      maps.Clone(baseLabels),
			Annotations: map[string]string{AnnotationConfigSHA256: cfgSHA},
		},
		Data: map[string]string{CollectorConfigFileName: string(cfgYAML)},
	}
	podLabels := maps.Clone(baseLabels)
	maps.Copy(podLabels, selectorLabels)
	healthProbe := func(initial, period int32) *corev1.Probe {
		return &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{Path: "/", Port: intstr.FromString("health")},
			},
			InitialDelaySeconds: initial,
			PeriodSeconds:       period,
		}
	}
	deployObj := &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    maps.Clone(baseLabels),
			Annotations: map[string]string{
				AnnotationConfigSHA256:     cfgSHA,
				AnnotationCollectorVersion: OTelCollectorVersion,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: maps.Clone(selectorLabels)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      podLabels,
					Annotations: map[string]string{AnnotationConfigSHA256: cfgSHA},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:           name,
					AutomountServiceAccountToken: &f,
					EnableServiceLinks:           &f,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   &t,
						RunAsUser:      &uid,
						RunAsGroup:     &gid,
						FSGroup:        &gid,
						SeccompProfile: runtimeDefault.DeepCopy(),
					},
					Containers: []corev1.Container{{
						Name:            "otel-collector",
						Image:           image,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            []string{CollectorConfigArg},
						Ports: []corev1.ContainerPort{
							{Name: "otlp-grpc", ContainerPort: DefaultOTLPGRPCPort, Protocol: corev1.ProtocolTCP},
							{Name: "otlp-http", ContainerPort: DefaultOTLPHTTPPort, Protocol: corev1.ProtocolTCP},
							{Name: "health", ContainerPort: DefaultHealthPort, Protocol: corev1.ProtocolTCP},
						},
						Env: secretEnv,
						SecurityContext: &corev1.SecurityContext{
							RunAsNonRoot:             &t,
							RunAsUser:                &uid,
							RunAsGroup:               &gid,
							ReadOnlyRootFilesystem:   &t,
							AllowPrivilegeEscalation: &f,
							Privileged:               &f,
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
							SeccompProfile:           runtimeDefault.DeepCopy(),
						},
						VolumeMounts: []corev1.VolumeMount{
							{Name: "config", MountPath: ConfigMountPath, ReadOnly: true},
							{Name: "tmp", MountPath: "/tmp"},
						},
						ReadinessProbe: healthProbe(2, 10),
						LivenessProbe:  healthProbe(5, 15),
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("100m"),
								corev1.ResourceMemory: resource.MustParse("128Mi"),
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("500m"),
								corev1.ResourceMemory: resource.MustParse("512Mi"),
							},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: cmObj.Name},
						}}},
						{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &tmpSizeLimit}}},
					},
				},
			},
		},
	}
	svcObj := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: maps.Clone(baseLabels)},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: maps.Clone(selectorLabels),
			Ports: []corev1.ServicePort{
				{Name: "otlp-grpc", Protocol: corev1.ProtocolTCP, Port: DefaultOTLPGRPCPort, TargetPort: intstr.FromInt32(DefaultOTLPGRPCPort)},
				{Name: "otlp-http", Protocol: corev1.ProtocolTCP, Port: DefaultOTLPHTTPPort, TargetPort: intstr.FromInt32(DefaultOTLPHTTPPort)},
			},
		},
	}
	npObj, err := buildCollectorNetworkPolicy(name, ns, selectorLabels, baseLabels, opts.Forward, valOpts(opts))
	if err != nil {
		return nil, err
	}

	bundle := &CollectorManifestBundle{
		Namespace:      nsObj,
		ServiceAccount: saObj,
		ConfigMap:      cmObj,
		Deployment:     deployObj,
		Service:        svcObj,
		NetworkPolicy:  npObj,
	}
	bopts := valOpts(opts)
	bopts.AllowPlaintextNonClusterHTTP = opts.Forward.AllowPlaintextNonCluster
	if err := ValidateCollectorManifestBundle(bundle, bopts); err != nil {
		return nil, err
	}
	return bundle, nil
}

func valOpts(opts CollectorManifestOptions) ValidationOptions {
	return ValidationOptions{
		ClusterServiceAliases: opts.ClusterServiceAliases,
		ExtraSecretCanaries:   opts.ExtraCanaries,
	}
}

// ValidateReleaseReadiness enforces C-10 release readiness: the full static audit
// plus every container image pinned to the verified OTelCollectorImage digest.
func ValidateReleaseReadiness(bundle *CollectorManifestBundle) error {
	if err := ValidateCollectorManifestBundle(bundle, ValidationOptions{}); err != nil {
		return err
	}
	for _, c := range bundle.Deployment.Spec.Template.Spec.Containers {
		if !strings.HasSuffix(c.Image, "@"+OTelCollectorDigest) {
			return policyErr(
				fmt.Sprintf("C-10 release gate: container %q image %q is not pinned to the verified digest %s", c.Name, c.Image, OTelCollectorDigest),
				"use "+OTelCollectorImage+" or update OTelCollectorDigest after verifying the new release",
			)
		}
	}
	return nil
}

// ValidateCollectorManifestBundle statically audits the OTel Collector manifests
// against ADR-014, C-06, C-10, and NT-13.
func ValidateCollectorManifestBundle(bundle *CollectorManifestBundle, opts ValidationOptions) error {
	if bundle == nil || bundle.Namespace == nil || bundle.ServiceAccount == nil ||
		bundle.ConfigMap == nil || bundle.Deployment == nil || bundle.Service == nil || bundle.NetworkPolicy == nil {
		return policyErr(
			"incomplete OTel collector manifest bundle",
			"include Namespace, ServiceAccount, ConfigMap, Deployment, Service, and NetworkPolicy",
		)
	}

	ns := bundle.Namespace.Name
	if ns == "" {
		return policyErr("collector Namespace name must not be empty", "set metadata.name on the collector Namespace")
	}
	if bundle.Namespace.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return policyErr(
			fmt.Sprintf("collector Namespace %q must enforce Pod Security Admission 'restricted'", ns),
			"set pod-security.kubernetes.io/enforce: restricted",
		)
	}
	for _, o := range []struct {
		kind string
		ns   string
	}{
		{"ServiceAccount", bundle.ServiceAccount.Namespace},
		{"ConfigMap", bundle.ConfigMap.Namespace},
		{"Deployment", bundle.Deployment.Namespace},
		{"Service", bundle.Service.Namespace},
		{"NetworkPolicy", bundle.NetworkPolicy.Namespace},
	} {
		if o.ns != ns {
			return policyErr(
				fmt.Sprintf("%s namespace %q does not match collector namespace %q", o.kind, o.ns, ns),
				"place all collector resources in the same dedicated telemetry namespace",
			)
		}
	}

	if bundle.ServiceAccount.AutomountServiceAccountToken == nil || *bundle.ServiceAccount.AutomountServiceAccountToken {
		return policyErr("NT-13 violation: ServiceAccount automountServiceAccountToken must be false", "set automountServiceAccountToken: false")
	}

	rawCfg, ok := bundle.ConfigMap.Data[CollectorConfigFileName]
	if !ok || strings.TrimSpace(rawCfg) == "" {
		return policyErr("collector ConfigMap is missing "+CollectorConfigFileName, "populate the ConfigMap with the hardened collector config")
	}
	if err := ValidateCollectorConfigYAML([]byte(rawCfg), opts); err != nil {
		return err
	}

	dep := bundle.Deployment
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas < 1 {
		return policyErr("collector Deployment replicas must be >= 1", "set spec.replicas >= 1")
	}
	podLabels := dep.Spec.Template.Labels
	if dep.Spec.Selector == nil || len(dep.Spec.Selector.MatchExpressions) > 0 || !labelsSubset(dep.Spec.Selector.MatchLabels, podLabels) {
		return policyErr("collector Deployment selector must be non-empty matchLabels matching the pod template", "align spec.selector.matchLabels with template labels")
	}

	podSpec := dep.Spec.Template.Spec
	if podSpec.HostNetwork || podSpec.HostPID || podSpec.HostIPC {
		return policyErr("NT-13 violation: collector pod must not enable hostNetwork, hostPID, or hostIPC", "disable host namespaces")
	}
	if podSpec.ServiceAccountName != bundle.ServiceAccount.Name {
		return policyErr(
			fmt.Sprintf("collector pod serviceAccountName %q must be the bundled ServiceAccount %q", podSpec.ServiceAccountName, bundle.ServiceAccount.Name),
			"use the dedicated zero-RBAC collector ServiceAccount",
		)
	}
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		return policyErr("NT-13 violation: collector pod automountServiceAccountToken must be false", "set automountServiceAccountToken: false on the pod template")
	}
	for _, vol := range podSpec.Volumes {
		if vol.HostPath != nil {
			return policyErr(
				fmt.Sprintf("ADR-014/NT-13 violation: collector volume %q must not use hostPath", vol.Name),
				"use ConfigMap, Secret, and size-bounded emptyDir volumes only",
			)
		}
		switch {
		case vol.ConfigMap != nil, vol.Secret != nil:
		case vol.EmptyDir != nil:
			if vol.EmptyDir.SizeLimit == nil || vol.EmptyDir.Medium != corev1.StorageMediumDefault {
				return policyErr(fmt.Sprintf("collector emptyDir volume %q must be disk-backed with a sizeLimit", vol.Name), "set emptyDir.sizeLimit")
			}
		default:
			return policyErr(
				fmt.Sprintf("collector volume %q uses a forbidden volume type", vol.Name),
				"use ConfigMap, Secret, and size-bounded emptyDir volumes only",
			)
		}
	}
	psc := podSpec.SecurityContext
	if psc == nil || psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot || (psc.RunAsUser != nil && *psc.RunAsUser == 0) {
		return policyErr("NT-13 violation: collector pod securityContext.runAsNonRoot must be true with a non-zero runAsUser", "set pod securityContext.runAsNonRoot: true")
	}
	if psc.SeccompProfile == nil || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return policyErr("NT-13 violation: collector pod seccompProfile.type must be RuntimeDefault", "set pod securityContext.seccompProfile.type: RuntimeDefault")
	}
	if len(podSpec.InitContainers) > 0 || len(podSpec.EphemeralContainers) > 0 {
		return policyErr("collector pod must not declare initContainers or ephemeralContainers", "run only the hardened otel-collector container")
	}
	if len(podSpec.Containers) != 1 {
		return policyErr("collector Deployment must declare exactly one container", "run only the hardened otel-collector container")
	}
	for _, c := range podSpec.Containers {
		if err := auditCollectorContainer(c, opts); err != nil {
			return err
		}
	}

	svc := bundle.Service
	if svc.Spec.Type != corev1.ServiceTypeClusterIP {
		return policyErr(
			fmt.Sprintf("C-06 violation: collector Service type %q is forbidden; must be ClusterIP", svc.Spec.Type),
			"set Service.spec.type to ClusterIP",
		)
	}
	if len(svc.Spec.ExternalIPs) > 0 || svc.Spec.LoadBalancerIP != "" || svc.Spec.ExternalName != "" {
		return policyErr("C-06 violation: collector Service must not declare externalIPs, loadBalancerIP, or externalName", "remove external exposure fields")
	}
	if len(svc.Spec.Selector) == 0 || !labelsSubset(svc.Spec.Selector, podLabels) {
		return policyErr("collector Service selector must be non-empty and match the collector pod labels", "align Service.spec.selector with the pod template")
	}
	for _, p := range svc.Spec.Ports {
		if p.NodePort != 0 || (p.Port != DefaultOTLPGRPCPort && p.Port != DefaultOTLPHTTPPort) {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector Service port %d is not an OTLP port or sets a nodePort", p.Port),
				"expose only 4317 and 4318 without nodePort",
			)
		}
	}

	if err := ValidateCollectorNetworkPolicy(bundle.NetworkPolicy, podLabels); err != nil {
		return err
	}
	return auditCollectorForwarding([]byte(rawCfg), bundle.NetworkPolicy.Spec.Egress, podSpec.Containers[0].Env, opts)
}

func auditCollectorForwarding(raw []byte, rules []networkingv1.NetworkPolicyEgressRule, env []corev1.EnvVar, opts ValidationOptions) error {
	var config struct {
		Exporters map[string]struct {
			Endpoint string            `json:"endpoint"`
			Headers  map[string]string `json:"headers"`
		} `json:"exporters"`
	}
	if err := sigsyaml.Unmarshal(raw, &config); err != nil {
		return policyErr("invalid collector exporter configuration", "check the collector ConfigMap")
	}
	var endpoint *ParsedEndpoint
	for name, exporter := range config.Exporters {
		typ, _, _ := strings.Cut(name, "/")
		if typ != "otlp" && typ != "otlphttp" {
			continue
		}
		if endpoint != nil {
			return policyErr("collector must have at most one forwarding backend", "declare one OTLP forward exporter")
		}
		parsed, err := ValidateEndpoint(exporter.Endpoint, opts)
		if err != nil {
			return err
		}
		endpoint = &parsed
		for _, header := range exporter.Headers {
			_, name, _ := strings.Cut(header, "${env:")
			name = strings.TrimSuffix(name, "}")
			if !slices.ContainsFunc(env, func(variable corev1.EnvVar) bool {
				return variable.Name == name && variable.ValueFrom != nil && variable.ValueFrom.SecretKeyRef != nil
			}) {
				return policyErr("collector forwarding header has no Secret-backed environment variable", "add the matching SecretKeyRef to the collector container")
			}
		}
	}
	_, dns := baselineCollectorPolicyRules()
	forwardingRules := 0
	for _, rule := range rules {
		if equality.Semantic.DeepEqual(rule, dns) {
			continue
		}
		forwardingRules++
		if endpoint == nil || len(rule.Ports) != 1 || !equality.Semantic.DeepEqual(rule.Ports[0], collectorPolicyPort(corev1.ProtocolTCP, endpoint.Port)) {
			return policyErr("collector egress does not match the forwarding endpoint port", "allow DNS and the forwarding endpoint port only")
		}
		for _, peer := range rule.To {
			if endpoint.ClusterLocal == (peer.IPBlock != nil) {
				return policyErr("collector egress does not match the forwarding endpoint location", "use backend selectors for Services and backend CIDRs for external exporters")
			}
		}
	}
	if endpoint != nil && forwardingRules != 1 {
		return policyErr("collector forwarding requires one backend egress rule", "scope forwarding to the configured backend")
	}
	return nil
}

func auditCollectorContainer(c corev1.Container, opts ValidationOptions) error {
	if err := ValidatePinnedImage(c.Image); err != nil {
		return err
	}
	sc := c.SecurityContext
	if sc == nil ||
		(sc.Privileged != nil && *sc.Privileged) ||
		sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
		(sc.RunAsUser != nil && *sc.RunAsUser == 0) ||
		sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
		sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
		sc.Capabilities == nil || !slices.Contains(sc.Capabilities.Drop, corev1.Capability("ALL")) ||
		len(sc.Capabilities.Add) > 0 ||
		(sc.ProcMount != nil && *sc.ProcMount != corev1.DefaultProcMount) {
		return policyErr(
			fmt.Sprintf("NT-13 violation: container %q lacks the hardened securityContext (runAsNonRoot, non-zero runAsUser, readOnlyRootFilesystem, allowPrivilegeEscalation=false, drop ALL, no added caps, seccomp RuntimeDefault)", c.Name),
			"apply the full hardened container securityContext",
		)
	}
	for _, p := range c.Ports {
		if p.HostPort != 0 || p.HostIP != "" {
			return policyErr(fmt.Sprintf("C-06 violation: container %q must not bind hostPort", c.Name), "remove hostPort/hostIP")
		}
	}
	if len(c.EnvFrom) > 0 {
		return policyErr(fmt.Sprintf("container %q must not use envFrom", c.Name), "declare individual env vars with secretKeyRef")
	}
	for _, env := range c.Env {
		if env.ValueFrom != nil {
			if env.ValueFrom.SecretKeyRef == nil {
				return policyErr(fmt.Sprintf("container %q env %q may only use valueFrom.secretKeyRef", c.Name, env.Name), "use secretKeyRef for header credentials")
			}
			continue
		}
		if IsSensitiveKey(env.Name) && env.Value != "" {
			return policyErr(
				fmt.Sprintf("sensitive env var %q must use secretKeyRef, never a literal value", env.Name),
				"source credentials via valueFrom.secretKeyRef",
			)
		}
		if err := ValidateNoSecretLeaks(env.Value, opts.ExtraSecretCanaries...); err != nil {
			return err
		}
	}
	// Command and Args are fixed: any extra --config (yaml:, env:, file:, http:) source,
	// --set, or --feature-gates flag would bypass the audited ConfigMap and component allowlist.
	if len(c.Command) > 0 || !slices.Equal(c.Args, []string{CollectorConfigArg}) {
		return policyErr(
			fmt.Sprintf("container %q must not set command and must use exactly args [%s]", c.Name, CollectorConfigArg),
			"remove command overrides and extra collector flags; configure the collector through the audited ConfigMap",
		)
	}
	return nil
}

// ValidateCollectorConfigYAML audits OTel Collector configuration YAML:
//   - parses cleanly (duplicate keys rejected)
//   - only the otlp receiver, with both grpc (4317) and http (4318) protocols
//   - only debug/nop/otlp/otlphttp exporters (no ClickStack/HyperDX/vendor UI coupling)
//   - debug exporter verbosity basic (no payload dumps to logs)
//   - only the health_check extension (no pprof/zpages debug listeners)
//   - OTLP exporter endpoints pass ValidateEndpoint; tls.insecure only for http:// endpoints
//   - no insecure_skip_verify: true anywhere; headers only ${env:VAR} references
//   - every pipeline references declared components
func ValidateCollectorConfigYAML(raw []byte, opts ValidationOptions) error {
	if err := ValidateNoSecretLeaks(string(raw), opts.ExtraSecretCanaries...); err != nil {
		return err
	}
	var parsed map[string]any
	if err := sigsyaml.UnmarshalStrict(raw, &parsed); err != nil {
		return policyErr("invalid OTel collector YAML (parse error or duplicate keys)", "provide valid YAML without duplicate keys")
	}
	if hasInsecureSkipVerify(parsed) {
		return policyErr("OTel collector config contains forbidden insecure_skip_verify: true", "remove insecure_skip_verify")
	}

	receivers, _ := parsed["receivers"].(map[string]any)
	if err := checkComponentTypes("receiver", receivers, allowedReceiverTypes); err != nil {
		return err
	}
	otlp, _ := receivers["otlp"].(map[string]any)
	protocols, _ := otlp["protocols"].(map[string]any)
	for proto, port := range map[string]int32{"grpc": DefaultOTLPGRPCPort, "http": DefaultOTLPHTTPPort} {
		pc, ok := protocols[proto].(map[string]any)
		ep, _ := pc["endpoint"].(string)
		if !ok || !strings.HasSuffix(ep, ":"+strconv.Itoa(int(port))) {
			return policyErr(
				fmt.Sprintf("OTel collector config must enable receivers.otlp.protocols.%s on port %d", proto, port),
				"configure the normalized OTLP receivers on 4317/4318",
			)
		}
	}

	extensions, _ := parsed["extensions"].(map[string]any)
	if err := checkComponentTypes("extension", extensions, allowedExtensionTypes); err != nil {
		return err
	}

	exporters, _ := parsed["exporters"].(map[string]any)
	if len(exporters) == 0 {
		return policyErr("OTel collector config must declare at least one exporter (debug by default)", "configure the debug exporter")
	}
	if err := checkComponentTypes("exporter", exporters, allowedExporterTypes); err != nil {
		return err
	}
	for expName, rawExp := range exporters {
		expType, _, _ := strings.Cut(expName, "/")
		expCfg, _ := rawExp.(map[string]any)
		switch expType {
		case "debug":
			if v, ok := expCfg["verbosity"]; ok && v != "basic" {
				return policyErr(
					fmt.Sprintf("exporter %q must use verbosity basic (detailed/normal would log attribute payloads)", expName),
					"set verbosity: basic",
				)
			}
		case "otlp", "otlphttp":
			if err := auditOTLPExporter(expName, expCfg, opts); err != nil {
				return err
			}
		}
	}

	service, _ := parsed["service"].(map[string]any)
	if svcExt, ok := service["extensions"].([]any); ok {
		for _, e := range svcExt {
			s, _ := e.(string)
			if _, declared := extensions[s]; !declared {
				return policyErr(fmt.Sprintf("service extension %q is not declared", s), "declare every referenced extension")
			}
		}
	}
	pipelines, _ := service["pipelines"].(map[string]any)
	if len(pipelines) == 0 {
		return policyErr("OTel collector config must declare service pipelines", "configure traces, metrics, and logs pipelines")
	}
	for pName, rawP := range pipelines {
		p, _ := rawP.(map[string]any)
		for field, declared := range map[string]map[string]any{"receivers": receivers, "exporters": exporters} {
			list, _ := p[field].([]any)
			if len(list) == 0 {
				return policyErr(fmt.Sprintf("pipeline %q must declare %s", pName, field), "declare pipeline components")
			}
			for _, item := range list {
				s, _ := item.(string)
				if _, ok := declared[s]; !ok {
					return policyErr(fmt.Sprintf("pipeline %q references undeclared %s %q", pName, strings.TrimSuffix(field, "s"), s), "declare every referenced component")
				}
			}
		}
	}
	return nil
}

func auditOTLPExporter(expName string, expCfg map[string]any, opts ValidationOptions) error {
	ep, _ := expCfg["endpoint"].(string)
	if ep == "" || !strings.Contains(ep, "://") {
		return policyErr(
			fmt.Sprintf("exporter %q must declare an explicit http:// or https:// endpoint", expName),
			"set endpoint with an explicit scheme so TLS intent is auditable",
		)
	}
	parsed, err := ValidateEndpoint(ep, opts)
	if err != nil {
		return err
	}
	tlsCfg, _ := expCfg["tls"].(map[string]any)
	insecure, _ := tlsCfg["insecure"].(bool)
	if insecure && !parsed.Plaintext {
		return policyErr(fmt.Sprintf("exporter %q sets tls.insecure for an https:// endpoint", expName), "remove tls.insecure")
	}
	for k := range tlsCfg {
		if !slices.Contains([]string{"insecure", "ca_file", "cert_file", "key_file", "server_name_override", "min_version"}, k) {
			return policyErr(fmt.Sprintf("exporter %q tls setting %q is not allowed", expName, k), "use only verified TLS settings")
		}
	}
	if rawHdrs, ok := expCfg["headers"]; ok {
		hdrs, ok := rawHdrs.(map[string]any)
		if !ok {
			return policyErr(fmt.Sprintf("exporter %q headers must be a map", expName), "use a header map of ${env:VAR} references")
		}
		for hk, hv := range hdrs {
			s, ok := hv.(string)
			if !ok || !collectorHeaderValueRegex.MatchString(s) {
				return policyErr(
					fmt.Sprintf("exporter %q header %q must reference ${env:VAR} backed by a SecretKeyRef, never a literal token", expName, hk),
					"set the header value to ${env:VAR_NAME} sourced from valueFrom.secretKeyRef",
				)
			}
		}
	}
	return nil
}

func checkComponentTypes(kind string, components map[string]any, allowed []string) error {
	for name := range components {
		typ, _, _ := strings.Cut(name, "/")
		if !slices.Contains(allowed, typ) {
			return policyErr(
				fmt.Sprintf("ADR-014 violation: collector %s %q is not allowed (allowed: %s)", kind, name, strings.Join(allowed, ", ")),
				"use vendor-neutral OTLP components only; storage UIs such as ClickStack/HyperDX are never required",
			)
		}
	}
	return nil
}

func hasInsecureSkipVerify(node any) bool {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if strings.EqualFold(k, "insecure_skip_verify") {
				if b, ok := val.(bool); !ok || b {
					return true
				}
			}
			if hasInsecureSkipVerify(val) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if hasInsecureSkipVerify(item) {
				return true
			}
		}
	}
	return false
}

// ValidateCollectorNetworkPolicy enforces C-06 default-deny Ingress+Egress rules on the
// collector: ingress only from selected KubeClaw workloads on 4317/4318; egress only
// to DNS and the operator-configured backend, with private/metadata ranges excluded.
// podLabels are the collector pod labels the policy must select.
func ValidateCollectorNetworkPolicy(np *networkingv1.NetworkPolicy, podLabels map[string]string) error {
	if np == nil {
		return policyErr("C-06 violation: collector NetworkPolicy must not be nil", "attach a default-deny Ingress+Egress NetworkPolicy")
	}
	sel := np.Spec.PodSelector
	if len(sel.MatchLabels) == 0 || len(sel.MatchExpressions) > 0 || !labelsSubset(sel.MatchLabels, podLabels) {
		return policyErr(
			"C-06 violation: collector NetworkPolicy podSelector must be non-empty matchLabels that select the collector pods",
			"set spec.podSelector.matchLabels to the collector selector labels",
		)
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) ||
		!slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return policyErr("C-06 violation: collector NetworkPolicy must declare both Ingress and Egress policyTypes", "set spec.policyTypes: [Ingress, Egress]")
	}
	if len(np.Spec.Ingress) == 0 {
		return policyErr("C-06 violation: collector NetworkPolicy must declare explicit ingress rules for KubeClaw workloads", "restrict ingress to KubeClaw pods on 4317/4318")
	}
	allowedIngress, dns := baselineCollectorPolicyRules()
	for ii, rule := range np.Spec.Ingress {
		path := fmt.Sprintf("ingress[%d]", ii)
		if err := checkPolicyPorts(rule.Ports, path, []int32{DefaultOTLPGRPCPort, DefaultOTLPHTTPPort}); err != nil {
			return err
		}
		for _, port := range rule.Ports {
			if port.Protocol != nil && *port.Protocol != corev1.ProtocolTCP {
				return policyErr("collector OTLP ingress must use TCP", "use TCP for the collector ingestion ports")
			}
		}
		if len(rule.From) == 0 {
			return policyErr(fmt.Sprintf("C-06 violation: collector NetworkPolicy %s has empty 'from'", path), "use non-empty namespaceSelector + podSelector peers")
		}
		for pi, peer := range rule.From {
			if !slices.ContainsFunc(allowedIngress, func(rule networkingv1.NetworkPolicyIngressRule) bool {
				return equality.Semantic.DeepEqual(peer, rule.From[0])
			}) {
				return policyErr(
					fmt.Sprintf("C-06 violation: collector NetworkPolicy %s.from[%d] must match a KubeClaw OTLP sender", path, pi),
					"use the collector ingress allowlist",
				)
			}
		}
	}
	if !slices.ContainsFunc(np.Spec.Egress, func(rule networkingv1.NetworkPolicyEgressRule) bool {
		return equality.Semantic.DeepEqual(rule, dns)
	}) {
		return policyErr("C-06 violation: collector NetworkPolicy must declare an explicit DNS egress rule", "allow egress only to kube-dns and the configured backend")
	}
	for ei, rule := range np.Spec.Egress {
		path := fmt.Sprintf("egress[%d]", ei)
		if err := checkPolicyPorts(rule.Ports, path, nil); err != nil {
			return err
		}
		if len(rule.To) == 0 {
			return policyErr(fmt.Sprintf("C-06 violation: collector NetworkPolicy %s has empty 'to'", path), "scope every egress target")
		}
		for pi, peer := range rule.To {
			ppath := fmt.Sprintf("NetworkPolicy %s.to[%d]", path, pi)
			if peer.IPBlock != nil {
				if peer.NamespaceSelector != nil || peer.PodSelector != nil {
					return policyErr(fmt.Sprintf("C-06 violation: %s mixes ipBlock with selectors", ppath), "use either ipBlock or selectors")
				}
				cidr, err := netip.ParsePrefix(strings.TrimSpace(peer.IPBlock.CIDR))
				if err != nil {
					return policyErr(fmt.Sprintf("C-06 violation: %s has an invalid CIDR", ppath), "provide a valid CIDR")
				}
				if cidr.Bits() == 0 {
					return policyErr(fmt.Sprintf("C-06 violation: %s allows unrestricted public egress", ppath), "use the configured backend CIDRs")
				}
				excepts := make([]netip.Prefix, 0, len(peer.IPBlock.Except))
				for _, rawEx := range peer.IPBlock.Except {
					ex, err := netip.ParsePrefix(strings.TrimSpace(rawEx))
					if err != nil {
						return policyErr(fmt.Sprintf("C-06 violation: %s has an invalid except CIDR", ppath), "provide valid CIDR prefixes")
					}
					excepts = append(excepts, ex.Masked())
				}
				if err := checkPrefixBreadth(cidr.Masked(), ppath); err != nil {
					return err
				}
				if err := checkPrefixNotForbidden(cidr.Masked(), excepts, ppath); err != nil {
					return err
				}
				continue
			}
			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return policyErr(fmt.Sprintf("C-06 violation: %s requires non-empty namespaceSelector and podSelector", ppath), "scope cluster egress peers explicitly")
			}
		}
	}
	return nil
}

// checkPolicyPorts requires explicit numeric TCP/UDP ports without ranges. When
// allowed is non-nil, every port must be in it.
func checkPolicyPorts(ports []networkingv1.NetworkPolicyPort, path string, allowed []int32) error {
	if len(ports) == 0 {
		return policyErr(fmt.Sprintf("C-06 violation: collector NetworkPolicy %s must specify explicit ports", path), "list explicit numeric ports")
	}
	for _, p := range ports {
		if p.Port == nil || p.Port.Type != intstr.Int || p.Port.IntVal < 1 || p.Port.IntVal > 65535 || p.EndPort != nil {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector NetworkPolicy %s must use explicit numeric ports without endPort ranges or named ports", path),
				"list explicit numeric ports",
			)
		}
		if p.Protocol != nil && *p.Protocol != corev1.ProtocolTCP && *p.Protocol != corev1.ProtocolUDP {
			return policyErr(fmt.Sprintf("C-06 violation: collector NetworkPolicy %s uses protocol %q", path, *p.Protocol), "use TCP or UDP")
		}
		if allowed != nil && !slices.Contains(allowed, p.Port.IntVal) {
			return policyErr(fmt.Sprintf("C-06 violation: collector NetworkPolicy %s allows unexpected port %d", path, p.Port.IntVal), "restrict ports to 4317 and 4318")
		}
	}
	return nil
}

func collectorPolicyPort(protocol corev1.Protocol, number int32) networkingv1.NetworkPolicyPort {
	port := intstr.FromInt32(number)
	return networkingv1.NetworkPolicyPort{Protocol: &protocol, Port: &port}
}

func collectorNamespaceSelector(name string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": name}}
}

func baselineCollectorPolicyRules() ([]networkingv1.NetworkPolicyIngressRule, networkingv1.NetworkPolicyEgressRule) {
	tcp, udp := corev1.ProtocolTCP, corev1.ProtocolUDP
	otlpPorts := []networkingv1.NetworkPolicyPort{collectorPolicyPort(tcp, DefaultOTLPGRPCPort), collectorPolicyPort(tcp, DefaultOTLPHTTPPort)}
	ingressRule := func(nsSel, podSel *metav1.LabelSelector) networkingv1.NetworkPolicyIngressRule {
		return networkingv1.NetworkPolicyIngressRule{
			From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: nsSel, PodSelector: podSel}},
			Ports: slices.Clone(otlpPorts),
		}
	}
	ingress := []networkingv1.NetworkPolicyIngressRule{
		ingressRule(collectorNamespaceSelector("kubeclaw-model-gateway"), &metav1.LabelSelector{MatchLabels: map[string]string{ownership.LabelAppName: "kubeclaw-model-gateway"}}),
		ingressRule(collectorNamespaceSelector("kubeclaw-system"), &metav1.LabelSelector{MatchLabels: map[string]string{ownership.LabelAppManagedBy: ownership.ManagedByValue}}),
		ingressRule(collectorNamespaceSelector("ate-system"), &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"ate-api-server", "atenet-egress", "atenet-router"},
		}}}),
		ingressRule(
			&metav1.LabelSelector{MatchLabels: map[string]string{ownership.LabelManagedBy: ownership.ManagedByValue}},
			&metav1.LabelSelector{MatchLabels: map[string]string{ownership.LabelManagedBy: ownership.ManagedByValue}},
		),
	}

	dns := networkingv1.NetworkPolicyEgressRule{
		To: []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: collectorNamespaceSelector("kube-system"),
			PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
		}},
		Ports: []networkingv1.NetworkPolicyPort{collectorPolicyPort(udp, 53), collectorPolicyPort(tcp, 53)},
	}
	return ingress, dns
}

func buildCollectorNetworkPolicy(
	name, ns string,
	selectorLabels, baseLabels map[string]string,
	fwd ForwardConfig,
	opts ValidationOptions,
) (*networkingv1.NetworkPolicy, error) {
	ingress, dns := baselineCollectorPolicyRules()
	egress := []networkingv1.NetworkPolicyEgressRule{dns}

	if fwd.Enabled {
		fopts := opts
		fopts.AllowPlaintextNonClusterHTTP = fwd.AllowPlaintextNonCluster
		parsed, _, err := ValidateForwardConfig(fwd, fopts)
		if err != nil {
			return nil, err
		}
		fwdPorts := []networkingv1.NetworkPolicyPort{collectorPolicyPort(corev1.ProtocolTCP, parsed.Port)}
		switch {
		case parsed.ClusterLocal:
			egress = append(egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: collectorNamespaceSelector(strings.TrimSpace(fwd.BackendNamespace)),
					PodSelector:       &metav1.LabelSelector{MatchLabels: maps.Clone(fwd.BackendPodLabels)},
				}},
				Ports: fwdPorts,
			})
		default:
			peers := make([]networkingv1.NetworkPolicyPeer, 0, len(fwd.BackendCIDRs))
			for _, c := range fwd.BackendCIDRs {
				peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: strings.TrimSpace(c)}})
			}
			egress = append(egress, networkingv1.NetworkPolicyEgressRule{To: peers, Ports: fwdPorts})
		}
	}

	return &networkingv1.NetworkPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: maps.Clone(baseLabels)},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: maps.Clone(selectorLabels)},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress:     ingress,
			Egress:      egress,
		},
	}, nil
}

// forbiddenPrefixes returns every private, loopback, link-local/metadata, CGNAT,
// multicast, and IPv6 translation range the collector must never reach (C-06).
func forbiddenPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(DefaultPrivateIPv4CIDRs)+len(DefaultPrivateIPv6CIDRs))
	for _, raw := range DefaultPrivateIPv4CIDRs {
		out = append(out, netip.MustParsePrefix(raw))
	}
	for _, raw := range DefaultPrivateIPv6CIDRs {
		out = append(out, netip.MustParsePrefix(raw))
	}
	return out
}

// Maximum breadth of an operator backend CIDR (C-06). Broader blocks, including split
// tricks such as 0.0.0.0/1 + 128.0.0.0/1, approximate open internet egress.
const (
	MinBackendIPv4PrefixBits = 16
	MinBackendIPv6PrefixBits = 32
)

func checkPrefixBreadth(cidr netip.Prefix, path string) error {
	minBits := MinBackendIPv4PrefixBits
	if cidr.Addr().Is6() {
		minBits = MinBackendIPv6PrefixBits
	}
	if cidr.Bits() < minBits {
		return policyErr(
			fmt.Sprintf("C-06 violation: %s CIDR %q is broader than /%d", path, cidr.String(), minBits),
			fmt.Sprintf("narrow backend CIDRs to at most /%d (IPv4) or /%d (IPv6)", MinBackendIPv4PrefixBits, MinBackendIPv6PrefixBits),
		)
	}
	return nil
}

// checkPrefixNotForbidden fails if cidr overlaps any forbidden range that is not fully
// covered by one of excepts.
func checkPrefixNotForbidden(cidr netip.Prefix, excepts []netip.Prefix, path string) error {
	for _, f := range forbiddenPrefixes() {
		if !cidr.Overlaps(f) {
			continue
		}
		intersection := f
		if cidr.Bits() > f.Bits() {
			intersection = cidr
		}
		covered := false
		for _, ex := range excepts {
			if ex.Bits() <= intersection.Bits() && ex.Contains(intersection.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return policyErr(
				fmt.Sprintf("C-06 violation: %s CIDR %q overlaps forbidden private/metadata/loopback range %q without exclusion", path, cidr.String(), f.String()),
				"exclude all RFC 1918, loopback, CGNAT, link-local, and translation ranges",
			)
		}
	}
	return nil
}

func isSelectorNonEmpty(sel *metav1.LabelSelector) bool {
	return sel != nil && (len(sel.MatchLabels) > 0 || len(sel.MatchExpressions) > 0)
}

func labelsSubset(sub, super map[string]string) bool {
	if len(sub) == 0 {
		return false
	}
	for k, v := range sub {
		if super[k] != v {
			return false
		}
	}
	return true
}

// buildStableResourceAttributes merges user attributes with stable openclaw.* and
// gen_ai.* resource attributes. Stable keys always win over user-supplied values.
func buildStableResourceAttributes(desired *intent.OpenClawIntent, userAttrs map[string]string) map[string]string {
	attrs := make(map[string]string, len(userAttrs)+6)
	for k, v := range userAttrs {
		// Reserved keys (openclaw.*, gen_ai.*, service.name, ...) are matched
		// case-insensitively and always dropped; only KubeClaw sets them.
		if !isReservedAttrKey(k) {
			attrs[k] = v
		}
	}
	if desired.Name != "" {
		attrs[AttrOpenClawName] = desired.Name
	}
	if desired.Namespace != "" {
		attrs[AttrOpenClawNamespace] = desired.Namespace
	}
	if desired.Runtime.Target != "" {
		attrs[AttrOpenClawTarget] = string(desired.Runtime.Target)
	}
	if desired.Generation > 0 {
		attrs[AttrOpenClawGeneration] = strconv.FormatInt(desired.Generation, 10)
	}
	if desired.Model.Provider != "" {
		attrs[AttrGenAISystem] = string(desired.Model.Provider)
	}
	if desired.Model.Model != "" {
		attrs[AttrGenAIRequestModel] = desired.Model.Model
	}
	return attrs
}

// formatOTelResourceAttributes renders OTEL_RESOURCE_ATTRIBUTES (key=value pairs,
// values percent-encoded per the OpenTelemetry SDK environment specification).
func formatOTelResourceAttributes(attrs map[string]string) string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+encodeOTelValue(attrs[k]))
	}
	return strings.Join(parts, ",")
}

// encodeOTelValue percent-encodes characters that are structural in OTel
// key=value list env vars (',', '=', '%', space, and non-printable bytes).
func encodeOTelValue(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c >= 0x7f || c == ',' || c == '=' || c == '%' || c == ';' {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func exporterFlag(enabled bool) string {
	if enabled {
		return "otlp"
	}
	return "none"
}

func headerEnvVarName(headerName string) string {
	upper := strings.ToUpper(headerName)
	var b strings.Builder
	b.WriteString("KUBECLAW_OTLP_HEADER_")
	for i := 0; i < len(upper); i++ {
		c := upper[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if !envVarNameRegex.MatchString(res) {
		return "KUBECLAW_OTLP_HEADER_AUTH"
	}
	return res
}

func buildWorkloadLabels(resName string, desired *intent.OpenClawIntent, ownershipLabels map[string]string) map[string]string {
	labels := map[string]string{}
	for k, v := range ownershipLabels {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			labels[k] = v
		}
	}
	// Management labels are authoritative and cannot be overridden by callers.
	maps.Copy(labels, map[string]string{
		ownership.LabelAppName:        "kubeclaw-telemetry",
		ownership.LabelAppInstance:    resName,
		"app.kubernetes.io/component": string(backend.ComponentTelemetry),
		ownership.LabelAppManagedBy:   ownership.ManagedByValue,
		ownership.LabelManagedBy:      ownership.ManagedByValue,
		ownership.LabelComponent:      string(backend.ComponentTelemetry),
		ownership.LabelTarget:         string(intent.TargetKubernetes),
	})
	ownerLabels := ownership.Labels(ownership.OwnerRef{Name: desired.Name, Namespace: desired.Namespace}, backend.ComponentTelemetry)
	labels[ownership.LabelOwnerName] = ownerLabels[ownership.LabelOwnerName]
	labels[ownership.LabelOwnerNamespace] = ownerLabels[ownership.LabelOwnerNamespace]
	return labels
}

func sanitizeDNSName(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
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
	cleaned := strings.Trim(b.String(), "-")
	if len(cleaned) > 40 {
		cleaned = strings.Trim(cleaned[:40], "-")
	}
	if cleaned == "" {
		return fallback
	}
	return cleaned
}
