package telemetry

import (
	"bytes"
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

	"gopkg.in/yaml.v3"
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

var envPlaceholderRegex = regexp.MustCompile(`^(?:[A-Za-z0-9!#$%&'*+\-.^_`|~]+ )?\$\{env:[A-Z][A-Z0-9_]*\}$`)

// WorkloadTelemetryConfig holds the rendered OTLP configuration, stable attributes,
// and ConfigMap for a single OpenClaw workload.
type WorkloadTelemetryConfig struct {
	Enabled       bool
	Endpoint      string
	Protocol      string
	ServiceName   string
	ResourceAttrs map[string]string
	EnvVars       map[string]string
	SecretEnvRefs []corev1.EnvVar
	ConfigYAML    []byte
	ConfigSHA256  string
	ConfigMap     *corev1.ConfigMap
}

// CollectorManifestOptions configures rendering of the cluster-wide hardened
// OTel Collector gateway Deployment manifests.
type CollectorManifestOptions struct {
	Namespace         string
	Name              string
	Image             string
	AllowPendingPin   bool
	GRPCPort          int32
	HTTPPort          int32
	HealthPort        int32
	Forward           ForwardConfig
	OwnershipLabels   map[string]string
	ExtraCanaries     []string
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
	ConfigYAML     []byte
	ConfigSHA256   string
}

// ResourceName returns the deterministic RFC 1123 Kubernetes ConfigMap name for
// a workload's OTLP telemetry configuration.
func ResourceName(ref backend.WorkloadRef) string {
	ns := sanitizeDNSName(ref.Namespace, "default")
	name := sanitizeDNSName(ref.Name, "openclaw")
	combined := fmt.Sprintf("kc-otel-%s-%s", ns, name)
	if len(combined) > 63 {
		sum := sha256.Sum256([]byte(ref.Key()))
		suffix := hex.EncodeToString(sum[:4])
		combined = strings.TrimRight(combined[:54], "-") + "-" + suffix
	}
	return combined
}

// BuildWorkloadTelemetryConfig validates cfg against desired and produces a deterministic,
// secret-free WorkloadTelemetryConfig and ConfigMap.
func BuildWorkloadTelemetryConfig(
	desired *intent.OpenClawIntent,
	cfg backend.TelemetryConfig,
	headerRefs []HeaderSecretRef,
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
	if err := ValidateHeaderSecretRefs(headerRefs, valOpts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}

	ref := backend.WorkloadRefFromIntent(desired)
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = DefaultServiceNamePrefix + "-" + sanitizeDNSName(ref.Name, "workload")
	}

	attrs := buildStableResourceAttributes(desired, cfg.ResourceAttrs)
	if err := validateResourceAttributes(attrs, valOpts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}

	var secretEnvRefs []corev1.EnvVar
	headerEnvExprs := make([]string, 0, len(headerRefs))
	for _, hr := range headerRefs {
		envName := forwardHeaderEnvVarName(hr.HeaderName)
		secretEnvRefs = append(secretEnvRefs, corev1.EnvVar{
			Name: envName,
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: hr.SecretName},
					Key:                  hr.SecretKey,
				},
			},
		})
		headerEnvExprs = append(headerEnvExprs, fmt.Sprintf("%s=%s${%s}", hr.HeaderName, hr.Prefix, envName))
	}

	envVars := map[string]string{
		"OTEL_SERVICE_NAME":        serviceName,
		"OTEL_RESOURCE_ATTRIBUTES": formatOTelResourceAttributes(attrs),
	}
	if cfg.Enabled {
		envVars["OTEL_EXPORTER_OTLP_ENDPOINT"] = parsed.Raw
		envVars["OTEL_EXPORTER_OTLP_PROTOCOL"] = normProto
		envVars["OTEL_TRACES_EXPORTER"] = exporterFlag(cfg.TracesEnabled)
		envVars["OTEL_METRICS_EXPORTER"] = exporterFlag(cfg.MetricsEnabled)
		envVars["OTEL_LOGS_EXPORTER"] = exporterFlag(cfg.LogsEnabled)
		if len(headerEnvExprs) > 0 {
			envVars["OTEL_EXPORTER_OTLP_HEADERS"] = strings.Join(headerEnvExprs, ",")
		}
	} else {
		envVars["OTEL_SDK_DISABLED"] = "true"
		envVars["OTEL_TRACES_EXPORTER"] = "none"
		envVars["OTEL_METRICS_EXPORTER"] = "none"
		envVars["OTEL_LOGS_EXPORTER"] = "none"
	}

	doc := map[string]any{
		"apiVersion": "telemetry.kubeclaw.ai/v1alpha1",
		"kind":       "WorkloadOTLPConfig",
		"enabled":    cfg.Enabled,
		"endpoint":   parsed.Raw,
		"protocol":   normProto,
		"signals": map[string]bool{
			"traces":  cfg.TracesEnabled,
			"metrics": cfg.MetricsEnabled,
			"logs":    cfg.LogsEnabled,
		},
		"serviceName":        serviceName,
		"resourceAttributes": attrs,
		"env":                envVars,
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode workload telemetry yaml: %w", err)
	}
	_ = enc.Close()

	rawYAML := buf.Bytes()
	if err := ValidateNoSecretLeaks(string(rawYAML), valOpts.ExtraSecretCanaries...); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(rawYAML)
	cfgSHA := hex.EncodeToString(sum[:])

	ns := strings.TrimSpace(desired.Namespace)
	if ns == "" {
		ns = "default"
	}
	resName := ResourceName(ref)
	labels := buildWorkloadLabels(resName, desired, applyOpts.OwnershipLabels)

	cm := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      resName,
			Namespace: ns,
			Labels:    labels,
			Annotations: map[string]string{
				AnnotationConfigSHA256: cfgSHA,
			},
		},
		Data: map[string]string{
			WorkloadConfigFileName: string(rawYAML),
		},
	}

	return &WorkloadTelemetryConfig{
		Enabled:       cfg.Enabled,
		Endpoint:      parsed.Raw,
		Protocol:      normProto,
		ServiceName:   serviceName,
		ResourceAttrs: attrs,
		EnvVars:       envVars,
		SecretEnvRefs: secretEnvRefs,
		ConfigYAML:    rawYAML,
		ConfigSHA256:  cfgSHA,
		ConfigMap:     cm,
	}, nil
}

// RenderCollectorConfig renders a hardened OpenTelemetry Collector configuration YAML.
// By default it uses the "debug" exporter so zero external storage UI (ClickStack/HyperDX)
// is required. When Forward.Enabled is true, an OTLP exporter is added using TLS and
// Secret-backed ${env:...} headers only.
func RenderCollectorConfig(opts CollectorManifestOptions) ([]byte, []corev1.EnvVar, error) {
	grpcPort := opts.GRPCPort
	if grpcPort <= 0 {
		grpcPort = DefaultOTLPGRPCPort
	}
	httpPort := opts.HTTPPort
	if httpPort <= 0 {
		httpPort = DefaultOTLPHTTPPort
	}
	healthPort := opts.HealthPort
	if healthPort <= 0 {
		healthPort = DefaultHealthPort
	}

	parsedFwd, fwdProto, err := ValidateForwardConfig(opts.Forward, ValidationOptions{
		AllowPlaintextNonClusterHTTP: opts.Forward.AllowPlaintextNonCluster,
		ExtraSecretCanaries:          opts.ExtraCanaries,
	})
	if err != nil {
		return nil, nil, err
	}

	exporters := map[string]any{
		"debug": map[string]any{
			"verbosity": "basic",
		},
	}
	pipelineExporters := []string{"debug"}

	var secretEnvVars []corev1.EnvVar
	if opts.Forward.Enabled {
		exporterName := "otlp/forward"
		if fwdProto == ProtocolHTTPProtobuf {
			exporterName = "otlphttp/forward"
		}
		fwdCfg := map[string]any{
			"endpoint": parsedFwd.Raw,
			"tls": map[string]any{
				"insecure":             parsedFwd.Plaintext,
				"insecure_skip_verify": false,
			},
		}
		if opts.Forward.TLSCAFile != "" {
			fwdCfg["tls"].(map[string]any)["ca_file"] = opts.Forward.TLSCAFile
		}
		if len(opts.Forward.Headers) > 0 {
			headersMap := make(map[string]string, len(opts.Forward.Headers))
			for _, h := range opts.Forward.Headers {
				envName := forwardHeaderEnvVarName(h.HeaderName)
				headersMap[h.HeaderName] = fmt.Sprintf("%s${env:%s}", h.Prefix, envName)
				secretEnvVars = append(secretEnvVars, corev1.EnvVar{
					Name: envName,
					ValueFrom: &corev1.EnvVarSource{
						SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: h.SecretName},
							Key:                  h.SecretKey,
						},
					},
				})
			}
			fwdCfg["headers"] = headersMap
		}
		exporters[exporterName] = fwdCfg
		pipelineExporters = append(pipelineExporters, exporterName)
	}

	doc := map[string]any{
		"receivers": map[string]any{
			"otlp": map[string]any{
				"protocols": map[string]any{
					"grpc": map[string]any{
						"endpoint": fmt.Sprintf("0.0.0.0:%d", grpcPort),
					},
					"http": map[string]any{
						"endpoint": fmt.Sprintf("0.0.0.0:%d", httpPort),
					},
				},
			},
		},
		"processors": map[string]any{
			"memory_limiter": map[string]any{
				"check_interval":  "1s",
				"limit_mib":       400,
				"spike_limit_mib": 100,
			},
			"batch": map[string]any{
				"send_batch_size": 1024,
				"timeout":         "5s",
			},
		},
		"exporters": exporters,
		"extensions": map[string]any{
			"health_check": map[string]any{
				"endpoint": fmt.Sprintf("0.0.0.0:%d", healthPort),
			},
		},
		"service": map[string]any{
			"extensions": []string{"health_check"},
			"pipelines": map[string]any{
				"traces": map[string]any{
					"receivers":  []string{"otlp"},
					"processors": []string{"memory_limiter", "batch"},
					"exporters":  slices.Clone(pipelineExporters),
				},
				"metrics": map[string]any{
					"receivers":  []string{"otlp"},
					"processors": []string{"memory_limiter", "batch"},
					"exporters":  slices.Clone(pipelineExporters),
				},
				"logs": map[string]any{
					"receivers":  []string{"otlp"},
					"processors": []string{"memory_limiter", "batch"},
					"exporters":  slices.Clone(pipelineExporters),
				},
			},
			"telemetry": map[string]any{
				"logs": map[string]any{
					"level": "info",
				},
			},
		},
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, fmt.Errorf("encode collector config yaml: %w", err)
	}
	_ = enc.Close()

	raw := buf.Bytes()
	if err := ValidateCollectorConfigYAML(raw, opts.Forward.AllowPlaintextNonCluster, opts.ExtraCanaries...); err != nil {
		return nil, nil, err
	}
	return raw, secretEnvVars, nil
}

// BuildCollectorManifests constructs and validates the hardened cluster OTel Collector
// gateway Deployment bundle (Namespace, ServiceAccount, ConfigMap, Deployment, Service, NetworkPolicy).
func BuildCollectorManifests(opts CollectorManifestOptions) (*CollectorManifestBundle, error) {
	ns := strings.TrimSpace(opts.Namespace)
	if ns == "" {
		ns = DefaultTelemetryNamespace
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = DefaultCollectorName
	}
	image := strings.TrimSpace(opts.Image)
	if image == "" {
		image = OTelCollectorUnpinnedImage
	}
	if err := ValidatePinnedImage(image, opts.AllowPendingPin); err != nil {
		return nil, err
	}

	grpcPort := opts.GRPCPort
	if grpcPort <= 0 {
		grpcPort = DefaultOTLPGRPCPort
	}
	httpPort := opts.HTTPPort
	if httpPort <= 0 {
		httpPort = DefaultOTLPHTTPPort
	}
	healthPort := opts.HealthPort
	if healthPort <= 0 {
		healthPort = DefaultHealthPort
	}

	cfgYAML, secretEnvVars, err := RenderCollectorConfig(opts)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cfgYAML)
	cfgSHA := hex.EncodeToString(sum[:])

	selectorLabels := map[string]string{
		"app.kubernetes.io/name":      name,
		"app.kubernetes.io/component": string(backend.ComponentTelemetry),
	}
	baseLabels := map[string]string{
		"app.kubernetes.io/name":       name,
		"app.kubernetes.io/component":  string(backend.ComponentTelemetry),
		"app.kubernetes.io/managed-by": ownership.ManagedByValue,
	}
	for k, v := range opts.OwnershipLabels {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			baseLabels[k] = v
		}
	}

	pinStatus := DigestPinStatusVerified
	if !strings.Contains(image, "@sha256:") {
		pinStatus = DigestPinStatusPending
	}

	automountFalse := false
	runAsNonRoot := true
	uid := DefaultNonRootUID
	gid := DefaultNonRootGID
	readOnlyRootFS := true
	allowPrivEsc := false
	replicas := int32(1)
	tmpSizeLimit := resource.MustParse("16Mi")

	podLabels := maps.Clone(baseLabels)
	maps.Copy(podLabels, selectorLabels)

	nsObj := &corev1.Namespace{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{
			Name: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":       ownership.ManagedByValue,
				"kubeclaw.ai/component":              string(backend.ComponentTelemetry),
				"kubernetes.io/metadata.name":        ns,
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/audit":   "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
			},
		},
	}

	saObj := &corev1.ServiceAccount{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    maps.Clone(baseLabels),
		},
		AutomountServiceAccountToken: &automountFalse,
	}

	cmObj := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name + "-config",
			Namespace: ns,
			Labels:    maps.Clone(baseLabels),
			Annotations: map[string]string{
				AnnotationConfigSHA256: cfgSHA,
			},
		},
		Data: map[string]string{
			CollectorConfigFileName: string(cfgYAML),
		},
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
				AnnotationDigestPinStatus:  pinStatus,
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
						AnnotationConfigSHA256: cfgSHA,
					},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:           name,
					AutomountServiceAccountToken: &automountFalse,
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
							Name:            "otel-collector",
							Image:           image,
							ImagePullPolicy: corev1.PullIfNotPresent,
							Args:            []string{"--config=" + ConfigMountPath + "/" + CollectorConfigFileName},
							Ports: []corev1.ContainerPort{
								{Name: "otlp-grpc", ContainerPort: grpcPort, Protocol: corev1.ProtocolTCP},
								{Name: "otlp-http", ContainerPort: httpPort, Protocol: corev1.ProtocolTCP},
								{Name: "health", ContainerPort: healthPort, Protocol: corev1.ProtocolTCP},
							},
							Env: secretEnvVars,
							SecurityContext: &corev1.SecurityContext{
								RunAsNonRoot:             &runAsNonRoot,
								RunAsUser:                &uid,
								RunAsGroup:               &gid,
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
								{Name: "config", MountPath: ConfigMountPath, ReadOnly: true},
								{Name: "tmp", MountPath: "/tmp"},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path: "/",
										Port: intstr.FromString("health"),
									},
								},
								InitialDelaySeconds: 2,
								PeriodSeconds:       10,
							},
							LivenessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path: "/",
										Port: intstr.FromString("health"),
									},
								},
								InitialDelaySeconds: 5,
								PeriodSeconds:       15,
							},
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

	svcObj := &corev1.Service{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    maps.Clone(baseLabels),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: maps.Clone(selectorLabels),
			Ports: []corev1.ServicePort{
				{Name: "otlp-grpc", Protocol: corev1.ProtocolTCP, Port: grpcPort, TargetPort: intstr.FromInt32(grpcPort)},
				{Name: "otlp-http", Protocol: corev1.ProtocolTCP, Port: httpPort, TargetPort: intstr.FromInt32(httpPort)},
			},
		},
	}

	npObj := buildCollectorNetworkPolicy(name, ns, grpcPort, httpPort, selectorLabels, baseLabels, opts.Forward)

	bundle := &CollectorManifestBundle{
		Namespace:      nsObj,
		ServiceAccount: saObj,
		ConfigMap:      cmObj,
		Deployment:     deployObj,
		Service:        svcObj,
		NetworkPolicy:  npObj,
		ConfigYAML:     cfgYAML,
		ConfigSHA256:   cfgSHA,
	}

	if err := ValidateCollectorManifestBundle(bundle, ValidationOptions{
		AllowPlaintextNonClusterHTTP: opts.Forward.AllowPlaintextNonCluster,
		AllowPendingDigestPin:        opts.AllowPendingPin,
		ExtraSecretCanaries:          opts.ExtraCanaries,
	}); err != nil {
		return nil, err
	}
	return bundle, nil
}

// ValidateReleaseReadiness enforces full C-10 release-readiness on a collector
// manifest bundle, requiring a verified @sha256:<64-hex> digest on every container.
func ValidateReleaseReadiness(bundle *CollectorManifestBundle) error {
	return ValidateCollectorManifestBundle(bundle, ValidationOptions{
		AllowPendingDigestPin: false,
	})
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
		return policyErr("collector Namespace name must not be empty", "set metadata.name on collector Namespace")
	}
	if bundle.Namespace.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return policyErr(
			fmt.Sprintf("collector Namespace %q must enforce Pod Security Admission 'restricted'", ns),
			"set pod-security.kubernetes.io/enforce: restricted",
		)
	}
	for kind, objNS := range map[string]string{
		"ServiceAccount": bundle.ServiceAccount.Namespace,
		"ConfigMap":      bundle.ConfigMap.Namespace,
		"Deployment":     bundle.Deployment.Namespace,
		"Service":        bundle.Service.Namespace,
		"NetworkPolicy":  bundle.NetworkPolicy.Namespace,
	} {
		if objNS != ns {
			return policyErr(
				fmt.Sprintf("%s namespace %q does not match collector namespace %q", kind, objNS, ns),
				"place all collector resources in the same dedicated telemetry namespace",
			)
		}
	}

	if bundle.ServiceAccount.AutomountServiceAccountToken == nil || *bundle.ServiceAccount.AutomountServiceAccountToken {
		return policyErr(
			"C-10/NT-13 violation: ServiceAccount automountServiceAccountToken must be false",
			"set automountServiceAccountToken: false",
		)
	}

	rawCfg, ok := bundle.ConfigMap.Data[CollectorConfigFileName]
	if !ok || strings.TrimSpace(rawCfg) == "" {
		return policyErr(
			"collector ConfigMap is missing "+CollectorConfigFileName,
			"populate ConfigMap with hardened OTel Collector YAML config",
		)
	}
	if err := ValidateCollectorConfigYAML([]byte(rawCfg), opts.AllowPlaintextNonClusterHTTP, opts.ExtraSecretCanaries...); err != nil {
		return err
	}

	if bundle.Deployment.Spec.Replicas == nil || *bundle.Deployment.Spec.Replicas < 1 {
		return policyErr("collector Deployment replicas must be >= 1", "set spec.replicas >= 1")
	}

	podSpec := bundle.Deployment.Spec.Template.Spec
	if podSpec.HostNetwork || podSpec.HostPID || podSpec.HostIPC {
		return policyErr(
			"C-06/NT-13 violation: collector PodSpec must not enable hostNetwork, hostPID, or hostIPC",
			"disable host namespaces on the OTel collector Deployment",
		)
	}
	for _, vol := range podSpec.Volumes {
		if vol.HostPath != nil {
			return policyErr(
				fmt.Sprintf("ADR-014/NT-13 violation: collector volume %q must not use hostPath", vol.Name),
				"use ConfigMap and size-bounded emptyDir volumes only",
			)
		}
	}
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		return policyErr(
			"C-10/NT-13 violation: collector PodSpec automountServiceAccountToken must be false",
			"set automountServiceAccountToken: false on the pod template",
		)
	}
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot {
		return policyErr(
			"C-10/NT-13 violation: collector pod securityContext.runAsNonRoot must be true",
			"set pod securityContext.runAsNonRoot: true",
		)
	}
	if podSpec.SecurityContext.SeccompProfile == nil || podSpec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return policyErr(
			"C-10/NT-13 violation: collector pod securityContext.seccompProfile.type must be RuntimeDefault",
			"set pod securityContext.seccompProfile.type: RuntimeDefault",
		)
	}
	if len(podSpec.Containers) == 0 {
		return policyErr("collector Deployment must declare at least one container", "add the otel-collector container")
	}
	for _, c := range podSpec.Containers {
		if err := ValidatePinnedImage(c.Image, opts.AllowPendingDigestPin); err != nil {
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
			return policyErr(
				fmt.Sprintf("C-10/NT-13 violation: container %q missing hardened securityContext (runAsNonRoot, readOnlyRootFilesystem, allowPrivilegeEscalation=false, capabilities.drop=[ALL], seccompProfile=RuntimeDefault)", c.Name),
				"enforce full hardened container securityContext",
			)
		}
		for _, env := range c.Env {
			if env.Value != "" {
				if err := ValidateNoSecretLeaks(env.Value, opts.ExtraSecretCanaries...); err != nil {
					return err
				}
				if isSensitiveKey(env.Name) {
					return policyErr(
						fmt.Sprintf("secret env var %q must use SecretKeyRef, never literal Value", env.Name),
						"source credentials strictly via valueFrom.secretKeyRef",
					)
				}
			}
		}
	}

	if bundle.Service.Spec.Type != corev1.ServiceTypeClusterIP {
		return policyErr(
			fmt.Sprintf("C-06 violation: collector Service type %q is forbidden; must be ClusterIP", bundle.Service.Spec.Type),
			"set Service.spec.type to ClusterIP",
		)
	}
	if len(bundle.Service.Spec.ExternalIPs) > 0 {
		return policyErr(
			"C-06 violation: collector Service must not declare externalIPs",
			"remove spec.externalIPs",
		)
	}

	return ValidateCollectorNetworkPolicy(bundle.NetworkPolicy)
}

// ValidateCollectorConfigYAML audits OTel Collector configuration YAML:
// - must parse cleanly
// - must enable OTLP gRPC (4317) and HTTP (4318) receivers
// - must NOT set insecure_skip_verify: true anywhere
// - must NOT embed literal header tokens (only ${env:...} references allowed)
// - must NOT require ClickStack/HyperDX/ClickHouse
func ValidateCollectorConfigYAML(raw []byte, allowPlaintextNonCluster bool, extraCanaries ...string) error {
	text := string(raw)
	if err := ValidateNoSecretLeaks(text, extraCanaries...); err != nil {
		return err
	}

	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return policyErr(fmt.Sprintf("invalid OTel collector YAML: %v", err), "provide valid YAML")
	}

	receivers, _ := parsed["receivers"].(map[string]any)
	otlp, _ := receivers["otlp"].(map[string]any)
	protocols, _ := otlp["protocols"].(map[string]any)
	if _, ok := protocols["grpc"]; !ok {
		return policyErr("OTel collector config must enable receivers.otlp.protocols.grpc (4317)", "configure OTLP gRPC receiver")
	}
	if _, ok := protocols["http"]; !ok {
		return policyErr("OTel collector config must enable receivers.otlp.protocols.http (4318)", "configure OTLP HTTP receiver")
	}

	exporters, _ := parsed["exporters"].(map[string]any)
	if len(exporters) == 0 {
		return policyErr("OTel collector config must declare at least one exporter (debug/nop by default)", "configure debug exporter")
	}
	for expName, rawExp := range exporters {
		lowerName := strings.ToLower(expName)
		if strings.Contains(lowerName, "clickhouse") || strings.Contains(lowerName, "clickstack") || strings.Contains(lowerName, "hyperdx") {
			return policyErr(
				fmt.Sprintf("ADR-014 violation: exporter %q couples collector to ClickStack/HyperDX", expName),
				"use standard debug/nop or vendor-neutral OTLP forwarding",
			)
		}
		expCfg, _ := rawExp.(map[string]any)
		if expCfg == nil {
			continue
		}
		if tlsCfg, ok := expCfg["tls"].(map[string]any); ok {
			if skip, ok := tlsCfg["insecure_skip_verify"].(bool); ok && skip {
				return policyErr(
					fmt.Sprintf("exporter %q sets forbidden tls.insecure_skip_verify=true", expName),
					"set insecure_skip_verify: false and configure proper TLS trust",
				)
			}
			if insec, ok := tlsCfg["insecure"].(bool); ok && insec {
				if ep, _ := expCfg["endpoint"].(string); ep != "" {
					if _, err := ValidateEndpoint("http://"+strings.TrimPrefix(strings.TrimPrefix(ep, "http://"), "https://"), allowPlaintextNonCluster); err != nil {
						return err
					}
				}
			}
		}
		if ep, _ := expCfg["endpoint"].(string); ep != "" && (strings.HasPrefix(lowerName, "otlp")) {
			if strings.Contains(ep, "://") {
				if _, err := ValidateEndpoint(ep, allowPlaintextNonCluster); err != nil {
					return err
				}
			}
		}
		if hdrs, ok := expCfg["headers"].(map[string]any); ok {
			for hk, hv := range hdrs {
				strVal, ok := hv.(string)
				if !ok || !envPlaceholderRegex.MatchString(strings.TrimSpace(strVal)) {
					return policyErr(
						fmt.Sprintf("exporter %q header %q must reference ${env:VAR} from a SecretKeyRef, never a literal token", expName, hk),
						"set header value to ${env:VAR_NAME} backed by valueFrom.secretKeyRef",
					)
				}
			}
		}
	}

	if hasInsecureSkipVerifyKey(parsed) {
		return policyErr(
			"OTel collector config contains forbidden insecure_skip_verify: true",
			"remove insecure_skip_verify: true",
		)
	}
	return nil
}

func hasInsecureSkipVerifyKey(node any) bool {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if strings.EqualFold(k, "insecure_skip_verify") {
				if b, ok := val.(bool); ok && b {
					return true
				}
			}
			if hasInsecureSkipVerifyKey(val) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if hasInsecureSkipVerifyKey(item) {
				return true
			}
		}
	}
	return false
}

// ValidateCollectorNetworkPolicy enforces C-06 default-deny Ingress+Egress rules on the collector.
func ValidateCollectorNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if np == nil {
		return policyErr("C-06 violation: collector NetworkPolicy must not be nil", "attach default-deny Ingress+Egress NetworkPolicy")
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) ||
		!slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return policyErr(
			"C-06 violation: collector NetworkPolicy must declare both Ingress and Egress policyTypes",
			"set spec.policyTypes: [Ingress, Egress]",
		)
	}
	if len(np.Spec.Ingress) == 0 {
		return policyErr(
			"C-06 violation: collector NetworkPolicy must declare explicit ingress rules for KubeClaw workloads",
			"restrict ingress strictly to KubeClaw workload namespaces/pods on 4317/4318",
		)
	}
	for ii, rule := range np.Spec.Ingress {
		if len(rule.Ports) == 0 {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector NetworkPolicy ingress[%d] must specify explicit OTLP ports (4317/4318)", ii),
				"restrict ingress ports strictly to 4317 and 4318",
			)
		}
		for _, p := range rule.Ports {
			if p.Port == nil || (p.Port.IntVal != DefaultOTLPGRPCPort && p.Port.IntVal != DefaultOTLPHTTPPort) {
				return policyErr(
					fmt.Sprintf("C-06 violation: collector NetworkPolicy ingress[%d] allows unexpected port %v", ii, p.Port),
					"restrict ingress ports strictly to 4317 (gRPC) and 4318 (HTTP)",
				)
			}
		}
		if len(rule.From) == 0 {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector NetworkPolicy ingress[%d] has empty 'from'", ii),
				"restrict ingress strictly via non-empty namespaceSelector + podSelector",
			)
		}
		for pi, peer := range rule.From {
			if peer.IPBlock != nil {
				return policyErr(
					fmt.Sprintf("C-06 violation: collector NetworkPolicy ingress[%d].from[%d] must not use ipBlock", ii, pi),
					"restrict ingress strictly via namespaceSelector + podSelector",
				)
			}
			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return policyErr(
					fmt.Sprintf("C-06 violation: collector NetworkPolicy ingress[%d].from[%d] requires non-empty namespaceSelector and podSelector", ii, pi),
					"avoid empty {} selectors on ingress peers",
				)
			}
		}
	}

	if len(np.Spec.Egress) == 0 {
		return policyErr(
			"C-06 violation: collector NetworkPolicy must declare explicit DNS and optional backend egress rules",
			"allow egress strictly to kube-dns (53) and configured operator OTLP backend",
		)
	}
	for ei, rule := range np.Spec.Egress {
		if len(rule.Ports) == 0 {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector NetworkPolicy egress[%d] must specify explicit ports", ei),
				"restrict egress ports strictly to 53 (DNS) and 443/4317/4318 (OTLP)",
			)
		}
		if len(rule.To) == 0 {
			return policyErr(
				fmt.Sprintf("C-06 violation: collector NetworkPolicy egress[%d] has empty 'to'", ei),
				"explicitly scope every egress target",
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
				return policyErr(
					fmt.Sprintf("C-06 violation: collector NetworkPolicy egress[%d].to[%d] requires non-empty namespaceSelector and podSelector", ei, pi),
					"explicitly scope cluster egress peers",
				)
			}
		}
	}
	return nil
}

func buildCollectorNetworkPolicy(
	name string,
	ns string,
	grpcPort int32,
	httpPort int32,
	selectorLabels map[string]string,
	baseLabels map[string]string,
	fwd ForwardConfig,
) *networkingv1.NetworkPolicy {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	otlpPorts := []networkingv1.NetworkPolicyPort{
		{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: grpcPort}},
		{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: httpPort}},
	}
	dnsPort := intstr.FromInt32(53)

	ingressPeers := []networkingv1.NetworkPolicyPeer{
		{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kubeclaw-model-gateway"},
			},
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app.kubernetes.io/name": "kubeclaw-model-gateway"},
			},
		},
		{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kubeclaw-system"},
			},
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app.kubernetes.io/managed-by": "kubeclaw"},
			},
		},
		{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": "ate-system"},
			},
			PodSelector: &metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{
						Key:      "app",
						Operator: metav1.LabelSelectorOpIn,
						Values:   []string{"ate-api-server", "atenet-egress", "atenet-router"},
					},
				},
			},
		},
		{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubeclaw.ai/managed-by": "kubeclaw"},
			},
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app.kubernetes.io/managed-by": "kubeclaw"},
			},
		},
	}

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"k8s-app": "kube-dns"},
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
	}

	if fwd.Enabled && strings.TrimSpace(fwd.BackendNamespace) != "" && len(fwd.BackendPodLabels) > 0 {
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"kubernetes.io/metadata.name": strings.TrimSpace(fwd.BackendNamespace)},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(fwd.BackendPodLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: grpcPort}},
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: httpPort}},
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: 443}},
			},
		})
	} else {
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{
					IPBlock: &networkingv1.IPBlock{
						CIDR:   "0.0.0.0/0",
						Except: slices.Clone(DefaultPrivateIPv4CIDRs),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: 443}},
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: grpcPort}},
				{Protocol: &tcp, Port: &intstr.IntOrString{Type: intstr.Int, IntVal: httpPort}},
			},
		})
	}

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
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
					From:  ingressPeers,
					Ports: otlpPorts,
				},
			},
			Egress: egressRules,
		},
	}
}

func validateIPBlockNoPrivateOverlap(block *networkingv1.IPBlock, path string) error {
	cidr, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return policyErr(fmt.Sprintf("C-06 violation: %s invalid CIDR %q: %v", path, block.CIDR, err), "provide a valid CIDR")
	}
	cidr = cidr.Masked()

	excepts := make([]netip.Prefix, 0, len(block.Except))
	for xi, rawEx := range block.Except {
		ex, err := netip.ParsePrefix(strings.TrimSpace(rawEx))
		if err != nil {
			return policyErr(fmt.Sprintf("C-06 violation: %s.except[%d] invalid CIDR %q: %v", path, xi, rawEx, err), "provide valid CIDR prefixes")
		}
		excepts = append(excepts, ex.Masked())
	}

	var forbidden []netip.Prefix
	for _, raw := range DefaultPrivateIPv4CIDRs {
		forbidden = append(forbidden, netip.MustParsePrefix(raw))
	}
	for _, raw := range DefaultPrivateIPv6CIDRs {
		forbidden = append(forbidden, netip.MustParsePrefix(raw))
	}

	for _, f := range forbidden {
		if !cidr.Overlaps(f) {
			continue
		}
		intersection := f
		if cidr.Bits() > f.Bits() {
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
			return policyErr(
				fmt.Sprintf("C-06 violation: %s CIDR %q overlaps forbidden private/metadata/loopback range %q without exclusion", path, cidr.String(), f.String()),
				"exclude all RFC 1918, loopback, CGNAT, and link-local CIDRs in ipBlock.except",
			)
		}
	}
	return nil
}

func isSelectorNonEmpty(sel *metav1.LabelSelector) bool {
	return sel != nil && (len(sel.MatchLabels) > 0 || len(sel.MatchExpressions) > 0)
}

func buildStableResourceAttributes(desired *intent.OpenClawIntent, userAttrs map[string]string) map[string]string {
	attrs := make(map[string]string, len(userAttrs)+7)
	for k, v := range userAttrs {
		attrs[k] = v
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
	if _, ok := attrs[AttrRuntimeState]; !ok {
		attrs[AttrRuntimeState] = string(backend.WorkloadStateProvisioning)
	}
	if desired.Model.Provider != "" {
		attrs[AttrGenAISystem] = string(desired.Model.Provider)
	}
	if desired.Model.Model != "" {
		attrs[AttrGenAIRequestModel] = desired.Model.Model
	}
	return attrs
}

func formatOTelResourceAttributes(attrs map[string]string) string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, attrs[k]))
	}
	return strings.Join(parts, ",")
}

func exporterFlag(enabled bool) string {
	if enabled {
		return "otlp"
	}
	return "none"
}

func forwardHeaderEnvVarName(headerName string) string {
	upper := strings.ToUpper(strings.TrimSpace(headerName))
	var b strings.Builder
	b.WriteString("OTEL_EXPORTER_HEADER_")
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
		return "OTEL_EXPORTER_HEADER_AUTH"
	}
	return res
}

func buildWorkloadLabels(resName string, desired *intent.OpenClawIntent, ownershipLabels map[string]string) map[string]string {
	labels := map[string]string{
		"app.kubernetes.io/name":       "kubeclaw-telemetry",
		"app.kubernetes.io/instance":   resName,
		"app.kubernetes.io/component":  string(backend.ComponentTelemetry),
		"app.kubernetes.io/managed-by": ownership.ManagedByValue,
		ownership.LabelManagedBy:       ownership.ManagedByValue,
		ownership.LabelComponent:       string(backend.ComponentTelemetry),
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

func sanitizeDNSName(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return fallback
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
	cleaned := strings.Trim(b.String(), "-")
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > 40 {
		cleaned = strings.TrimRight(cleaned[:40], "-")
	}
	return cleaned
}
