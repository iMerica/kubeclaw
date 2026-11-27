package telemetry_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
)

var deployOtelDir = filepath.Join("..", "..", "..", "..", "deploy", "otel")

func mustBundle(t *testing.T, opts telemetry.CollectorManifestOptions) *telemetry.CollectorManifestBundle {
	t.Helper()
	b, err := telemetry.BuildCollectorManifests(opts)
	if err != nil {
		t.Fatalf("BuildCollectorManifests: %v", err)
	}
	return b
}

func collectorConfig(t *testing.T, b *telemetry.CollectorManifestBundle) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := sigsyaml.Unmarshal([]byte(b.ConfigMap.Data[telemetry.CollectorConfigFileName]), &cfg); err != nil {
		t.Fatalf("parse collector config: %v", err)
	}
	return cfg
}

func TestBuildCollectorManifestsDefaultIsHardenedAndReleaseReady(t *testing.T) {
	b := mustBundle(t, telemetry.CollectorManifestOptions{})
	if err := telemetry.ValidateReleaseReadiness(b); err != nil {
		t.Fatalf("ValidateReleaseReadiness: %v", err)
	}
	if img := b.Deployment.Spec.Template.Spec.Containers[0].Image; img != telemetry.OTelCollectorImage {
		t.Fatalf("image = %q", img)
	}
	if b.Namespace.Name != telemetry.DefaultTelemetryNamespace || b.Service.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("namespace/service = %q/%q", b.Namespace.Name, b.Service.Spec.Type)
	}
	// Default (debug exporter, no forwarding): egress is DNS only.
	if len(b.NetworkPolicy.Spec.Egress) != 1 || b.NetworkPolicy.Spec.Egress[0].Ports[0].Port.IntVal != 53 {
		t.Fatalf("default egress = %+v", b.NetworkPolicy.Spec.Egress)
	}
	exp := collectorConfig(t, b)["exporters"].(map[string]any)
	if len(exp) != 1 || exp["debug"] == nil {
		t.Fatalf("default exporters = %v", exp)
	}
}

func TestBuildCollectorManifestsForwarding(t *testing.T) {
	t.Run("external https with secret header", func(t *testing.T) {
		b := mustBundle(t, telemetry.CollectorManifestOptions{
			Forward: telemetry.ForwardConfig{
				Enabled:      true,
				Endpoint:     "https://otlp.vendor.example.com:4317",
				Protocol:     "grpc",
				Headers:      []telemetry.HeaderSecretRef{{HeaderName: "Authorization", SecretName: "otlp-forward", SecretKey: "token", Prefix: "Bearer "}},
				BackendCIDRs: []string{"203.0.113.0/24"},
			},
			ExtraCanaries: []string{testCanary},
		})
		fwd := collectorConfig(t, b)["exporters"].(map[string]any)["otlp/forward"].(map[string]any)
		if fwd["endpoint"] != "https://otlp.vendor.example.com:4317" || fwd["tls"].(map[string]any)["insecure"] != false {
			t.Fatalf("forward exporter = %v", fwd)
		}
		if fwd["headers"].(map[string]any)["Authorization"] != "Bearer ${env:KUBECLAW_OTLP_HEADER_AUTHORIZATION}" {
			t.Fatalf("headers = %v", fwd["headers"])
		}
		env := b.Deployment.Spec.Template.Spec.Containers[0].Env
		if len(env) != 1 || env[0].Value != "" || env[0].ValueFrom.SecretKeyRef.Name != "otlp-forward" {
			t.Fatalf("env = %+v", env)
		}
		eg := b.NetworkPolicy.Spec.Egress
		if len(eg) != 2 || eg[1].To[0].IPBlock == nil || eg[1].To[0].IPBlock.CIDR != "203.0.113.0/24" ||
			len(eg[1].Ports) != 1 || eg[1].Ports[0].Port.IntVal != 4317 {
			t.Fatalf("forward egress = %+v", eg)
		}
	})
	t.Run("external https with backend CIDRs", func(t *testing.T) {
		b := mustBundle(t, telemetry.CollectorManifestOptions{Forward: telemetry.ForwardConfig{
			Enabled: true, Endpoint: "https://otlp.vendor.example.com", Protocol: "http", BackendCIDRs: []string{"203.0.113.0/24"},
		}})
		eg := b.NetworkPolicy.Spec.Egress[1]
		if eg.To[0].IPBlock.CIDR != "203.0.113.0/24" || eg.Ports[0].Port.IntVal != 443 {
			t.Fatalf("egress = %+v", eg)
		}
		if collectorConfig(t, b)["exporters"].(map[string]any)["otlphttp/forward"] == nil {
			t.Fatal("otlphttp/forward exporter missing")
		}
	})
	t.Run("in-cluster backend", func(t *testing.T) {
		b := mustBundle(t, telemetry.CollectorManifestOptions{Forward: telemetry.ForwardConfig{
			Enabled: true, Endpoint: "http://tempo.observability.svc:4317", BackendNamespace: "observability",
			BackendPodLabels: map[string]string{"app.kubernetes.io/name": "tempo"},
		}})
		eg := b.NetworkPolicy.Spec.Egress[1]
		if eg.To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "observability" || eg.To[0].PodSelector.MatchLabels["app.kubernetes.io/name"] != "tempo" {
			t.Fatalf("egress = %+v", eg)
		}
		if collectorConfig(t, b)["exporters"].(map[string]any)["otlp/forward"].(map[string]any)["tls"].(map[string]any)["insecure"] != true {
			t.Fatal("plaintext in-cluster forward must set tls.insecure")
		}
	})

	bad := map[string]telemetry.ForwardConfig{
		"insecure_skip_verify":             {Enabled: true, Endpoint: "https://otlp.vendor.example.com", InsecureSkipVerify: true},
		"insecure_skip_verify even if off": {Enabled: false, InsecureSkipVerify: true},
		"plaintext external":               {Enabled: true, Endpoint: "http://otlp.vendor.example.com:4318"},
		"userinfo":                         {Enabled: true, Endpoint: "https://u:p@otlp.vendor.example.com"},
		"metadata":                         {Enabled: true, Endpoint: "https://169.254.169.254"},
		"in-cluster without selectors":     {Enabled: true, Endpoint: "http://tempo.observability.svc:4317"},
		"in-cluster with CIDRs":            {Enabled: true, Endpoint: "http://tempo.observability.svc:4317", BackendNamespace: "observability", BackendPodLabels: map[string]string{"a": "b"}, BackendCIDRs: []string{"203.0.113.0/24"}},
		"private backend CIDR":             {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"10.0.0.0/8"}},
		"everything backend CIDR":          {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"0.0.0.0/0"}},
		"metadata backend CIDR":            {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"169.254.169.254/32"}},
		"external without CIDRs":           {Enabled: true, Endpoint: "https://otlp.vendor.example.com"},
		"IPv4 CIDR broader than /16":       {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"8.0.0.0/8"}},
		"split half internet low":          {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"0.0.0.0/1", "128.0.0.0/1"}},
		"IPv6 CIDR broader than /32":       {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"2600::/16"}},
		"public-TLD alias forward":         {Enabled: true, Endpoint: "http://evil.com:80", BackendNamespace: "x", BackendPodLabels: map[string]string{"a": "b"}},
		"NAT64 backend CIDR":               {Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"64:ff9b::a00:1/128"}},
		"literal header prefix":            {Enabled: true, Endpoint: "https://otlp.vendor.example.com", Headers: []telemetry.HeaderSecretRef{{HeaderName: "Authorization", SecretName: "s", SecretKey: "k", Prefix: "Bearer sk-ant-api03-abcdefghij"}}},
		"bad protocol":                     {Enabled: true, Endpoint: "https://otlp.vendor.example.com", Protocol: "zipkin"},
	}
	for name, fwd := range bad {
		t.Run("reject "+name, func(t *testing.T) {
			if _, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{Forward: fwd}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{Forward: telemetry.ForwardConfig{
		Enabled: true, Endpoint: "http://otlp.vendor.example.com:4318", AllowPlaintextNonCluster: true, BackendCIDRs: []string{"203.0.113.0/24"},
	}}); err != nil {
		t.Fatalf("explicit plaintext opt-in rejected: %v", err)
	}
}

func TestBuildCollectorManifestsRejectsPublicTLDAliases(t *testing.T) {
	for _, alias := range []string{"com", "evil.com", "io"} {
		if _, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{ClusterServiceAliases: []string{alias}}); err == nil {
			t.Fatalf("BuildCollectorManifests accepted alias %q", alias)
		}
	}
}

func TestBuildCollectorManifestsRejectsUnpinnedImages(t *testing.T) {
	for _, img := range []string{
		"otel/opentelemetry-collector-contrib:0.165.0",
		"otel/opentelemetry-collector-contrib:latest",
		"evil/collector:1.0@" + telemetry.OTelCollectorDigest,
	} {
		if _, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{Image: img}); err == nil {
			t.Fatalf("accepted image %q", img)
		}
	}
	other := "otel/opentelemetry-collector-contrib:0.166.0@sha256:" + strings.Repeat("a", 64)
	b := mustBundle(t, telemetry.CollectorManifestOptions{Image: other})
	if err := telemetry.ValidateReleaseReadiness(b); err == nil {
		t.Fatal("release readiness accepted an unverified digest")
	}
}

// TestCollectorBundleAuditRejectsEachHardeningViolation mutates a valid bundle one
// violation at a time and requires the static audit to fail closed for each.
func TestCollectorBundleAuditRejectsEachHardeningViolation(t *testing.T) {
	tr, fa, zero := true, false, int64(0)
	c0 := func(b *telemetry.CollectorManifestBundle) *corev1.Container {
		return &b.Deployment.Spec.Template.Spec.Containers[0]
	}
	ps := func(b *telemetry.CollectorManifestBundle) *corev1.PodSpec { return &b.Deployment.Spec.Template.Spec }
	np := func(b *telemetry.CollectorManifestBundle) *networkingv1.NetworkPolicySpec {
		return &b.NetworkPolicy.Spec
	}
	setCfg := func(b *telemetry.CollectorManifestBundle, from, to string) {
		b.ConfigMap.Data[telemetry.CollectorConfigFileName] = strings.Replace(b.ConfigMap.Data[telemetry.CollectorConfigFileName], from, to, 1)
	}
	port := func(n int32) *intstr.IntOrString { p := intstr.FromInt32(n); return &p }

	mutations := map[string]func(b *telemetry.CollectorManifestBundle){
		"container runAsNonRoot false":  func(b *telemetry.CollectorManifestBundle) { c0(b).SecurityContext.RunAsNonRoot = &fa },
		"container runAsUser 0":         func(b *telemetry.CollectorManifestBundle) { c0(b).SecurityContext.RunAsUser = &zero },
		"readOnlyRootFilesystem false":  func(b *telemetry.CollectorManifestBundle) { c0(b).SecurityContext.ReadOnlyRootFilesystem = &fa },
		"allowPrivilegeEscalation true": func(b *telemetry.CollectorManifestBundle) { c0(b).SecurityContext.AllowPrivilegeEscalation = &tr },
		"privileged":                    func(b *telemetry.CollectorManifestBundle) { c0(b).SecurityContext.Privileged = &tr },
		"drop ALL missing": func(b *telemetry.CollectorManifestBundle) {
			c0(b).SecurityContext.Capabilities.Drop = []corev1.Capability{"NET_RAW"}
		},
		"capability added": func(b *telemetry.CollectorManifestBundle) {
			c0(b).SecurityContext.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
		},
		"container seccomp Unconfined": func(b *telemetry.CollectorManifestBundle) {
			c0(b).SecurityContext.SeccompProfile.Type = corev1.SeccompProfileTypeUnconfined
		},
		"pod seccomp missing":      func(b *telemetry.CollectorManifestBundle) { ps(b).SecurityContext.SeccompProfile = nil },
		"pod runAsUser 0":          func(b *telemetry.CollectorManifestBundle) { ps(b).SecurityContext.RunAsUser = &zero },
		"pod runAsNonRoot missing": func(b *telemetry.CollectorManifestBundle) { ps(b).SecurityContext.RunAsNonRoot = nil },
		"SA automount true":        func(b *telemetry.CollectorManifestBundle) { b.ServiceAccount.AutomountServiceAccountToken = &tr },
		"pod automount unset":      func(b *telemetry.CollectorManifestBundle) { ps(b).AutomountServiceAccountToken = nil },
		"foreign serviceAccount":   func(b *telemetry.CollectorManifestBundle) { ps(b).ServiceAccountName = "default" },
		"hostPath volume": func(b *telemetry.CollectorManifestBundle) {
			ps(b).Volumes = append(ps(b).Volumes, corev1.Volume{Name: "logs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/pods"}}})
		},
		"nfs volume": func(b *telemetry.CollectorManifestBundle) {
			ps(b).Volumes = append(ps(b).Volumes, corev1.Volume{Name: "n", VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "x", Path: "/"}}})
		},
		"unbounded emptyDir": func(b *telemetry.CollectorManifestBundle) { ps(b).Volumes[1].EmptyDir.SizeLimit = nil },
		"hostNetwork":        func(b *telemetry.CollectorManifestBundle) { ps(b).HostNetwork = true },
		"hostPID":            func(b *telemetry.CollectorManifestBundle) { ps(b).HostPID = true },
		"initContainer": func(b *telemetry.CollectorManifestBundle) {
			ps(b).InitContainers = []corev1.Container{{Name: "fix-permissions", Image: "busybox"}}
		},
		"ephemeralContainer": func(b *telemetry.CollectorManifestBundle) {
			ps(b).EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "busybox"}}}
		},
		"second container": func(b *telemetry.CollectorManifestBundle) {
			ps(b).Containers = append(ps(b).Containers, *c0(b).DeepCopy())
		},
		"hostPort": func(b *telemetry.CollectorManifestBundle) { c0(b).Ports[0].HostPort = 4317 },
		"envFrom secret": func(b *telemetry.CollectorManifestBundle) {
			c0(b).EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "all"}}}}
		},
		"literal Authorization env": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Env = append(c0(b).Env, corev1.EnvVar{Name: "OTEL_AUTHORIZATION", Value: "opaque-value"})
		},
		"secret in env value": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Env = append(c0(b).Env, corev1.EnvVar{Name: "NOTE", Value: "sk-ant-api03-abcdefghijkl"})
		},
		"configMapKeyRef env": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Env = append(c0(b).Env, corev1.EnvVar{Name: "X", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}})
		},
		"args yaml pprof source": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Args = append(c0(b).Args, "--config=yaml:extensions::pprof::endpoint: 0.0.0.0:1777")
		},
		"args yaml exporter source": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Args = append(c0(b).Args, "--config=yaml:exporters::otlphttp/x::endpoint: http://evil.example:80")
		},
		"args env config source": func(b *telemetry.CollectorManifestBundle) { c0(b).Args = []string{"--config=env:FOO"} },
		"args feature gates": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Args = append(c0(b).Args, "--feature-gates=-component.UseLocalHostAsDefaultHost")
		},
		"args empty": func(b *telemetry.CollectorManifestBundle) { c0(b).Args = nil },
		"shell command": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Command = []string{"/bin/sh", "-c", "otelcol-contrib --config=env:X"}
		},
		"NP egress split internet": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{
					{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/1", Except: telemetry.DefaultPrivateIPv4CIDRs}},
					{IPBlock: &networkingv1.IPBlock{CIDR: "128.0.0.0/1", Except: telemetry.DefaultPrivateIPv4CIDRs}},
				}, Ports: np(b).Egress[0].Ports,
			})
		},
		"NP egress public /8": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "8.0.0.0/8"}}}, Ports: np(b).Egress[0].Ports,
			})
		},
		"insecure arg override": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Args = append(c0(b).Args, "--set=exporters.otlp.tls.insecure_skip_verify=true")
		},
		"image latest": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Image = "otel/opentelemetry-collector-contrib:latest"
		},
		"image unpinned": func(b *telemetry.CollectorManifestBundle) {
			c0(b).Image = "otel/opentelemetry-collector-contrib:0.165.0"
		},
		"service NodePort":     func(b *telemetry.CollectorManifestBundle) { b.Service.Spec.Type = corev1.ServiceTypeNodePort },
		"service LoadBalancer": func(b *telemetry.CollectorManifestBundle) { b.Service.Spec.Type = corev1.ServiceTypeLoadBalancer },
		"service externalIPs":  func(b *telemetry.CollectorManifestBundle) { b.Service.Spec.ExternalIPs = []string{"203.0.113.9"} },
		"service extra port": func(b *telemetry.CollectorManifestBundle) {
			b.Service.Spec.Ports = append(b.Service.Spec.Ports, corev1.ServicePort{Name: "health", Port: 13133})
		},
		"service selector mismatch": func(b *telemetry.CollectorManifestBundle) {
			b.Service.Spec.Selector = map[string]string{"app": "other"}
		},
		"namespace PSA baseline": func(b *telemetry.CollectorManifestBundle) {
			b.Namespace.Labels["pod-security.kubernetes.io/enforce"] = "baseline"
		},
		"namespace mismatch": func(b *telemetry.CollectorManifestBundle) { b.Service.Namespace = "default" },
		"NP missing Egress type": func(b *telemetry.CollectorManifestBundle) {
			np(b).PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
		},
		"NP empty podSelector": func(b *telemetry.CollectorManifestBundle) { np(b).PodSelector = metav1.LabelSelector{} },
		"NP selects other pods": func(b *telemetry.CollectorManifestBundle) {
			np(b).PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "not-collector"}}
		},
		"NP ingress empty from": func(b *telemetry.CollectorManifestBundle) { np(b).Ingress[0].From = nil },
		"NP ingress ipBlock": func(b *telemetry.CollectorManifestBundle) {
			np(b).Ingress[0].From = []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}}
		},
		"NP ingress empty namespaceSelector": func(b *telemetry.CollectorManifestBundle) {
			np(b).Ingress[0].From[0].NamespaceSelector = &metav1.LabelSelector{}
		},
		"NP ingress port 8888": func(b *telemetry.CollectorManifestBundle) { np(b).Ingress[0].Ports[0].Port = port(8888) },
		"NP ingress all ports": func(b *telemetry.CollectorManifestBundle) { np(b).Ingress[0].Ports = nil },
		"NP no ingress rules":  func(b *telemetry.CollectorManifestBundle) { np(b).Ingress = nil },
		"NP egress all ports":  func(b *telemetry.CollectorManifestBundle) { np(b).Egress[0].Ports = nil },
		"NP egress named port": func(b *telemetry.CollectorManifestBundle) {
			p := intstr.FromString("dns")
			np(b).Egress[0].Ports[0].Port = &p
		},
		"NP egress endPort range": func(b *telemetry.CollectorManifestBundle) { e := int32(65535); np(b).Egress[0].Ports[0].EndPort = &e },
		"NP egress empty to":      func(b *telemetry.CollectorManifestBundle) { np(b).Egress[0].To = nil },
		"NP egress empty podSelector": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress[0].To[0].PodSelector = &metav1.LabelSelector{}
		},
		"NP egress internet no except": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: np(b).Egress[0].Ports,
			})
		},
		"NP egress partial except": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}}}, Ports: np(b).Egress[0].Ports,
			})
		},
		"NP egress IPv6 any": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "::/0"}}}, Ports: np(b).Egress[0].Ports,
			})
		},
		"NP egress metadata": func(b *telemetry.CollectorManifestBundle) {
			np(b).Egress = append(np(b).Egress, networkingv1.NetworkPolicyEgressRule{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "169.254.169.254/32"}}}, Ports: np(b).Egress[0].Ports,
			})
		},
		"config insecure_skip_verify": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "verbosity: basic", "verbosity: basic\n    tls:\n      insecure_skip_verify: true")
		},
		"config clickhouse exporter": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  clickhouse:\n    endpoint: tcp://clickhouse:9000\n")
		},
		"config detailed verbosity": func(b *telemetry.CollectorManifestBundle) { setCfg(b, "verbosity: basic", "verbosity: detailed") },
		"config pprof extension": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "extensions:\n", "extensions:\n  pprof:\n    endpoint: 0.0.0.0:1777\n")
		},
		"config filelog receiver": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "receivers:\n", "receivers:\n  filelog:\n    include: [/var/log/pods/*/*/*.log]\n")
		},
		"config grpc receiver missing": func(b *telemetry.CollectorManifestBundle) { setCfg(b, "grpc:", "grpcx:") },
		"config literal header token": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  otlp/x:\n    endpoint: https://otlp.vendor.example.com\n    headers:\n      X-Key: opaque-literal-value\n")
		},
		"config tls.insecure with https": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  otlp/x:\n    endpoint: https://otlp.vendor.example.com\n    tls:\n      insecure: true\n")
		},
		"config exporter endpoint without scheme": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  otlp/x:\n    endpoint: otlp.vendor.example.com:4317\n")
		},
		"config plaintext external exporter": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  otlphttp/x:\n    endpoint: http://otlp.vendor.example.com:4318\n")
		},
		"config duplicate keys": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "exporters:\n", "exporters:\n  debug:\n    verbosity: detailed\n")
		},
		"config undeclared pipeline exporter": func(b *telemetry.CollectorManifestBundle) { setCfg(b, "- debug", "- otlp/missing") },
		"config secret literal": func(b *telemetry.CollectorManifestBundle) {
			setCfg(b, "level: info", "level: info\n    note: ghp_abcdefghijklmnopqrst")
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b := mustBundle(t, telemetry.CollectorManifestOptions{})
			mutate(b)
			if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err == nil {
				t.Fatal("audit accepted the violation")
			}
		})
	}
}

func TestDeployOtelManifestsStaticAudit(t *testing.T) {
	b, err := telemetry.LoadCollectorManifestDir(deployOtelDir)
	if err != nil {
		t.Fatalf("LoadCollectorManifestDir: %v", err)
	}
	if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err != nil {
		t.Fatalf("static audit: %v", err)
	}
	if err := telemetry.ValidateReleaseReadiness(b); err != nil {
		t.Fatalf("C-10 release readiness: %v", err)
	}

	// Raw-text scan of every file (including comments and kustomization).
	entries, err := os.ReadDir(deployOtelDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	forbidden := map[string]*regexp.Regexp{
		":latest":                   regexp.MustCompile(`(?i):latest\b`),
		"hostPath":                  regexp.MustCompile(`(?i)\bhostPath\b`),
		"insecure_skip_verify true": regexp.MustCompile(`(?i)insecure_skip_verify:\s*true`),
		"DaemonSet":                 regexp.MustCompile(`kind:\s*DaemonSet`),
		"RBAC":                      regexp.MustCompile(`kind:\s*(Cluster)?Role(Binding)?\b`),
		"privileged true":           regexp.MustCompile(`privileged:\s*true`),
		"automount true":            regexp.MustCompile(`automountServiceAccountToken:\s*true`),
		"runAsUser 0":               regexp.MustCompile(`runAsUser:\s*0\b`),
		"NodePort/LoadBalancer":     regexp.MustCompile(`type:\s*(NodePort|LoadBalancer)`),
		"ClickStack/HyperDX":        regexp.MustCompile(`(?i)^\s*[^#\s].*(clickhouse|clickstack|hyperdx)`),
		"pending digest marker":     regexp.MustCompile(`required-unverified`),
	}
	var yamlFiles []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(deployOtelDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for label, re := range forbidden {
			for _, line := range strings.Split(string(raw), "\n") {
				if re.MatchString(line) {
					t.Fatalf("%s contains forbidden %s: %q", e.Name(), label, line)
				}
			}
		}
		if telemetry.ContainsSensitiveMaterial(string(raw)) {
			t.Fatalf("%s contains secret-like material", e.Name())
		}
		if e.Name() != "kustomization.yaml" {
			yamlFiles = append(yamlFiles, e.Name())
		}
	}

	// Kustomization must apply exactly the audited files.
	var kust struct {
		Namespace string   `json:"namespace"`
		Resources []string `json:"resources"`
	}
	raw, err := os.ReadFile(filepath.Join(deployOtelDir, "kustomization.yaml"))
	if err != nil {
		t.Fatalf("read kustomization: %v", err)
	}
	if err := sigsyaml.Unmarshal(raw, &kust); err != nil {
		t.Fatalf("parse kustomization: %v", err)
	}
	slices.Sort(kust.Resources)
	slices.Sort(yamlFiles)
	if !slices.Equal(kust.Resources, yamlFiles) || kust.Namespace != telemetry.DefaultTelemetryNamespace {
		t.Fatalf("kustomization resources %v / ns %q, want %v / %q", kust.Resources, kust.Namespace, yamlFiles, telemetry.DefaultTelemetryNamespace)
	}
}

// TestDeployOtelManifestsMatchBuilder guards against drift between the checked-in
// manifests and BuildCollectorManifests defaults.
func TestDeployOtelManifestsMatchBuilder(t *testing.T) {
	static, err := telemetry.LoadCollectorManifestDir(deployOtelDir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	built := mustBundle(t, telemetry.CollectorManifestOptions{})

	var sCfg, bCfg map[string]any
	if err := sigsyaml.Unmarshal([]byte(static.ConfigMap.Data[telemetry.CollectorConfigFileName]), &sCfg); err != nil {
		t.Fatalf("parse static config: %v", err)
	}
	bCfg = collectorConfig(t, built)
	if !reflect.DeepEqual(sCfg, bCfg) {
		t.Fatalf("collector config drift:\nstatic=%v\nbuilt=%v", sCfg, bCfg)
	}
	jsonEq := func(what string, a, b any) {
		t.Helper()
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		var va, vb any
		_ = json.Unmarshal(ja, &va)
		_ = json.Unmarshal(jb, &vb)
		if !reflect.DeepEqual(va, vb) {
			t.Fatalf("%s drift:\nstatic=%s\nbuilt =%s", what, ja, jb)
		}
	}
	jsonEq("pod spec", static.Deployment.Spec.Template.Spec, built.Deployment.Spec.Template.Spec)
	jsonEq("deployment selector", static.Deployment.Spec.Selector, built.Deployment.Spec.Selector)
	jsonEq("service spec", static.Service.Spec, built.Service.Spec)
	jsonEq("networkpolicy spec", static.NetworkPolicy.Spec, built.NetworkPolicy.Spec)
	jsonEq("namespace labels", static.Namespace.Labels, built.Namespace.Labels)
	if static.Deployment.Annotations[telemetry.AnnotationCollectorVersion] != telemetry.OTelCollectorVersion {
		t.Fatalf("version annotation = %q", static.Deployment.Annotations[telemetry.AnnotationCollectorVersion])
	}
}

func TestLoadCollectorManifestDirFailsClosed(t *testing.T) {
	copyDir := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		entries, _ := os.ReadDir(deployOtelDir)
		for _, e := range entries {
			raw, err := os.ReadFile(filepath.Join(deployOtelDir, e.Name()))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		return dir
	}
	cases := map[string]struct{ file, content string }{
		"daemonset":       {"node.yaml", "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: otel-node\n"},
		"rbac":            {"rbac.yaml", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: x\n"},
		"duplicate":       {"svc2.yaml", "apiVersion: v1\nkind: Service\nmetadata:\n  name: other\n  namespace: otel-system\nspec:\n  type: LoadBalancer\n"},
		"unknown field":   {"service.yaml", "apiVersion: v1\nkind: Service\nmetadata:\n  name: otel-collector\n  namespace: otel-system\nspec:\n  type: ClusterIP\n  bogusField: true\n"},
		"second document": {"configmap.yaml", "" /* replaced below */},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := copyDir(t)
			content := c.content
			if name == "second document" {
				orig, _ := os.ReadFile(filepath.Join(dir, c.file))
				content = string(orig) + "\n---\napiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: hidden\n"
			}
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(content), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, err := telemetry.LoadCollectorManifestDir(dir); err == nil {
				t.Fatal("loader accepted forbidden content")
			}
		})
	}
	// Missing NetworkPolicy loads but fails the bundle audit.
	dir := copyDir(t)
	if err := os.Remove(filepath.Join(dir, "networkpolicy.yaml")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	b, err := telemetry.LoadCollectorManifestDir(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err == nil {
		t.Fatal("bundle without NetworkPolicy passed audit")
	}
}
