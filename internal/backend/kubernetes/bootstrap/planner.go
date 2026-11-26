package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var k8sNameRegex = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// BootstrapOptions configures deterministic planning and manifest rendering for
// Agent Substrate + gVisor production dependencies.
type BootstrapOptions struct {
	// Namespace is the Substrate control-plane namespace (defaults to "ate-system").
	Namespace string
	// WorkerNamespace is the dedicated namespace for WorkerPool pods (defaults to "kubeclaw-workers").
	WorkerNamespace string
	// AllowPrivilegedInstall MUST be explicitly true to plan or install privileged
	// components (atelet DaemonSet and ateworker-gvisor WorkerPool).
	AllowPrivilegedInstall bool
	// DualStackIPv6Verified enables dns_lookup_family: ALL on atenet-egress
	// egress_dns_cache only when dual-stack IPv6 egress has been verified;
	// defaults to false (dns_lookup_family: V4_ONLY per ADR-008 / C-06).
	DualStackIPv6Verified bool
	// WorkerPoolName names the gVisor WorkerPool (defaults to "openclaw-pool").
	WorkerPoolName string
	// WorkerPoolReplicas sets WorkerPool replicas (defaults to 2 when <= 0).
	WorkerPoolReplicas int32
	// Architecture selects gVisor asset architecture ("arm64" or "amd64"; defaults to runtime.GOARCH).
	Architecture string
	// ClusterProbe optionally verifies cluster prerequisites (and dual-stack IPv6
	// if DualStackIPv6Verified is true) fail-closed before planning.
	ClusterProbe ClusterProbe
}

// BootstrapStep describes a single deterministic installation step.
type BootstrapStep struct {
	Order      int    `json:"order"`
	ID         string `json:"id"`
	Component  string `json:"component"`
	Privileged bool   `json:"privileged"`
	Manifest   string `json:"manifest"`
}

// RenderedManifest holds a single deterministically rendered Kubernetes YAML manifest.
type RenderedManifest struct {
	Filename   string `json:"filename"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	Privileged bool   `json:"privileged"`
	YAML       string `json:"yaml"`
	SHA256     string `json:"sha256"`
}

// BootstrapPlan is the deterministic, version-pinned output of Plan().
type BootstrapPlan struct {
	Namespace             string             `json:"namespace"`
	WorkerNamespace       string             `json:"workerNamespace"`
	DNSLookupFamily       string             `json:"dnsLookupFamily"`
	DualStackIPv6Verified bool               `json:"dualStackIPv6Verified"`
	PrivilegedConsent     bool               `json:"privilegedConsent"`
	Dependencies          []DependencySpec   `json:"dependencies"`
	Steps                 []BootstrapStep    `json:"steps"`
	Manifests             []RenderedManifest `json:"manifests"`
	PlanDigest            string             `json:"planDigest"`
}

// Plan validates prerequisites and explicit privileged-install consent, then
// deterministically builds the version-pinned Agent Substrate + gVisor plan.
func Plan(ctx context.Context, opts BootstrapOptions) (*BootstrapPlan, error) {
	if err := ValidateCatalog(); err != nil {
		return nil, err
	}

	ns := valueOrDefault(strings.TrimSpace(opts.Namespace), SubstrateNamespace)
	workerNS := valueOrDefault(strings.TrimSpace(opts.WorkerNamespace), DefaultWorkerNamespace)
	poolName := valueOrDefault(strings.TrimSpace(opts.WorkerPoolName), "openclaw-pool")
	replicas := opts.WorkerPoolReplicas
	if replicas <= 0 {
		replicas = 2
	}
	arch := strings.TrimSpace(opts.Architecture)
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "arm64" && arch != "amd64" {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported worker architecture %q for gVisor SandboxConfig", arch),
			"use architecture 'arm64' or 'amd64'",
			nil,
		)
	}

	if err := validateK8sIdentifier("namespace", ns); err != nil {
		return nil, err
	}
	if err := validateK8sIdentifier("workerNamespace", workerNS); err != nil {
		return nil, err
	}
	if err := validateK8sIdentifier("workerPoolName", poolName); err != nil {
		return nil, err
	}

	// Fail closed if explicit operator consent for privileged components is absent.
	if !opts.AllowPrivilegedInstall {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodePolicyViolation,
			"explicit operator consent required before installing privileged components (atelet DaemonSet, ateworker-gvisor WorkerPool)",
			"inspect privileged component requirements and set AllowPrivilegedInstall=true to authorize installation",
			intent.ErrValidation,
		)
	}

	// If a live ClusterProbe is attached, fail closed on missing underlying
	// cluster prerequisites (certificates.k8s.io/v1beta1, proxy_arp=1, live CNI).
	if opts.ClusterProbe != nil {
		checker := NewPreflightChecker(opts.ClusterProbe)
		pre, err := checker.PreflightClusterPrerequisites(ctx)
		if err != nil {
			return nil, err
		}
		if !pre.Ready {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentPreflight,
				backend.ErrorCodeCapabilityUnsupported,
				"cluster prerequisites did not pass preflight",
				collectRemediations(pre.Checks),
				nil,
			)
		}
		if opts.DualStackIPv6Verified {
			nodeSt, err := opts.ClusterProbe.CheckNodeSysctl(ctx)
			if err != nil {
				return nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentPreflight,
					backend.ErrorCodeBackendUnavailable,
					"failed to verify dual-stack IPv6 support via cluster probe",
					"verify cluster networking or leave DualStackIPv6Verified=false for V4_ONLY",
					err,
				)
			}
			if !nodeSt.DualStackIPv6Verified {
				return nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodeCapabilityUnsupported,
					"DualStackIPv6Verified=true requested, but cluster probe did not verify IPv6 egress",
					"keep DualStackIPv6Verified=false so atenet-egress uses dns_lookup_family: V4_ONLY (ADR-008 / C-06)",
					nil,
				)
			}
		}
	}

	dnsFamily := DNSLookupFamilyV4Only
	if opts.DualStackIPv6Verified {
		dnsFamily = DNSLookupFamilyDualStack
	}

	manifests := []RenderedManifest{
		buildManifest("01-namespace.yaml", "Namespace", ns, "", false, renderNamespaceYAML(ns)),
		buildManifest("02-worker-namespace.yaml", "Namespace", workerNS, "", false, renderNamespaceYAML(workerNS)),
		buildManifest("03-sandboxconfig-gvisor.yaml", "SandboxConfig", GVisorSandboxConfigName, "", false, renderSandboxConfigYAML()),
		buildManifest("04-ate-controller.yaml", "Deployment", "ate-controller", ns, false, renderAteControllerYAML(ns)),
		buildManifest("05-atenet-egress.yaml", "Deployment", "atenet-egress", ns, false, renderAtenetEgressYAML(ns, dnsFamily)),
		buildManifest("06-k8s-credential-provider.yaml", "Deployment", "k8s-credential-provider", ns, false, renderCredentialProviderYAML(ns)),
		buildManifest("07-atelet-bootstrap-metadata.yaml", "ConfigMap", "kubeclaw-atelet-bootstrap-metadata", ns, true, renderAteletConfigNoteYAML(ns)),
		buildManifest("08-workerpool-gvisor.yaml", "WorkerPool", poolName, workerNS, true, renderWorkerPoolYAML(poolName, workerNS, replicas)),
	}

	steps := make([]BootstrapStep, 0, len(manifests))
	for i, m := range manifests {
		if err := ValidateRenderedManifest(m); err != nil {
			return nil, err
		}
		steps = append(steps, BootstrapStep{
			Order:      i + 1,
			ID:         strings.TrimSuffix(m.Filename, ".yaml"),
			Component:  m.Kind + "/" + m.Name,
			Privileged: m.Privileged,
			Manifest:   m.Filename,
		})
	}

	plan := &BootstrapPlan{
		Namespace:             ns,
		WorkerNamespace:       workerNS,
		DNSLookupFamily:       dnsFamily,
		DualStackIPv6Verified: opts.DualStackIPv6Verified,
		PrivilegedConsent:     opts.AllowPrivilegedInstall,
		Dependencies:          ApprovedDependencies(),
		Steps:                 steps,
		Manifests:             manifests,
	}
	plan.PlanDigest = computePlanDigest(plan)
	return plan, nil
}

// ValidateRenderedManifest statically checks rendered YAML for C-10 digest
// pinning and zero mutable :latest references.
func ValidateRenderedManifest(m RenderedManifest) error {
	if latestTagRegex.MatchString(m.YAML) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("rendered manifest %q contains forbidden mutable tag (C-10)", m.Filename),
			"pin every image by immutable @sha256: digest",
			intent.ErrValidation,
		)
	}
	for _, line := range strings.Split(m.YAML, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, prefix := range []string{"image:", "workerImage:"} {
			if strings.HasPrefix(trimmed, prefix) {
				img := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
				img = strings.Trim(img, `"'`)
				if err := ValidateImageReference(img, true); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// RenderAtenetEgressConfigMap renders the egress_dns_cache ConfigMap YAML
// using V4_ONLY by default and ALL only when dualStackIPv6Verified is true.
func RenderAtenetEgressConfigMap(namespace string, dualStackIPv6Verified bool) string {
	family := DNSLookupFamilyV4Only
	if dualStackIPv6Verified {
		family = DNSLookupFamilyDualStack
	}
	return renderAtenetEgressConfigMapYAML(valueOrDefault(strings.TrimSpace(namespace), SubstrateNamespace), family)
}

func validateK8sIdentifier(field, value string) error {
	if len(value) == 0 || len(value) > 63 || !k8sNameRegex.MatchString(value) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentPreflight,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid Kubernetes %s %q", field, value),
			"use a lowercase RFC 1123 DNS label (1-63 chars)",
			intent.ErrValidation,
		)
	}
	return nil
}

func buildManifest(filename, kind, name, namespace string, privileged bool, yamlBody string) RenderedManifest {
	sum := sha256.Sum256([]byte(yamlBody))
	return RenderedManifest{
		Filename:   filename,
		Kind:       kind,
		Name:       name,
		Namespace:  namespace,
		Privileged: privileged,
		YAML:       yamlBody,
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

func computePlanDigest(p *BootstrapPlan) string {
	h := sha256.New()
	h.Write([]byte(p.Namespace + "|" + p.WorkerNamespace + "|" + p.DNSLookupFamily + "|" + strconv.FormatBool(p.PrivilegedConsent) + "\n"))
	for _, d := range p.Dependencies {
		h.Write([]byte(d.Name + ":" + d.Version + ":" + d.Reference + "\n"))
	}
	for _, m := range p.Manifests {
		h.Write([]byte(m.Filename + ":" + m.SHA256 + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func renderNamespaceYAML(name string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    app.kubernetes.io/part-of: kubeclaw
    app.kubernetes.io/managed-by: kubeclaw
`, name)
}

func renderSandboxConfigYAML() string {
	return fmt.Sprintf(`apiVersion: %s
kind: SandboxConfig
metadata:
  name: %s
  annotations:
    sandboxconfig.ate.dev/is-class-default: "true"
  labels:
    app.kubernetes.io/part-of: kubeclaw
    app.kubernetes.io/managed-by: kubeclaw
spec:
  sandboxClass: %s
  defaultVersion: v7
  versions:
    - name: v7
      state: Enabled
      assets:
        amd64:
          gvisor:
            url: %q
            sha256: %q
        arm64:
          gvisor:
            url: %q
            sha256: %q
`, AteAPIGroupVersion, GVisorSandboxConfigName, GVisorSandboxClass,
		GVisorBundleAMD64URL, GVisorBundleAMD64SHA256,
		GVisorBundleARM64URL, GVisorBundleARM64SHA256)
}

func renderAteControllerYAML(ns string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: ate-controller
  namespace: %s
  labels:
    app.kubernetes.io/name: ate-controller
    app.kubernetes.io/part-of: kubeclaw
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ate-controller
  namespace: %s
  labels:
    app: ate-controller
    app.kubernetes.io/name: ate-controller
    app.kubernetes.io/version: %s
    app.kubernetes.io/part-of: kubeclaw
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ate-controller
  template:
    metadata:
      labels:
        app: ate-controller
    spec:
      serviceAccountName: ate-controller
      automountServiceAccountToken: true
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ate-controller
          image: %s
          args:
            - --ateapi-ca-file=/run/servicedns-ca/trust-bundle.pem
            - --ateapi-client-cert=/run/podidentity.podcert.ate.dev/credential-bundle.pem
            - --dns-egress-policy=enforce-in-atunnel
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop:
                - ALL
          ports:
            - name: metrics
              containerPort: 8080
              protocol: TCP
            - name: healthz
              containerPort: 8081
              protocol: TCP
          volumeMounts:
            - name: podidentity
              mountPath: /run/podidentity.podcert.ate.dev
              readOnly: true
            - name: servicedns-ca
              mountPath: /run/servicedns-ca
              readOnly: true
      volumes:
        - name: podidentity
          projected:
            sources:
              - podCertificate:
                  signerName: podidentity.podcert.ate.dev/identity
                  keyType: ECDSAP256
                  credentialBundlePath: credential-bundle.pem
        - name: servicedns-ca
          projected:
            sources:
              - clusterTrustBundle:
                  signerName: servicedns.podcert.ate.dev/identity
                  labelSelector:
                    matchLabels:
                      podcert.ate.dev/canarying: live
                  path: trust-bundle.pem
`, ns, ns, AgentSubstrateVersion, SubstrateAteControllerImage)
}

func renderAtenetEgressConfigMapYAML(ns, dnsFamily string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: atenet-egress
  namespace: %s
  labels:
    app: atenet-egress
    app.kubernetes.io/version: %s
    app.kubernetes.io/part-of: kubeclaw
data:
  egress-dns.yaml: |
    egress_dns_cache:
      name: egress_dns_cache
      dns_lookup_family: %s
      resolved_address_filter:
        ranges:
          - { address_prefix: 0.0.0.0, prefix_len: 8 }
          - { address_prefix: 127.0.0.0, prefix_len: 8 }
          - { address_prefix: 169.254.0.0, prefix_len: 16 }
          - { address_prefix: "::", prefix_len: 128 }
          - { address_prefix: "::1", prefix_len: 128 }
          - { address_prefix: "fe80::", prefix_len: 10 }
          - { address_prefix: "::ffff:0.0.0.0", prefix_len: 104 }
          - { address_prefix: "::ffff:127.0.0.0", prefix_len: 104 }
          - { address_prefix: "::ffff:169.254.0.0", prefix_len: 112 }
          - { address_prefix: "fd20:ce::254", prefix_len: 128 }
          - { address_prefix: "fd00:ec2::254", prefix_len: 128 }
          - { address_prefix: "fd00:ec2::23", prefix_len: 128 }
    ext_proc:
      failure_mode_allow: false
      transport_socket_connect_timeout: 5s
`, ns, AgentSubstrateVersion, dnsFamily)
}

func renderAtenetEgressYAML(ns, dnsFamily string) string {
	sa := fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: atenet-egress
  namespace: %s
  labels:
    app.kubernetes.io/name: atenet-egress
    app.kubernetes.io/part-of: kubeclaw
automountServiceAccountToken: false
---
`, ns)
	cm := renderAtenetEgressConfigMapYAML(ns, dnsFamily)
	dep := fmt.Sprintf(`---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: atenet-egress
  namespace: %s
  labels:
    app: atenet-egress
    app.kubernetes.io/name: atenet-egress
    app.kubernetes.io/version: %s
    app.kubernetes.io/part-of: kubeclaw
spec:
  replicas: 1
  selector:
    matchLabels:
      app: atenet-egress
  template:
    metadata:
      labels:
        app: atenet-egress
    spec:
      serviceAccountName: atenet-egress
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: envoy
          image: %s
          args:
            - -c
            - /etc/atenet-egress/egress-dns.yaml
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop:
                - ALL
          ports:
            - name: https
              containerPort: 8443
              protocol: TCP
          volumeMounts:
            - name: config
              mountPath: /etc/atenet-egress
              readOnly: true
        - name: ext-proc
          image: %s
          args:
            - --mode=egress
            - --ateapi-ca-file=/run/servicedns-ca/trust-bundle.pem
            - --ateapi-client-cert=/run/podidentity.podcert.ate.dev/credential-bundle.pem
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop:
                - ALL
          volumeMounts:
            - name: podidentity
              mountPath: /run/podidentity.podcert.ate.dev
              readOnly: true
            - name: servicedns-ca
              mountPath: /run/servicedns-ca
              readOnly: true
      volumes:
        - name: config
          configMap:
            name: atenet-egress
        - name: podidentity
          projected:
            sources:
              - podCertificate:
                  signerName: podidentity.podcert.ate.dev/identity
                  keyType: ECDSAP256
                  credentialBundlePath: credential-bundle.pem
        - name: servicedns-ca
          projected:
            sources:
              - clusterTrustBundle:
                  signerName: servicedns.podcert.ate.dev/identity
                  labelSelector:
                    matchLabels:
                      podcert.ate.dev/canarying: live
                  path: trust-bundle.pem
`, ns, AgentSubstrateVersion, SubstrateEnvoyDataplaneImage, SubstrateAtenetImage)
	return sa + cm + dep
}

func renderCredentialProviderYAML(ns string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata:
  name: k8s-credential-provider
  namespace: %s
  labels:
    app.kubernetes.io/name: k8s-credential-provider
    app.kubernetes.io/part-of: kubeclaw
automountServiceAccountToken: false
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: k8s-credential-provider-namespace-policy
  namespace: %s
  labels:
    app: k8s-credential-provider
    app.kubernetes.io/version: %s
    app.kubernetes.io/part-of: kubeclaw
data:
  namespace-policy.yaml: |
    policies: []
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: k8s-credential-provider
  namespace: %s
  labels:
    app: k8s-credential-provider
    app.kubernetes.io/name: k8s-credential-provider
    app.kubernetes.io/version: %s
    app.kubernetes.io/part-of: kubeclaw
spec:
  replicas: 1
  selector:
    matchLabels:
      app: k8s-credential-provider
  template:
    metadata:
      labels:
        app: k8s-credential-provider
    spec:
      serviceAccountName: k8s-credential-provider
      automountServiceAccountToken: true
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: k8s-credential-provider
          image: %s
          args:
            - --namespace-policy=/etc/credential-provider/namespace-policy.yaml
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop:
                - ALL
          volumeMounts:
            - name: namespace-policy
              mountPath: /etc/credential-provider
              readOnly: true
      volumes:
        - name: namespace-policy
          configMap:
            name: k8s-credential-provider-namespace-policy
`, ns, ns, AgentSubstrateVersion, ns, AgentSubstrateVersion, SubstrateKubernetesSecretsImage)
}

func renderAteletConfigNoteYAML(ns string) string {
	return fmt.Sprintf(`# Privileged node DaemonSet step (requires AllowPrivilegedInstall: true).
# Installs Agent Substrate %s (commit %s) atelet DaemonSet in namespace %s
# to fetch and verify pinned gVisor %s (%s) bundles via SandboxConfig %s.
apiVersion: v1
kind: ConfigMap
metadata:
  name: kubeclaw-atelet-bootstrap-metadata
  namespace: %s
  labels:
    app.kubernetes.io/part-of: kubeclaw
    app.kubernetes.io/version: %s
data:
  substrateVersion: %q
  substrateCommit: %q
  gvisorVersion: %q
  gvisorPlatform: %q
  sandboxConfigName: %q
  privilegedConsentVerified: "true"
`, AgentSubstrateVersion, AgentSubstrateCommit, ns, GVisorVersion, GVisorPlatform, GVisorSandboxConfigName,
		ns, AgentSubstrateVersion, AgentSubstrateVersion, AgentSubstrateCommit, GVisorVersion, GVisorPlatform, GVisorSandboxConfigName)
}

func renderWorkerPoolYAML(name, workerNS string, replicas int32) string {
	return fmt.Sprintf(`apiVersion: %s
kind: WorkerPool
metadata:
  name: %s
  namespace: %s
  labels:
    app.kubernetes.io/part-of: kubeclaw
    app.kubernetes.io/managed-by: kubeclaw
spec:
  replicas: %d
  workerImage: %s
  sandboxClasses:
    - name: %s
      configRef:
        name: %s
  template:
    resources:
      limits:
        cpu: "2"
        memory: 3Gi
      requests:
        cpu: 250m
        memory: 1Gi
`, AteAPIGroupVersion, name, workerNS, replicas, SubstrateAteWorkerGVisorImage, GVisorSandboxClass, GVisorSandboxConfigName)
}
