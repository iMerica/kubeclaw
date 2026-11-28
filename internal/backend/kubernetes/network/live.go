package network

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// LiveOptions wires the network backend to a real cluster.
type LiveOptions struct {
	// Clientset and Dynamic are required live Kubernetes clients.
	Clientset kubernetes.Interface
	Dynamic   dynamic.Interface

	// EgressClient is the live Agent Substrate ateapi/v1 EgressPolicy client. Required.
	// EgressPolicy is stored by ate-api-server (gRPC, PostgreSQL), not as a Kubernetes
	// object, so it cannot be implemented with client-go alone.
	EgressClient EgressPolicyClient

	// CredentialContributions is the registry shared with the credential backend.
	CredentialContributions *ContributionRegistry

	// ProbeNamespace hosts the transient CNI negative-probe pods and NetworkPolicy. Required.
	ProbeNamespace string
	// ProbeImage must provide /bin/sh and nc (e.g. a digest-pinned busybox). Required.
	ProbeImage string
	// ProbeTimeout bounds each probe pod (default 90s).
	ProbeTimeout time.Duration

	// NodeInspector verifies node sysctls / dual-stack for the ClusterProbe.
	NodeInspector bootstrap.NodeSysctlInspector

	// Base carries any remaining Config settings. Explicit APIServerCIDRs/ClusterCIDRs
	// are unioned with discovered values (never replace them).
	Base Config
}

func liveErr(msg string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeBackendUnavailable,
		msg,
		"supply initialized live clients",
		backend.ErrBackendUnavailable,
	)
}

// NewLiveConfig returns a Config wired to real clients: ClientSetNetworkPolicyApplier,
// a bootstrap.KubeClusterProbe backed by an active PodCNIProbe, and APIServerCIDRs /
// ClusterCIDRs from DiscoverClusterNetwork. Fails closed on any nil/typed-nil client
// or incomplete discovery.
func NewLiveConfig(ctx context.Context, opts LiveOptions) (Config, error) {
	if opts.Clientset == nil || isNilInterface(opts.Clientset) {
		return Config{}, liveErr("live network config requires a non-nil kubernetes clientset")
	}
	if opts.Dynamic == nil || isNilInterface(opts.Dynamic) {
		return Config{}, liveErr("live network config requires a non-nil dynamic client")
	}
	if opts.EgressClient == nil || isNilInterface(opts.EgressClient) {
		return Config{}, liveErr("live network config requires a live ateapi/v1 EgressPolicyClient")
	}
	if opts.CredentialContributions == nil {
		return Config{}, liveErr("live network config requires a CredentialContributions registry (single EgressPolicy writer)")
	}
	probe, err := NewPodCNIProbe(opts.Clientset, opts.ProbeNamespace, opts.ProbeImage, opts.ProbeTimeout)
	if err != nil {
		return Config{}, err
	}
	applier, err := NewClientSetNetworkPolicyApplier(opts.Clientset)
	if err != nil {
		return Config{}, err
	}
	disc, err := DiscoverClusterNetworkWithOptions(ctx, opts.Clientset, DiscoveryOptions{ExplicitClusterCIDRs: opts.Base.ClusterCIDRs})
	if err != nil {
		return Config{}, err
	}

	cfg := opts.Base
	if cfg.UnsafeAllowInMemoryClients || cfg.UnsafeSkipDNSLookupFamilyProbe || cfg.UnsafeSkipCredentialContributions {
		return Config{}, liveErr("live network config must not set Unsafe* test options")
	}
	subNS := cfg.SubstrateNamespace
	if strings.TrimSpace(subNS) == "" {
		subNS = SubstrateNamespace
	}
	cfg.EgressClient = opts.EgressClient
	cfg.CNIApplier = applier
	cfg.CNIProbe = probe
	cfg.ClusterProbe = bootstrap.NewKubeClusterProbe(opts.Clientset, opts.Dynamic, bootstrap.KubeProbeOptions{
		SubstrateNamespace: subNS,
		NodeInspector:      opts.NodeInspector,
		CNIProbe:           probe,
	})
	cfg.CredentialContributions = opts.CredentialContributions
	cfg.APIServerCIDRs = unionStrings(cfg.APIServerCIDRs, disc.APIServerCIDRs)
	cfg.ClusterCIDRs = unionStrings(cfg.ClusterCIDRs, disc.ClusterCIDRs)
	return cfg, nil
}

func unionStrings(a, b []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		s = strings.TrimSpace(s)
		if _, ok := seen[s]; ok || s == "" {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// PodCNIProbe is a live bootstrap.CNIEnforcerProbe. It proves enforcement actively:
//  1. a control pod (no policy) must reach the target (kubernetes Service ClusterIP:443);
//     if it cannot, the probe is inconclusive and fails closed;
//  2. a default-deny egress NetworkPolicy is applied to a second pod label;
//  3. the probe pod, selected by that policy, must FAIL to reach the same target.
//
// All objects are labeled, deleted on return, and confined to Namespace.
type PodCNIProbe struct {
	client    kubernetes.Interface
	namespace string
	image     string
	timeout   time.Duration
	poll      time.Duration
}

var _ bootstrap.CNIEnforcerProbe = (*PodCNIProbe)(nil)

// digestPinnedImage matches "<repo>@sha256:<64 lowercase hex>".
var digestPinnedImage = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[a-f0-9]{64}$`)

// NewPodCNIProbe validates inputs and constructs a PodCNIProbe. ProbeImage must be
// digest-pinned so the probe binary (and its nc exit-code contract) is fixed.
func NewPodCNIProbe(cs kubernetes.Interface, namespace, image string, timeout time.Duration) (*PodCNIProbe, error) {
	if cs == nil || isNilInterface(cs) {
		return nil, liveErr("CNI probe requires a non-nil kubernetes clientset")
	}
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(image) == "" {
		return nil, liveErr("CNI probe requires ProbeNamespace and ProbeImage")
	}
	if !digestPinnedImage.MatchString(strings.TrimSpace(image)) {
		return nil, liveErr("CNI probe image must be digest-pinned (<repo>@sha256:<64 hex>)")
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	return &PodCNIProbe{client: cs, namespace: namespace, image: strings.TrimSpace(image), timeout: timeout, poll: time.Second}, nil
}

const cniProbeLabel = "kubeclaw.dev/cni-probe"

// probeOutcome is the classified result of one probe pod.
type probeOutcome int

const (
	probeInconclusive probeOutcome = iota
	probeReached                   // terminated reason Completed, exit 0
	probeBlocked                   // terminated reason Error, exit 1 (nc connect failure)
)

func probeInconclusiveErr(msg string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeBackendUnavailable,
		"CNI enforcement probe inconclusive: "+msg,
		"check the probe namespace, image and node scheduling, then retry",
		backend.ErrBackendUnavailable,
	)
}

// ProbeDefaultDenyEgress runs the active negative probe. Only a control pod that
// exits 0 (reason Completed) followed by a deny pod whose container terminates
// with reason Error and exit code 1 counts as enforcement. Every other outcome,
// and any cleanup failure, is returned as an error (fail closed).
func (p *PodCNIProbe) ProbeDefaultDenyEgress(ctx context.Context) (res bootstrap.CNIProbeResult, retErr error) {
	res = bootstrap.CNIProbeResult{NetworkPolicyAPIPresent: true, CNIName: "unknown"}
	svc, err := p.client.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return res, fmt.Errorf("resolve probe target: %w", err)
	}
	if svc.Spec.ClusterIP == "" || len(svc.Spec.Ports) == 0 {
		return res, fmt.Errorf("default/kubernetes Service has no ClusterIP/port")
	}
	// The target must be an IP literal: nc then does no DNS, so exit 1 from the
	// deny pod cannot be a resolver failure, and the control pod runs the same
	// command against the same literal.
	if _, err := netip.ParseAddr(svc.Spec.ClusterIP); err != nil {
		return res, fmt.Errorf("default/kubernetes ClusterIP %q is not an IP literal", svc.Spec.ClusterIP)
	}
	target := net.JoinHostPort(svc.Spec.ClusterIP, strconv.Itoa(int(svc.Spec.Ports[0].Port)))

	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return res, err
	}
	id := hex.EncodeToString(buf)
	ctlName, denyName, npName := "kc-cni-ctl-"+id, "kc-cni-deny-"+id, "kc-cni-deny-"+id

	defer func() {
		if cerr := p.cleanup(ctx, ctlName, denyName, npName); cerr != nil {
			res.ActiveProbeExecuted = false
			res.DefaultDenyBlockedEgress = false
			retErr = errors.Join(retErr, cerr)
		}
	}()

	outcome, detail, err := p.runPod(ctx, ctlName, map[string]string{cniProbeLabel: "ctl-" + id}, target)
	if err != nil {
		return res, fmt.Errorf("control pod: %w", err)
	}
	if outcome != probeReached {
		res.Details = "control pod could not reach " + target + " without a policy (" + detail + ")"
		return res, probeInconclusiveErr(res.Details)
	}

	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: npName, Namespace: p.namespace, Labels: map[string]string{cniProbeLabel: id}},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{cniProbeLabel: "deny-" + id}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	if _, err := p.client.NetworkingV1().NetworkPolicies(p.namespace).Create(ctx, np, metav1.CreateOptions{}); err != nil {
		return res, fmt.Errorf("create probe NetworkPolicy: %w", err)
	}
	outcome, detail, err = p.runPod(ctx, denyName, map[string]string{cniProbeLabel: "deny-" + id}, target)
	if err != nil {
		return res, fmt.Errorf("deny pod: %w", err)
	}
	switch outcome {
	case probeBlocked:
		res.ActiveProbeExecuted = true
		res.DefaultDenyBlockedEgress = true
		return res, nil
	case probeReached:
		res.ActiveProbeExecuted = true
		res.DefaultDenyBlockedEgress = false
		res.Details = "pod under default-deny egress NetworkPolicy reached " + target
		return res, nil
	default:
		res.Details = "deny pod outcome not attributable to the NetworkPolicy (" + detail + ")"
		return res, probeInconclusiveErr(res.Details)
	}
}

// cleanup deletes every probe object and reports any failure other than NotFound.
func (p *PodCNIProbe) cleanup(ctx context.Context, ctlName, denyName, npName string) error {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	grace := int64(0)
	var errs []error
	for _, n := range []string{ctlName, denyName} {
		if err := p.client.CoreV1().Pods(p.namespace).Delete(c, n, metav1.DeleteOptions{GracePeriodSeconds: &grace}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("delete probe pod %s/%s: %w", p.namespace, n, err))
		}
	}
	if err := p.client.NetworkingV1().NetworkPolicies(p.namespace).Delete(c, npName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		errs = append(errs, fmt.Errorf("delete probe NetworkPolicy %s/%s: %w", p.namespace, npName, err))
	}
	if len(errs) > 0 {
		return probeInconclusiveErr(errors.Join(errs...).Error())
	}
	return nil
}

// classifyProbePod maps a terminated pod to an outcome. Reached requires reason
// Completed and exit 0; blocked requires reason Error and exit 1 (nc connect
// failure). Anything else (OOMKilled, image errors, signals, exit 2+, missing
// status) is inconclusive.
func classifyProbePod(pod *corev1.Pod) (probeOutcome, string, bool) {
	switch pod.Status.Phase {
	case corev1.PodSucceeded, corev1.PodFailed:
	default:
		for _, cs := range pod.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil && (w.Reason == "ErrImagePull" || w.Reason == "ImagePullBackOff" || w.Reason == "InvalidImageName" || w.Reason == "CreateContainerConfigError") {
				return probeInconclusive, "waiting: " + w.Reason, true
			}
		}
		return probeInconclusive, "", false
	}
	var term *corev1.ContainerStateTerminated
	for i := range pod.Status.ContainerStatuses {
		if pod.Status.ContainerStatuses[i].Name == "probe" {
			term = pod.Status.ContainerStatuses[i].State.Terminated
		}
	}
	if term == nil {
		return probeInconclusive, "phase " + string(pod.Status.Phase) + " without a terminated probe container", true
	}
	switch {
	case term.Reason == "Completed" && term.ExitCode == 0:
		return probeReached, "exit 0", true
	case term.Reason == "Error" && term.ExitCode == 1:
		return probeBlocked, "exit 1", true
	default:
		return probeInconclusive, fmt.Sprintf("terminated reason %q exit %d", term.Reason, term.ExitCode), true
	}
}

// runPod runs a one-shot nc probe and classifies its termination.
func (p *PodCNIProbe) runPod(ctx context.Context, name string, labels map[string]string, target string) (probeOutcome, string, error) {
	host, port, _ := net.SplitHostPort(target)
	f, t := false, true
	uid := int64(65534)
	res := corev1.ResourceList{
		corev1.ResourceCPU:              resource.MustParse("100m"),
		corev1.ResourceMemory:           resource.MustParse("32Mi"),
		corev1.ResourceEphemeralStorage: resource.MustParse("16Mi"),
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: p.namespace, Labels: labels},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyNever,
			AutomountServiceAccountToken: &f,
			EnableServiceLinks:           &f,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   &t,
				RunAsUser:      &uid,
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:            "probe",
				Image:           p.image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"/bin/sh", "-c", "sleep 5; nc -z -w 5 \"$0\" \"$1\"", host, port},
				Resources:       corev1.ResourceRequirements{Requests: res, Limits: res},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: &f,
					ReadOnlyRootFilesystem:   &t,
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	if _, err := p.client.CoreV1().Pods(p.namespace).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		return probeInconclusive, "", err
	}
	deadline := time.Now().Add(p.timeout)
	for {
		got, err := p.client.CoreV1().Pods(p.namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			return probeInconclusive, "", err
		}
		if err == nil {
			if outcome, detail, done := classifyProbePod(got); done {
				return outcome, detail, nil
			}
		}
		if time.Now().After(deadline) {
			return probeInconclusive, "", fmt.Errorf("probe pod %s did not terminate within %s", name, p.timeout)
		}
		select {
		case <-ctx.Done():
			return probeInconclusive, "", ctx.Err()
		case <-time.After(p.poll):
		}
	}
}
