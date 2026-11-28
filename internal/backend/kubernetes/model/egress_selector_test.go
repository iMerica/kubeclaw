package model_test

import (
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// peerAdmits mirrors NetworkPolicy peer semantics: namespaceSelector AND podSelector.
func peerAdmits(t *testing.T, peer networkingv1.NetworkPolicyPeer, ns string, podLabels map[string]string) bool {
	t.Helper()
	nsSel, err := metav1.LabelSelectorAsSelector(peer.NamespaceSelector)
	if err != nil {
		t.Fatal(err)
	}
	podSel, err := metav1.LabelSelectorAsSelector(peer.PodSelector)
	if err != nil {
		t.Fatal(err)
	}
	nsLabels := labels.Set{"kubernetes.io/metadata.name": ns}
	return nsSel.Matches(nsLabels) && podSel.Matches(labels.Set(podLabels))
}

func ingressAdmits(t *testing.T, np *networkingv1.NetworkPolicy, ns string, podLabels map[string]string) bool {
	for _, r := range np.Spec.Ingress {
		for _, p := range r.From {
			if peerAdmits(t, p, ns, podLabels) {
				return true
			}
		}
	}
	return false
}

// TestAtenetEgressSelectorMatchesLiveUpstreamLabels uses the labels observed on
// kind-substrate: `app=atenet-egress,pod-template-hash=...` in ate-system.
func TestAtenetEgressSelectorMatchesLiveUpstreamLabels(t *testing.T) {
	cfg, raw, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := k8smodel.BuildManifests(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), cfg, raw, k8smodel.ManifestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	np := b.NetworkPolicy
	live := map[string]string{"app": "atenet-egress", "pod-template-hash": "5bfc69d94b"}

	if !ingressAdmits(t, np, "ate-system", live) {
		t.Fatal("live atenet-egress pod in ate-system must be admitted")
	}
	neg := []struct {
		name string
		ns   string
		lbl  map[string]string
	}{
		{"same label other namespace", "attacker", live},
		{"same label agent namespace", "agents", live},
		{"same label kube-system", "kube-system", live},
		{"other app in ate-system", "ate-system", map[string]string{"app": "atenet-router"}},
		{"stale k8s name label only", "ate-system", map[string]string{"app.kubernetes.io/name": "atenet-egress"}},
		{"no labels in ate-system", "ate-system", map[string]string{}},
	}
	for _, c := range neg {
		t.Run(c.name, func(t *testing.T) {
			if ingressAdmits(t, np, c.ns, c.lbl) {
				t.Fatalf("pod %v in %q must not be admitted", c.lbl, c.ns)
			}
		})
	}
	// Selector is exactly one label; never widened.
	for _, r := range np.Spec.Ingress {
		for _, p := range r.From {
			if len(p.PodSelector.MatchLabels) != 1 || len(p.PodSelector.MatchExpressions) != 0 ||
				len(p.NamespaceSelector.MatchLabels) != 1 || len(p.NamespaceSelector.MatchExpressions) != 0 {
				t.Fatalf("selector widened: %+v", p)
			}
		}
	}
}
