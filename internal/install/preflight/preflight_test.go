package preflight

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

type fixture struct {
	client *fake.Clientset
	disc   *fakediscovery.FakeDiscovery
}

func newHealthyFixture() *fixture {
	objs := []runtime.Object{
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
			Status: corev1.NodeStatus{
				NodeInfo: corev1.NodeSystemInfo{
					Architecture:    "arm64",
					OperatingSystem: "linux",
				},
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				},
			},
		},
		&appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "kindnet", Namespace: "kube-system"},
		},
		&nodev1.RuntimeClass{
			ObjectMeta: metav1.ObjectMeta{Name: "gvisor"},
			Handler:    "runsc",
		},
		&storagev1.StorageClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "standard",
				Annotations: map[string]string{defaultStorageClassAnnotation: "true"},
			},
		},
	}

	client := fake.NewSimpleClientset(objs...)
	client.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		review.Status.Allowed = true
		return true, review, nil
	})

	disc := client.Discovery().(*fakediscovery.FakeDiscovery)
	disc.FakedServerVersion = &version.Info{Major: "1", Minor: "37", GitVersion: "v1.37.0"}
	disc.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "certificates.k8s.io/v1beta1",
			APIResources: []metav1.APIResource{
				{Kind: "PodCertificateRequest", Name: "podcertificaterequests"},
				{Kind: "ClusterTrustBundle", Name: "clustertrustbundles"},
			},
		},
		{
			GroupVersion: "networking.k8s.io/v1",
			APIResources: []metav1.APIResource{
				{Kind: "NetworkPolicy", Name: "networkpolicies"},
			},
		},
	}
	return &fixture{client: client, disc: disc}
}

func TestHealthyClusterPassesAndIsReadOnly(t *testing.T) {
	fx := newHealthyFixture()
	probe := NewKubeProbe(fx.client, fx.disc)
	checker := NewChecker(probe, Options{
		Now: func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) },
	})

	rep, err := checker.Run(context.Background())
	if err != nil {
		t.Fatalf("expected healthy cluster to pass, got error: %v\n%s", err, rep.Summary())
	}
	if !rep.Ready {
		t.Fatalf("expected Ready=true, got false\n%s", rep.Summary())
	}
	if len(rep.Blocking) != 0 || len(rep.Remediable) != 0 {
		t.Fatalf("expected 0 blocking and 0 remediable, got blocking=%d remediable=%d", len(rep.Blocking), len(rep.Remediable))
	}
	if rep.Cluster.CNI != "kindnetd" || rep.Cluster.DefaultStorageClass != "standard" {
		t.Fatalf("unexpected cluster info: %+v", rep.Cluster)
	}

	// Assert strictly read-only: only get/list verbs, plus create on selfsubjectaccessreviews.
	for _, a := range fx.client.Actions() {
		verb := a.GetVerb()
		res := a.GetResource().Resource
		if verb == "get" || verb == "list" {
			continue
		}
		if verb == "create" && res == "selfsubjectaccessreviews" {
			continue
		}
		t.Fatalf("preflight performed mutating action: verb=%s resource=%s", verb, res)
	}
}

func TestMissingIsolationIsBlocking(t *testing.T) {
	fx := newHealthyFixture()
	if err := fx.client.NodeV1().RuntimeClasses().Delete(context.Background(), "gvisor", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete runtimeclass: %v", err)
	}

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked, got %v", err)
	}
	if rep.Ready {
		t.Fatalf("expected Ready=false")
	}
	assertHasBlocking(t, rep, "gvisor-isolation")
}

func TestNonEnforcingCNIIsBlocking(t *testing.T) {
	fx := newHealthyFixture()
	_ = fx.client.AppsV1().DaemonSets("kube-system").Delete(context.Background(), "kindnet", metav1.DeleteOptions{})
	_, _ = fx.client.AppsV1().DaemonSets("kube-system").Create(context.Background(), &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-flannel-ds", Namespace: "kube-system"},
	}, metav1.CreateOptions{})

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked, got %v", err)
	}
	if rep.Ready {
		t.Fatalf("expected Ready=false")
	}
	assertHasBlocking(t, rep, "cni-network-policy")
}

func TestMissingNetworkPolicyAPIIsBlocking(t *testing.T) {
	fx := newHealthyFixture()
	fx.disc.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "certificates.k8s.io/v1beta1",
			APIResources: []metav1.APIResource{
				{Kind: "PodCertificateRequest", Name: "podcertificaterequests"},
				{Kind: "ClusterTrustBundle", Name: "clustertrustbundles"},
			},
		},
	}

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked, got %v", err)
	}
	assertHasBlocking(t, rep, "cni-network-policy")
}

func TestMissingCertificateAPIsIsBlocking(t *testing.T) {
	fx := newHealthyFixture()
	fx.disc.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "networking.k8s.io/v1",
			APIResources: []metav1.APIResource{{Kind: "NetworkPolicy", Name: "networkpolicies"}},
		},
	}

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked, got %v", err)
	}
	assertHasBlocking(t, rep, "certificates-v1beta1")
}

func TestUnsupportedArchAndOldVersionAreBlocking(t *testing.T) {
	fx := newHealthyFixture()
	fx.disc.FakedServerVersion = &version.Info{Major: "1", Minor: "30", GitVersion: "v1.30.2"}
	node, _ := fx.client.CoreV1().Nodes().Get(context.Background(), "worker-1", metav1.GetOptions{})
	node.Status.NodeInfo.Architecture = "s390x"
	_, _ = fx.client.CoreV1().Nodes().UpdateStatus(context.Background(), node, metav1.UpdateOptions{})

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked, got %v", err)
	}
	assertHasBlocking(t, rep, "kubernetes-version")
	assertHasBlocking(t, rep, "node-architecture")
}

func TestRemediableStorageAndPrivilegesDoNotBlock(t *testing.T) {
	fx := newHealthyFixture()
	_ = fx.client.StorageV1().StorageClasses().Delete(context.Background(), "standard", metav1.DeleteOptions{})
	fx.client.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		review.Status.Allowed = false
		return true, review, nil
	})

	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{})
	rep, err := checker.Run(context.Background())
	if err != nil {
		t.Fatalf("expected remediable-only cluster not to hard-block, got %v", err)
	}
	if !rep.Ready {
		t.Fatalf("expected Ready=true when only remediable findings exist")
	}
	if len(rep.Remediable) != 2 {
		t.Fatalf("expected 2 remediable findings, got %d: %s", len(rep.Remediable), rep.Summary())
	}
	if !strings.Contains(rep.Summary(), "REMEDIABLE") {
		t.Fatalf("expected summary to mention REMEDIABLE: %s", rep.Summary())
	}
}

func TestRequiredGatewayAPIBlocksWhenMissing(t *testing.T) {
	fx := newHealthyFixture()
	checker := NewChecker(NewKubeProbe(fx.client, fx.disc), Options{RequireGatewayAPI: true})
	rep, err := checker.Run(context.Background())
	if !errors.Is(err, ErrPreflightBlocked) {
		t.Fatalf("expected ErrPreflightBlocked when Gateway API required and missing, got %v", err)
	}
	assertHasBlocking(t, rep, "gateway-api")
}

func assertHasBlocking(t *testing.T, rep Report, name string) {
	t.Helper()
	for _, b := range rep.Blocking {
		if b.Name == name {
			return
		}
	}
	t.Fatalf("expected blocking check %q, got %+v", name, rep.Blocking)
}
