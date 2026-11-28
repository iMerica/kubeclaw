package credential

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const liveCanary = "kc-canary-live-client-77aa99"

func liveSecret(ns, name, key, val string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Data: map[string][]byte{key: []byte(val)}}
}

func policyCM(rv, data string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: DefaultSubstrateNamespace, Name: NamespacePolicyConfigMapName, ResourceVersion: rv},
		Data:       map[string]string{NamespacePolicyConfigMapKey: data},
	}
}

func newLiveFake(t *testing.T, objs ...runtime.Object) (*LiveClient, *fake.Clientset) {
	t.Helper()
	cs := fake.NewSimpleClientset(objs...)
	lc, err := NewLiveClient(LiveClientConfig{Kube: cs, TenantSecretNamespaces: []string{"tenant-a", "tenant-b"}})
	if err != nil {
		t.Fatalf("NewLiveClient: %v", err)
	}
	return lc, cs
}

func assertNoCanary(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), liveCanary) {
		t.Fatalf("error leaks secret or server message: %v", err)
	}
}

func TestW4P07Rev8_NewLiveClientFailsClosed(t *testing.T) {
	var typedNil *fake.Clientset
	var typedNilIface kubernetes.Interface = typedNil
	cases := map[string]LiveClientConfig{
		"nil_kube":       {TenantSecretNamespaces: []string{"tenant-a"}},
		"typed_nil_kube": {Kube: typedNilIface, TenantSecretNamespaces: []string{"tenant-a"}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewLiveClient(cfg); !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("want ErrBackendUnavailable, got %v", err)
			}
		})
	}
	cs := fake.NewSimpleClientset()
	for _, bad := range [][]string{nil, {}, {"default"}, {"ate-system"}, {DefaultGatewayNamespace}, {"kubeclaw-system"}, {"kube-system"}, {"Bad_NS"}, {"*"}} {
		t.Run("tenants_"+strings.Join(bad, ","), func(t *testing.T) {
			if _, err := NewLiveClient(LiveClientConfig{Kube: cs, TenantSecretNamespaces: bad}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("want ErrValidation for tenants %v, got %v", bad, err)
			}
		})
	}
}

func TestW4P07Rev8_VerifySecretKey(t *testing.T) {
	ctx := context.Background()
	lc, cs := newLiveFake(t,
		liveSecret("tenant-a", "gh", "token", liveCanary),
		liveSecret("tenant-a", "empty", "token", ""),
		liveSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", liveCanary),
		liveSecret("kube-system", "other", "token", liveCanary))

	if err := lc.VerifySecretKey(ctx, "tenant-a", "gh", "token"); err != nil {
		t.Fatalf("present key: %v", err)
	}
	if err := lc.VerifySecretKey(ctx, DefaultGatewayNamespace, "anthropic-api-key", "api-key"); err != nil {
		t.Fatalf("gateway key: %v", err)
	}
	err := lc.VerifySecretKey(ctx, "tenant-a", "missing", "token")
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("missing secret: %v", err)
	}
	err = lc.VerifySecretKey(ctx, "tenant-a", "gh", "nope")
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	err = lc.VerifySecretKey(ctx, "tenant-a", "empty", "token")
	if !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("empty key: %v", err)
	}

	before := len(cs.Actions())
	for _, ns := range []string{"kube-system", "default", "ate-system", "tenant-z"} {
		err = lc.VerifySecretKey(ctx, ns, "other", "token")
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("namespace %q outside allowlist must be refused, got %v", ns, err)
		}
	}
	if len(cs.Actions()) != before {
		t.Fatal("refused namespaces must make zero API calls")
	}

	cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "gh", errors.New(liveCanary))
	})
	err = lc.VerifySecretKey(ctx, "tenant-a", "gh", "token")
	if !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("forbidden must fail closed, got %v", err)
	}
	assertNoCanary(t, err)
}

func TestW4P07Rev8_EgressPolicyMethodsRefusedSingleWriter(t *testing.T) {
	ctx := context.Background()
	lc, cs := newLiveFake(t)
	if err := lc.UpsertEgressPolicy(ctx, "a", "b", EgressPolicy{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("Upsert: %v", err)
	}
	if _, err := lc.GetEgressPolicy(ctx, "a", "b"); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("Get: %v", err)
	}
	if err := lc.DeleteEgressPolicy(ctx, "a", "b"); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("Delete: %v", err)
	}
	if len(cs.Actions()) != 0 {
		t.Fatal("EgressPolicy methods must make zero API calls")
	}
	if _, err := New(Config{Client: lc, UnsafeDirectEgressPolicyWrites: true}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("UnsafeDirectEgressPolicyWrites with live client must be refused, got %v", err)
	}
	var typedNil *LiveClient
	if _, err := New(Config{Client: typedNil, EgressContributions: network.NewContributionRegistry()}); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("typed-nil LiveClient must be refused, got %v", err)
	}
}

func TestW4P07Rev8_NamespacePolicyReadWrite(t *testing.T) {
	ctx := context.Background()

	t.Run("missing_is_not_found_then_create", func(t *testing.T) {
		lc, cs := newLiveFake(t)
		if _, err := lc.GetNamespacePolicy(ctx); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		doc := UpsertNamespacePolicyGrant(NamespacePolicyDocument{}, "kc-a", []string{"tenant-a"})
		cm, err := BuildNamespacePolicyConfigMap("", doc, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := lc.PutNamespacePolicy(ctx, cm, doc); err != nil {
			t.Fatalf("Put: %v", err)
		}
		live, _ := cs.CoreV1().ConfigMaps(DefaultSubstrateNamespace).Get(ctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
		if !strings.Contains(live.Data[NamespacePolicyConfigMapKey], "tenant-a") {
			t.Fatalf("policy not written: %+v", live.Data)
		}
	})

	t.Run("empty_data_is_default_deny", func(t *testing.T) {
		lc, _ := newLiveFake(t, policyCM("1", ""))
		doc, err := lc.GetNamespacePolicy(ctx)
		if err != nil || len(doc.Policies) != 0 {
			t.Fatalf("got (%+v, %v)", doc, err)
		}
	})

	t.Run("unknown_fields_fail_closed", func(t *testing.T) {
		for _, raw := range []string{
			"policies:\n- atespace: kc-a\n  allowedNamespaces: [tenant-a]\n  allowedSecrets: ['*']\n",
			"policies: []\nextra: true\n",
			"policies: {",
		} {
			lc, _ := newLiveFake(t, policyCM("1", raw))
			if _, err := lc.GetNamespacePolicy(ctx); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("%q must fail closed, got %v", raw, err)
			}
		}
	})

	t.Run("concurrent_change_conflicts", func(t *testing.T) {
		lc, cs := newLiveFake(t, policyCM("1", "policies: []\n"))
		doc, err := lc.GetNamespacePolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		other := policyCM("2", "policies:\n- atespace: kc-other\n  allowedNamespaces: [tenant-b]\n")
		if _, err := cs.CoreV1().ConfigMaps(DefaultSubstrateNamespace).Update(ctx, other, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		next := UpsertNamespacePolicyGrant(doc, "kc-a", []string{"tenant-a"})
		cm, _ := BuildNamespacePolicyConfigMap("", next, nil)
		if err := lc.PutNamespacePolicy(ctx, cm, next); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("stale write must conflict, got %v", err)
		}
		live, _ := cs.CoreV1().ConfigMaps(DefaultSubstrateNamespace).Get(ctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
		if !strings.Contains(live.Data[NamespacePolicyConfigMapKey], "kc-other") {
			t.Fatal("concurrent writer's grant was overwritten")
		}
	})

	t.Run("write_without_read_refused", func(t *testing.T) {
		lc, _ := newLiveFake(t, policyCM("1", "policies: []\n"))
		doc := NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}
		cm, _ := BuildNamespacePolicyConfigMap("", doc, nil)
		if err := lc.PutNamespacePolicy(ctx, cm, doc); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("want ErrConflict, got %v", err)
		}
	})

	t.Run("wrong_target_or_mismatched_data_refused", func(t *testing.T) {
		lc, cs := newLiveFake(t, policyCM("1", "policies: []\n"))
		doc, _ := lc.GetNamespacePolicy(ctx)
		cm, _ := BuildNamespacePolicyConfigMap("", doc, nil)
		wrongName := cm.DeepCopy()
		wrongName.Name = "kube-root-ca.crt"
		wrongNS := cm.DeepCopy()
		wrongNS.Namespace = "kube-system"
		tampered := cm.DeepCopy()
		tampered.Data[NamespacePolicyConfigMapKey] = "policies:\n- atespace: kc-a\n  allowedNamespaces: [kube-system]\n"
		extraKey := cm.DeepCopy()
		extraKey.Data["other"] = "x"
		before := len(cs.Actions())
		for name, bad := range map[string]*corev1.ConfigMap{"nil": nil, "name": wrongName, "ns": wrongNS, "tampered": tampered, "extra": extraKey} {
			if err := lc.PutNamespacePolicy(ctx, bad, doc); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("%s: want ErrPolicyViolation, got %v", name, err)
			}
		}
		if len(cs.Actions()) != before {
			t.Fatal("refused writes must make zero API calls")
		}
	})
}

func rev8RBAC(t *testing.T, ref backend.WorkloadRef, ns string) CredentialRBACBundle {
	t.Helper()
	b, err := BuildCredentialProviderRBAC(RBACOptions{
		Atespace:        AtespaceNameForRef(ref),
		SecretNamespace: ns,
		SecretNames:     []string{"gh"},
	})
	if err != nil {
		t.Fatalf("BuildCredentialProviderRBAC: %v", err)
	}
	return b
}

func TestW4P07Rev8_RBACLifecycleAndRefusals(t *testing.T) {
	ctx := context.Background()
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "agent"}
	key := CanonicalWorkloadKey(ref)

	t.Run("upsert_get_move_delete", func(t *testing.T) {
		lc, cs := newLiveFake(t)
		if _, err := lc.GetRBAC(ctx, key); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		if err := lc.UpsertRBAC(ctx, key, rev8RBAC(t, ref, "tenant-a")); err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		got, err := lc.GetRBAC(ctx, key)
		if err != nil || len(got.Roles) != 1 || got.Roles[0].Namespace != "tenant-a" {
			t.Fatalf("Get: (%+v, %v)", got, err)
		}
		if err := lc.UpsertRBAC(ctx, key, rev8RBAC(t, ref, "tenant-b")); err != nil {
			t.Fatalf("Upsert move: %v", err)
		}
		if l, _ := cs.RbacV1().Roles("tenant-a").List(ctx, metav1.ListOptions{}); len(l.Items) != 0 {
			t.Fatal("stale Role left in previous namespace")
		}
		if err := lc.DeleteRBAC(ctx, key); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := lc.DeleteRBAC(ctx, key); err != nil {
			t.Fatalf("Delete idempotent: %v", err)
		}
		if _, err := lc.GetRBAC(ctx, key); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("after delete: %v", err)
		}
	})

	t.Run("unmanaged_role_never_overwritten_or_deleted", func(t *testing.T) {
		name := rbacNameForAtespace(AtespaceNameForRef(ref))
		foreign := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: name},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}}}
		lc, cs := newLiveFake(t, foreign)
		if err := lc.UpsertRBAC(ctx, key, rev8RBAC(t, ref, "tenant-a")); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("want ErrConflict, got %v", err)
		}
		if err := lc.DeleteRBAC(ctx, key); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.RbacV1().Roles("tenant-a").Get(ctx, name, metav1.GetOptions{}); err != nil {
			t.Fatal("unmanaged Role was deleted")
		}
	})

	t.Run("unsafe_bundles_refused_without_api_calls", func(t *testing.T) {
		lc, cs := newLiveFake(t)
		mut := func(f func(*CredentialRBACBundle)) CredentialRBACBundle {
			b := rev8RBAC(t, ref, "tenant-a").Clone()
			f(&b)
			return b
		}
		cases := map[string]CredentialRBACBundle{
			"wildcard_names": mut(func(b *CredentialRBACBundle) { b.Roles[0].Rules[0].ResourceNames = []string{"*"} }),
			"list_verb":      mut(func(b *CredentialRBACBundle) { b.Roles[0].Rules[0].Verbs = []string{"get", "list"} }),
			"no_names":       mut(func(b *CredentialRBACBundle) { b.Roles[0].Rules[0].ResourceNames = nil }),
			"other_subject": mut(func(b *CredentialRBACBundle) {
				b.RoleBindings[0].Subjects[0].Name = "default"
			}),
			"forbidden_ns": mut(func(b *CredentialRBACBundle) {
				b.Roles[0].Namespace, b.RoleBindings[0].Namespace = "kube-system", "kube-system"
			}),
			"wrong_name":     mut(func(b *CredentialRBACBundle) { b.Roles[0].Name = "cluster-admin" }),
			"unmanaged":      mut(func(b *CredentialRBACBundle) { delete(b.Roles[0].Labels, LabelCredentialProviderManaged) }),
			"two_roles":      mut(func(b *CredentialRBACBundle) { b.Roles = append(b.Roles, b.Roles[0].DeepCopy()) }),
			"clusterroleref": mut(func(b *CredentialRBACBundle) { b.RoleBindings[0].RoleRef.Kind = "ClusterRole" }),
		}
		for name, bad := range cases {
			if err := lc.UpsertRBAC(ctx, key, bad); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("%s: want ErrPolicyViolation, got %v", name, err)
			}
		}
		if err := lc.UpsertRBAC(ctx, "no-separator", rev8RBAC(t, ref, "tenant-a")); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("malformed key: %v", err)
		}
		if len(cs.Actions()) != 0 {
			t.Fatalf("refused bundles made %d API calls", len(cs.Actions()))
		}
	})
}

// End to end: Backend over LiveClient (fake clientset) with the shared registry. The
// credential backend writes zero EgressPolicies; network stays the single writer.
func TestW4P07Rev8_BackendOverLiveClientSingleWriter(t *testing.T) {
	ctx := context.Background()
	lc, cs := newLiveFake(t,
		liveSecret("tenant-a", "github-token", "token", liveCanary),
		liveSecret("tenant-a", "slack-webhook", "bot-token", liveCanary),
		liveSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", liveCanary),
		policyCM("1", "policies: []\n"))
	reg := network.NewContributionRegistry()
	egress := network.NewFakeEgressPolicyClient()
	if _, err := network.New(network.Config{
		EgressClient:                   egress,
		CNIApplier:                     network.NewMemoryNetworkPolicyApplier(),
		CNIProbe:                       swCNIProbe{},
		UnsafeSkipDNSLookupFamilyProbe: true,
		CredentialContributions:        reg,
		DefaultPropagationTimeout:      -1,
	}); err != nil {
		t.Fatalf("network.New: %v", err)
	}
	b, err := New(Config{Client: lc, EgressContributions: reg})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	in := buildTestK8sIntent("tenant-a", "agent")
	st, err := b.BindCredentials(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BindCredentials: %v", err)
	}
	if !st.Mediated {
		t.Fatalf("status: %+v", st)
	}
	ref := backend.WorkloadRefFromIntent(in)
	contrib, ok := reg.Get(ref)
	if !ok || len(contrib.Headers) == 0 {
		t.Fatal("contribution not published")
	}
	cm, _ := cs.CoreV1().ConfigMaps(DefaultSubstrateNamespace).Get(ctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
	if !strings.Contains(cm.Data[NamespacePolicyConfigMapKey], "tenant-a") {
		t.Fatalf("namespace grant missing: %q", cm.Data[NamespacePolicyConfigMapKey])
	}
	if _, err := lc.GetRBAC(ctx, CanonicalWorkloadKey(ref)); err != nil {
		t.Fatalf("RBAC missing: %v", err)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() != "get" && a.GetResource().Resource == "secrets" {
			t.Fatalf("credential bind wrote a Secret: %v", a)
		}
		if strings.Contains(a.GetResource().Resource, "egress") {
			t.Fatalf("credential bind touched EgressPolicy: %v", a)
		}
	}
	if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	if _, ok := reg.Get(ref); ok {
		t.Fatal("contribution not withdrawn")
	}
	if _, err := lc.GetRBAC(ctx, CanonicalWorkloadKey(ref)); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("RBAC not removed: %v", err)
	}
	cm, _ = cs.CoreV1().ConfigMaps(DefaultSubstrateNamespace).Get(ctx, NamespacePolicyConfigMapName, metav1.GetOptions{})
	if cm.Data[NamespacePolicyConfigMapKey] != "policies: []\n" {
		t.Fatalf("grant not pruned: %q", cm.Data[NamespacePolicyConfigMapKey])
	}
	assertNoCanary(t, err)
}

func TestW4P07Rev8_WorkloadDeliverySecret(t *testing.T) {
	ctx := context.Background()
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "agent"}
	d := WorkloadDelivery{AuthID: "actor-auth-" + liveCanary, OpenClawConfigJSON: []byte(`{"gateway":{"mode":"local"}}`)}

	lc, cs := newLiveFake(t)
	dig, err := lc.PutWorkloadDelivery(ctx, "tenant-a", ref, d)
	if err != nil || dig != DeliveryDigest(d) || strings.Contains(dig, liveCanary) {
		t.Fatalf("Put: (%q, %v)", dig, err)
	}
	s, err := cs.CoreV1().Secrets("tenant-a").Get(ctx, DeliverySecretName(ref), metav1.GetOptions{})
	if err != nil || s.Immutable == nil || !*s.Immutable || len(s.Data) != 2 {
		t.Fatalf("delivery Secret shape: %+v %v", s, err)
	}
	for k, v := range s.Annotations {
		if strings.Contains(k+v, liveCanary) {
			t.Fatal("annotation leaks payload")
		}
	}
	n := len(cs.Actions())
	if _, err := lc.PutWorkloadDelivery(ctx, "tenant-a", ref, d); err != nil || len(cs.Actions()) != n+1 {
		t.Fatalf("idempotent put should be one get, err=%v", err)
	}
	d2 := d
	d2.OpenClawConfigJSON = []byte(`{"gateway":{"mode":"local","bind":"lan"}}`)
	if dig2, err := lc.PutWorkloadDelivery(ctx, "tenant-a", ref, d2); err != nil || dig2 == dig {
		t.Fatalf("replace: (%q, %v)", dig2, err)
	}

	for _, ns := range []string{"default", "kube-system", DefaultGatewayNamespace, "ate-system"} {
		if _, err := lc.PutWorkloadDelivery(ctx, ns, ref, d); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("%s: want ErrPolicyViolation, got %v", ns, err)
		}
	}
	if _, err := lc.PutWorkloadDelivery(ctx, "tenant-a", ref, WorkloadDelivery{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("empty payload: %v", err)
	}

	if err := lc.DeleteWorkloadDelivery(ctx, "tenant-a", ref); err != nil {
		t.Fatal(err)
	}
	if err := lc.DeleteWorkloadDelivery(ctx, "tenant-a", ref); err != nil {
		t.Fatal(err)
	}

	foreign := liveSecret("tenant-a", DeliverySecretName(ref), "x", "y")
	lc2, cs2 := newLiveFake(t, foreign)
	if _, err := lc2.PutWorkloadDelivery(ctx, "tenant-a", ref, d); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("unmanaged Secret: want ErrConflict, got %v", err)
	}
	if err := lc2.DeleteWorkloadDelivery(ctx, "tenant-a", ref); err != nil {
		t.Fatal(err)
	}
	if _, err := cs2.CoreV1().Secrets("tenant-a").Get(ctx, DeliverySecretName(ref), metav1.GetOptions{}); err != nil {
		t.Fatal("unmanaged Secret was deleted")
	}
}

// TestW4P07Rev8_LiveKindCredentialReadOnly reads the live namespace-policy ConfigMap
// and probes a Secret that does not exist. It never writes.
func TestW4P07Rev8_LiveKindCredentialReadOnly(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 to run against the current kubeconfig context")
	}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(), &clientcmd.ConfigOverrides{})
	rc, err := loader.ClientConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatalf("clientset: %v", err)
	}
	lc, err := NewLiveClient(LiveClientConfig{Kube: cs, TenantSecretNamespaces: []string{"kc-live-readonly-probe"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	doc, err := lc.GetNamespacePolicy(ctx)
	if err != nil {
		t.Fatalf("GetNamespacePolicy: %v", err)
	}
	if err := lc.VerifySecretKey(ctx, "kc-live-readonly-probe", "does-not-exist", "token"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("absent Secret: want ErrNotFound, got %v", err)
	}
	if _, err := lc.GetRBAC(ctx, CanonicalWorkloadKey(backend.WorkloadRef{Namespace: "kc-live-readonly-probe", Name: "agent"})); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("absent RBAC: want ErrNotFound, got %v", err)
	}
	t.Logf("LIVE namespace-policy entries=%d", len(doc.Policies))
}

func TestW4P07Rev8_ADR016_1CapabilitiesNeverListEnv(t *testing.T) {
	for _, m := range Capabilities().SupportedExposeModes {
		if m == intent.CredentialExposeEnv {
			t.Fatal("ADR-016.1: Kubernetes credential capabilities must not list expose: env")
		}
	}
	if Capabilities().SupportsMemorySnapshotWithEnv {
		t.Fatal("SupportsMemorySnapshotWithEnv must be false")
	}
}
