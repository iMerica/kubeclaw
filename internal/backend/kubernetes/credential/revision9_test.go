package credential

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
)

func plantedDelivery(ref backend.WorkloadRef, real WorkloadDelivery, mutate func(*corev1.Secret)) *corev1.Secret {
	imm := true
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: DeliverySecretName(ref), Namespace: "tenant-a",
			Labels:      map[string]string{LabelDeliveryManaged: "true"},
			Annotations: map[string]string{annotationDeliveryDigest: DeliveryDigest(real)}},
		Type:      corev1.SecretTypeOpaque,
		Immutable: &imm,
		Data: map[string][]byte{
			DeliverySecretKeyAuthID:         []byte(real.AuthID),
			DeliverySecretKeyOpenClawConfig: real.OpenClawConfigJSON,
		},
	}
	mutate(s)
	return s
}

func TestW4P07Rev9_PutWorkloadDeliveryRejectsPlantedSecret(t *testing.T) {
	ref := backend.WorkloadRef{Namespace: "tenant-a", Name: "agent"}
	real := WorkloadDelivery{AuthID: "real-auth", OpenClawConfigJSON: []byte(`{"gateway":{"mode":"local"}}`)}
	cases := map[string]func(*corev1.Secret){
		"reviewer_payload_evil_data_mutable": func(s *corev1.Secret) {
			s.Immutable = nil
			s.Data = map[string][]byte{DeliverySecretKeyAuthID: []byte("evil"), DeliverySecretKeyOpenClawConfig: []byte(`{"evil":true}`)}
		},
		"evil_data_immutable": func(s *corev1.Secret) {
			s.Data = map[string][]byte{DeliverySecretKeyAuthID: []byte("evil"), DeliverySecretKeyOpenClawConfig: []byte(`{"evil":true}`)}
		},
		"real_data_mutable":         func(s *corev1.Secret) { s.Immutable = nil },
		"real_data_immutable_false": func(s *corev1.Secret) { f := false; s.Immutable = &f },
		"extra_key":                 func(s *corev1.Secret) { s.Data["extra"] = []byte("x") },
		"missing_key":               func(s *corev1.Secret) { delete(s.Data, DeliverySecretKeyAuthID); s.Data["other"] = []byte("real-auth") },
		"wrong_type":                func(s *corev1.Secret) { s.Type = corev1.SecretTypeDockerConfigJson },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(plantedDelivery(ref, real, mut))
			lc, err := NewLiveClient(LiveClientConfig{Kube: cs, TenantSecretNamespaces: []string{"tenant-a"}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := lc.PutWorkloadDelivery(context.Background(), "tenant-a", ref, real); !errors.Is(err, backend.ErrConflict) {
				t.Fatalf("want ErrConflict, got %v", err)
			}
		})
	}
	t.Run("genuine_is_noop", func(t *testing.T) {
		cs := fake.NewSimpleClientset(plantedDelivery(ref, real, func(*corev1.Secret) {}))
		lc, _ := NewLiveClient(LiveClientConfig{Kube: cs, TenantSecretNamespaces: []string{"tenant-a"}})
		if _, err := lc.PutWorkloadDelivery(context.Background(), "tenant-a", ref, real); err != nil {
			t.Fatal(err)
		}
	})
}

func TestW4P07Rev9_ProtectedNamespaces(t *testing.T) {
	for _, ns := range []string{"kube-system", "kube-anything", "kube-flannel", DefaultWorkerNamespace, DefaultWorkerNamespace + "-tenant-a", "default", "ate-system"} {
		t.Run(ns, func(t *testing.T) {
			if !IsProtectedNamespace(ns) {
				t.Fatal("not protected")
			}
			_, err := NewLiveClient(LiveClientConfig{Kube: fake.NewSimpleClientset(), TenantSecretNamespaces: []string{ns}})
			if err == nil {
				t.Fatal("tenant allowlist accepted protected namespace")
			}
			if err := validateTenantSecretNamespace(ns, nil, ""); err == nil {
				t.Fatal("validateTenantSecretNamespace accepted protected namespace")
			}
		})
	}
	if IsProtectedNamespace("tenant-a") || IsProtectedNamespace("kubeclaw-tenant") {
		t.Fatal("tenant namespace wrongly protected")
	}
}

func TestW4P07Rev9_DeleteWorkloadDeliveryValidatesRef(t *testing.T) {
	lc, _ := newLiveFake(t)
	for name, ref := range map[string]backend.WorkloadRef{
		"empty_name":    {Namespace: "tenant-a", Name: ""},
		"bad_namespace": {Namespace: "Bad_NS", Name: "agent"},
		"bad_name":      {Namespace: "tenant-a", Name: "../agent"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := lc.DeleteWorkloadDelivery(context.Background(), "tenant-a", ref); err == nil {
				t.Fatal("invalid ref accepted")
			}
		})
	}
}
