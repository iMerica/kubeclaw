package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic/fake"
)

func TestWorkloadKindOwnership(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleDynamicClient(runtime.NewScheme())
	store, err := NewDynamicStore(client, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{v1alpha1.WorkloadKind, v1alpha1.OpenClawKind} {
		obj := &v1alpha1.OpenClaw{TypeMeta: metav1.TypeMeta{Kind: kind}, ObjectMeta: metav1.ObjectMeta{Name: "team", Namespace: "acme"}}
		resource, err := toUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.forObject(obj).resourceClient(obj.Namespace).Create(ctx, resource, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		found, err := store.Get(ctx, obj.Namespace, obj.Name)
		if kind == v1alpha1.WorkloadKind {
			if err != nil || found.Kind != kind {
				t.Fatalf("canonical lookup: %v, %v", found, err)
			}
			found.Finalizers = []string{FinalizerName}
			if _, err := store.Update(ctx, found); err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected ownership conflict, got %v", err)
		}
	}
}
