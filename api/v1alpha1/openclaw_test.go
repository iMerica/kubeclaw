package v1alpha1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestSchemeRegistration(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme failed: %v", err)
	}

	gvk := GroupVersion.WithKind(OpenClawKind)
	obj, err := scheme.New(gvk)
	if err != nil {
		t.Fatalf("scheme.New(%v) failed: %v", gvk, err)
	}
	if _, ok := obj.(*OpenClaw); !ok {
		t.Fatalf("expected *OpenClaw, got %T", obj)
	}
}

func TestOpenClawDeepCopyIndependence(t *testing.T) {
	port := int32(443)
	minReady := int32(1)
	maxSessions := int32(50)
	enabled := true

	orig := &OpenClaw{
		TypeMeta: metav1.TypeMeta{
			APIVersion: GroupVersion.String(),
			Kind:       OpenClawKind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "personal",
			Namespace: "default",
		},
		Spec: OpenClawSpec{
			Runtime:   RuntimeSpec{Target: RuntimeTargetLocal},
			Isolation: IsolationSpec{Level: IsolationLevelSandboxed},
			Model:     ModelSpec{Provider: "anthropic", Model: "claude-sonnet"},
			Persistence: PersistenceSpec{
				Enabled: &enabled,
				Size:    "20Gi",
			},
			Network: NetworkSpec{
				Default: "deny",
				Allow: []NetworkAllowRule{
					{Host: "api.github.com", Port: &port, Protocol: "https"},
				},
			},
			Credentials: map[string]CredentialSpec{
				"github": {
					Source: CredentialSource{SecretRef: &SecretKeyRef{Name: "github-token", Key: "token"}},
					Expose: "mediated",
				},
			},
			Tools: ToolsSpec{Shell: &enabled, Browser: &enabled, Git: &enabled},
			Scale: ScaleSpec{MinReady: &minReady, MaxSessions: &maxSessions},
		},
	}

	cp := orig.DeepCopy()
	if cp == orig {
		t.Fatal("DeepCopy returned same pointer")
	}

	*cp.Spec.Network.Allow[0].Port = 8443
	cp.Spec.Network.Allow[0].Host = "mutated.example.com"
	*cp.Spec.Scale.MinReady = 5
	cp.Spec.Credentials["github"] = CredentialSpec{Expose: "gateway"}

	if *orig.Spec.Network.Allow[0].Port != 443 {
		t.Fatalf("orig port mutated: %d", *orig.Spec.Network.Allow[0].Port)
	}
	if orig.Spec.Network.Allow[0].Host != "api.github.com" {
		t.Fatalf("orig host mutated: %s", orig.Spec.Network.Allow[0].Host)
	}
	if *orig.Spec.Scale.MinReady != 1 {
		t.Fatalf("orig minReady mutated: %d", *orig.Spec.Scale.MinReady)
	}
	if orig.Spec.Credentials["github"].Expose != "mediated" {
		t.Fatalf("orig credentials mutated: %+v", orig.Spec.Credentials["github"])
	}
}

func TestGeneratedCRDValidAndNoBackendLeaks(t *testing.T) {
	crdPath := filepath.Join("..", "..", "config", "crd", "bases", "kubeclaw.ai_openclaws.yaml")
	data, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatalf("read generated CRD %s: %v", crdPath, err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid CRD YAML: %v", err)
	}
	if doc["apiVersion"] != "apiextensions.k8s.io/v1" {
		t.Fatalf("unexpected apiVersion: %v", doc["apiVersion"])
	}
	if doc["kind"] != "CustomResourceDefinition" {
		t.Fatalf("unexpected kind: %v", doc["kind"])
	}

	lower := strings.ToLower(string(data))
	forbidden := []string{
		"workerpool",
		"actortemplate",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"agentgateway",
		"kagent",
		"durabledir",
		"gvisor",
		"runsc",
		"litellm",
		"blocky",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("generated CRD leaks forbidden backend term %q", term)
		}
	}
}
