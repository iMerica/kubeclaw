package substrate

import (
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

func TestModelGatewayEndpointFunc(t *testing.T) {
	_, in := canonicalK8sIntent(t, "agent", "tenant-a", 1)
	base := Config{ModelGatewayEndpoint: "", VolumeKind: VolumeKindDurableDir}

	ok := base
	ok.ModelGatewayEndpointFunc = func(ref backend.WorkloadRef) (string, error) {
		return "http://kc-gw-" + ref.Namespace + "-" + ref.Name + ".gw.svc.cluster.local:8080", nil
	}
	if _, err := Compile(in, ok, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Compile with endpoint func: %v", err)
	}
	for name, fn := range map[string]func(backend.WorkloadRef) (string, error){
		"empty": func(backend.WorkloadRef) (string, error) { return " ", nil },
		"error": func(backend.WorkloadRef) (string, error) { return "", errors.New("boom") },
	} {
		c := base
		c.ModelGatewayEndpointFunc = fn
		if _, err := Compile(in, c, backend.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "model gateway endpoint") {
			t.Fatalf("%s: Compile err = %v, want fail closed", name, err)
		}
	}
}
