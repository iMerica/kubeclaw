package browser

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// TestLiveKindBrowserPreflightFailsClosed runs the live client and RuntimeClass probe against
// kind-substrate (KUBECLAW_LIVE_KIND=1). kind-substrate has no RuntimeClass "gvisor" (runsc runs
// only inside Agent Substrate worker pods), so Ensure must fail closed and create nothing.
func TestLiveKindBrowserPreflightFailsClosed(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1")
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: "kind-substrate"}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, err := KubeRuntimeProbe{Client: cs}.CheckGVisorRuntimeClass(ctx)
	t.Logf("live probe: runtimeClassPresent=%v handler=%q atenetEgress=%v details=%q", st.RuntimeClassPresent, st.RuntimeClassHandler, st.AtenetEgressRoutingActive, st.Details)
	if err != nil {
		t.Fatal(err)
	}
	cl, _ := NewKubeBrowserClient(cs)
	b, err := New(Config{BrokerImage: testBrokerImage, AtenetEgressRoutingAsserted: true, Client: cl,
		RuntimeProbe: KubeRuntimeProbe{Client: cs}, PodNamespacePrefix: "kc-e2e-browser"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Ensure(ctx, sampleBrowserIntent(true), backend.ApplyOptions{})
	t.Logf("Ensure: %v", err)
	if st.RuntimeClassPresent && st.RuntimeClassHandler == GVisorRuntimeHandler {
		t.Skip("RuntimeClass gvisor present; fail-closed case not applicable")
	}
	if !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected fail closed, got %v", err)
	}
	nss, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nss.Items {
		if strings.HasPrefix(n.Name, "kc-e2e-browser-team-alpha") {
			t.Fatalf("namespace %s created while failing closed", n.Name)
		}
	}
}
