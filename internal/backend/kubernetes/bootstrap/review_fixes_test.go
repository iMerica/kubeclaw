package bootstrap

import (
	"context"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Review fix 2: a consent refusal leaves the ConfigMap, Deployment, and nodes unchanged.
func TestReview_ConsentRefusalMutatesNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled map[string]bool
	}{
		{"e1-only", map[string]bool{"n": true}},
		{"e1-and-e2", map[string]bool{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := envCluster(ipv4Node("n"))
			ctx := context.Background()
			cm0, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(ctx, "atenet-egress", metav1.GetOptions{})
			dep0, _ := cs.AppsV1().Deployments(SubstrateNamespace).Get(ctx, "atenet-egress", metav1.GetOptions{})
			insp := &statefulInspector{enabled: tc.enabled}
			setter := &recordingSetter{insp: insp}
			_, err := ReconcileEnvironment(ctx, cs, EnvironmentOptions{NodeInspector: insp, SysctlSetter: setter})
			if err == nil || !strings.Contains(err.Error(), "consent") {
				t.Fatalf("expected consent error, got %v", err)
			}
			cm1, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(ctx, "atenet-egress", metav1.GetOptions{})
			dep1, _ := cs.AppsV1().Deployments(SubstrateNamespace).Get(ctx, "atenet-egress", metav1.GetOptions{})
			if !reflect.DeepEqual(cm0.Data, cm1.Data) || !reflect.DeepEqual(dep0.Spec, dep1.Spec) || len(setter.calls) != 0 {
				t.Fatalf("mutation after consent refusal: setter=%v", setter.calls)
			}
			for _, a := range cs.Actions() {
				if v := a.GetVerb(); v != "get" && v != "list" && v != "watch" {
					t.Fatalf("write action after consent refusal: %s %s", v, a.GetResource().Resource)
				}
			}
		})
	}
	// E2 without setter: refused before the E1 write too.
	cs := envCluster(ipv4Node("n"))
	insp := &statefulInspector{enabled: map[string]bool{}}
	if _, err := ReconcileEnvironment(context.Background(), cs, EnvironmentOptions{NodeInspector: insp, AllowPrivilegedInstall: true}); err == nil {
		t.Fatal("expected missing setter error")
	}
	for _, a := range cs.Actions() {
		if v := a.GetVerb(); v == "update" || v == "patch" || v == "create" {
			t.Fatalf("E1 written before E2 prerequisite check: %s", a.GetResource().Resource)
		}
	}
}

// Review fix 3: exec only into a container labeled for the expected kind cluster.
func TestReview_KindSetterVerifiesClusterLabel(t *testing.T) {
	for _, tc := range []struct{ name, cluster, label string }{
		{"wrong-cluster", "substrate", "other"},
		{"not-kind", "substrate", ""},
		{"empty-expected", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			execd := false
			k := KindDockerSysctlSetter{ClusterName: tc.cluster, Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "inspect" {
					return []byte(tc.label + "\n"), nil
				}
				execd = true
				return nil, nil
			}}
			if err := k.SetSysctl(context.Background(), "substrate-control-plane", RequiredProxyARPSysctl, "1", false); err == nil || execd {
				t.Fatalf("err=%v execd=%v", err, execd)
			}
		})
	}
}

// Review fix 4: flow-style and JSON config are parsed; absent or unparsable fails.
func TestReview_DNSFamilyParsing(t *testing.T) {
	for name, data := range map[string]string{
		"flow":             `{static_resources: {clusters: [{dns_cache_config: {name: c, dns_lookup_family: V4_ONLY}}, {dns_cache_config: {dns_lookup_family: ALL}}]}}`,
		"json":             `{"a":{"dns_cache_config":{"dns_lookup_family":"ALL"}}}`,
		"inline-after-key": "x: {dns_lookup_family: AUTO}\n",
	} {
		if f := extractDNSLookupFamily(map[string]string{"envoy.yaml": data}); f == DNSLookupFamilyV4Only || f == "" {
			t.Fatalf("%s: got %q", name, f)
		}
	}
	if f := extractDNSLookupFamily(map[string]string{"envoy.yaml": "a: [unclosed"}); f != DNSLookupFamilyUnparsable {
		t.Fatalf("unparsable: %q", f)
	}
	for _, bad := range []string{"", DNSLookupFamilyUnparsable} {
		p := healthyProbe()
		p.subStatus.AtenetEgressDNSLookupFamily = bad
		if _, err := NewPreflightChecker(p).Preflight(context.Background()); err == nil {
			t.Fatalf("%q must fail preflight", bad)
		}
	}
	// Flow-style ALL cannot be rewritten line by line: reconcile fails closed, no write.
	cs := envCluster(ipv4Node("n"))
	cm, _ := cs.CoreV1().ConfigMaps(SubstrateNamespace).Get(context.Background(), "atenet-egress", metav1.GetOptions{})
	cm.Data["envoy.yaml"] = `{c: {dns_lookup_family: ALL}}`
	_, _ = cs.CoreV1().ConfigMaps(SubstrateNamespace).Update(context.Background(), cm, metav1.UpdateOptions{})
	insp := &statefulInspector{enabled: map[string]bool{"n": true}}
	if _, err := ReconcileEnvironment(context.Background(), cs, EnvironmentOptions{NodeInspector: insp, AllowPrivilegedInstall: true, DryRun: true}); err == nil {
		t.Fatal("flow-style ALL must fail closed")
	}
}
