package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// Revision 4 (W4-P10 blockers B3/F8, ADR-016.2, ADR-015 capability URL).

func r4Compile(t *testing.T) *CompiledBrowser {
	t.Helper()
	c, err := Compile(sampleBrowserIntent(true), Config{BrokerImage: testBrokerImage, AtenetEgressRoutingAsserted: true, PodNamespacePrefix: "kc-e2e-browser"}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return c
}

const r4Host = "kc-browser-x.ns.svc.cluster.local:9443"

func r4Broker(t *testing.T) (*CDPBroker, string) {
	t.Helper()
	capability, digest, err := GenerateCapability()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewCDPBroker(BrokerServerConfig{Upstream: NewFakeCDPUpstream(), Sessions: []BrokerPolicy{{
		SessionID: "sess-a", BrowserContextID: "bc-a", UserDataDir: "/tmp/chrome-a",
		Auth:         SessionAuth{CapabilitySHA256: digest},
		AllowedHosts: []string{r4Host}, AllowedTargetHosts: []string{"example.com"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return b, capability
}

func r4Do(b *CDPBroker, method, path string, hdr http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+r4Host+"/", nil)
	req.URL.Path = path
	req.URL.RawPath = ""
	req.RequestURI = path
	req.Host = r4Host
	if hdr != nil {
		req.Header = hdr
	}
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec
}

func TestR4CapabilityURLAuth(t *testing.T) {
	b, capability := r4Broker(t)

	t.Run("positive: cdpUrl prefix reaches /json/version and ws URL keeps the prefix", func(t *testing.T) {
		rec := r4Do(b, http.MethodGet, "/s/"+capability+"/json/version", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var v CDPVersionInfo
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		want := "ws://" + r4Host + "/s/" + capability + "/devtools/browser/browser"
		if v.WebSocketDebuggerURL != want {
			t.Fatalf("ws url %q, want %q", v.WebSocketDebuggerURL, want)
		}
	})

	wrong := strings.Repeat("A", 43)
	other, _, _ := GenerateCapability()
	neg := map[string]string{
		"missing capability prefix":           "/json/version",
		"wrong capability same length":        "/s/" + wrong + "/json/version",
		"another valid capability":            "/s/" + other + "/json/version",
		"capability truncated":                "/s/" + capability[:42] + "/json/version",
		"capability with extra char":          "/s/" + capability + "x/json/version",
		"capability without trailing path":    "/s/" + capability,
		"capability only root":                "/s/" + capability + "/",
		"capability in wrong segment":         "/json/s/" + capability + "/version",
		"empty capability":                    "/s//json/version",
		"capability with traversal remainder": "/s/" + capability + "/../json/version",
	}
	for name, path := range neg {
		t.Run("negative: "+name, func(t *testing.T) {
			rec := r4Do(b, http.MethodGet, path, nil)
			if rec.Code == http.StatusOK {
				t.Fatalf("expected rejection for %s", path)
			}
			if strings.Contains(rec.Body.String(), capability) || strings.Contains(rec.Body.String(), other) {
				t.Fatalf("response echoes a capability: %s", rec.Body.String())
			}
		})
	}

	t.Run("negative: percent-encoded capability path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://"+r4Host+"/s/%41"+capability[1:]+"/json/version", nil)
		req.Host = r4Host
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), capability[1:]) {
			t.Fatalf("percent-encoded capability accepted or echoed: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("negative: bearer header does not replace the capability", func(t *testing.T) {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+capability)
		if rec := r4Do(b, http.MethodGet, "/json/version", h); rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("negative: capability presented to a bearer-only session", func(t *testing.T) {
		ev, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "bc", Auth: SessionAuth{BearerToken: "tok"}, AllowedHosts: []string{r4Host}})
		if err != nil {
			t.Fatal(err)
		}
		if err := ev.ValidateAuth(AuthInput{Capability: capability, Authorization: "Bearer tok"}); !errors.Is(err, ErrBrokerUnauthorized) {
			t.Fatalf("expected 401, got %v", err)
		}
	})

	t.Run("config: bad digest and shared capability rejected", func(t *testing.T) {
		for _, d := range []string{"", "xyz", strings.Repeat("A", 64), capability} {
			_, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "bc", Auth: SessionAuth{CapabilitySHA256: d}, AllowedHosts: []string{r4Host}})
			if err == nil {
				t.Fatalf("digest %q accepted", d)
			}
		}
		dg := CapabilityDigest(capability)
		_, err := NewCDPBroker(BrokerServerConfig{Upstream: NewFakeCDPUpstream(), Sessions: []BrokerPolicy{
			{SessionID: "sess-a", BrowserContextID: "bc-a", Auth: SessionAuth{CapabilitySHA256: dg}, AllowedHosts: []string{r4Host}},
			{SessionID: "sess-b", BrowserContextID: "bc-b", Auth: SessionAuth{CapabilitySHA256: dg}, AllowedHosts: []string{r4Host}},
		}})
		if err == nil {
			t.Fatal("shared capability accepted")
		}
	})

	t.Run("BuildCDPURL shape and validation", func(t *testing.T) {
		u, err := BuildCDPURL("http", r4Host, capability)
		if err != nil || u != "http://"+r4Host+"/s/"+capability+"/" {
			t.Fatalf("got %q %v", u, err)
		}
		for _, bad := range [][3]string{{"ftp", r4Host, capability}, {"http", "a/b", capability}, {"http", r4Host, "short"}} {
			if _, err := BuildCDPURL(bad[0], bad[1], bad[2]); err == nil || strings.Contains(err.Error(), bad[2]) {
				t.Fatalf("BuildCDPURL(%v) accepted or echoed", bad)
			}
		}
	})
}

func TestR4CompiledPodADR0162(t *testing.T) {
	c := r4Compile(t)
	capability := c.Capability()
	if !validCapability(capability) {
		t.Fatal("compiled spec has no capability")
	}

	t.Run("F8: pod and both containers run as 1000:1000, hardened, gVisor", func(t *testing.T) {
		p := c.Pod
		if *p.Spec.RuntimeClassName != GVisorRuntimeClassName || *p.Spec.AutomountServiceAccountToken {
			t.Fatal("runtimeClass/automount")
		}
		if *p.Spec.SecurityContext.RunAsUser != 1000 || *p.Spec.SecurityContext.RunAsGroup != 1000 || !*p.Spec.SecurityContext.RunAsNonRoot {
			t.Fatal("pod security context")
		}
		for _, ct := range p.Spec.Containers {
			sc := ct.SecurityContext
			if *sc.RunAsUser != 1000 || *sc.RunAsGroup != 1000 || !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation ||
				sc.Capabilities.Drop[0] != "ALL" || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
				t.Fatalf("container %s not hardened", ct.Name)
			}
		}
		if len(p.Spec.Volumes) != 3 {
			t.Fatalf("volumes %v", p.Spec.Volumes)
		}
		for _, v := range p.Spec.Volumes {
			if v.EmptyDir == nil || (v.Name != TmpVolumeName && v.EmptyDir.Medium != corev1.StorageMediumMemory) {
				t.Fatalf("volume %s must be emptyDir (Memory for dshm/cdp-pipe)", v.Name)
			}
		}
		if got := p.Spec.Containers[1].Resources.Limits.Memory().String(); got != BrokerMemoryLimit {
			t.Fatalf("broker memory %s", got)
		}
		if int64(maxPipeFrameBytes)*4 > p.Spec.Containers[1].Resources.Limits.Memory().Value() {
			t.Fatal("maxPipeFrameBytes too large for broker memory limit")
		}
	})

	t.Run("pod carries only the capability digest", func(t *testing.T) {
		raw, _ := json.Marshal(c)
		if strings.Contains(string(raw), capability) {
			t.Fatal("capability serialized")
		}
		for _, f := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(f, c), capability) || strings.Contains(fmt.Sprintf(f, *c), capability) {
				t.Fatalf("capability printed with %s", f)
			}
		}
		want := "--capability-sha256=" + CapabilityDigest(capability)
		n := 0
		for _, a := range c.Pod.Spec.Containers[1].Args {
			if strings.HasPrefix(a, "--capability-sha256=") {
				n++
				if a != want {
					t.Fatalf("digest arg %q", a)
				}
			}
		}
		if n != 1 || c.Session.CapabilitySHA256 != CapabilityDigest(capability) {
			t.Fatal("capability digest not bound exactly once")
		}
	})

	t.Run("spec digest stable, capability fresh per compile", func(t *testing.T) {
		c2 := r4Compile(t)
		if c2.SpecSHA256 != c.SpecSHA256 || c2.Capability() == capability {
			t.Fatal("expected stable SpecSHA256 and rotated capability")
		}
	})

	mut := map[string]func(*CompiledBrowser){
		"broker missing capability digest": func(c *CompiledBrowser) {
			a := c.Pod.Spec.Containers[1].Args
			c.Pod.Spec.Containers[1].Args = a[:len(a)-1]
		},
		"broker raw capability instead of digest": func(c *CompiledBrowser) {
			a := c.Pod.Spec.Containers[1].Args
			a[len(a)-1] = "--capability-sha256=" + c.Capability()
		},
		"broker duplicate capability digest": func(c *CompiledBrowser) {
			c.Pod.Spec.Containers[1].Args = append(c.Pod.Spec.Containers[1].Args, "--capability-sha256="+strings.Repeat("a", 64))
		},
		"broker runs as root": func(c *CompiledBrowser) {
			z := int64(0)
			c.Pod.Spec.Containers[1].SecurityContext.RunAsUser = &z
		},
		"chromium different uid (F8 FIFO mismatch)": func(c *CompiledBrowser) {
			u := int64(1001)
			c.Pod.Spec.Containers[0].SecurityContext.RunAsUser = &u
		},
		"runtimeClass runc": func(c *CompiledBrowser) {
			r := "runc"
			c.Pod.Spec.RuntimeClassName = &r
		},
		"broker mounts a Secret": func(c *CompiledBrowser) {
			c.Pod.Spec.Volumes = append(c.Pod.Spec.Volumes, corev1.Volume{Name: "s", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "x"}}})
			c.Pod.Spec.Containers[1].VolumeMounts = append(c.Pod.Spec.Containers[1].VolumeMounts, corev1.VolumeMount{Name: "s", MountPath: "/s"})
		},
		"automount token": func(c *CompiledBrowser) {
			y := true
			c.Pod.Spec.AutomountServiceAccountToken = &y
		},
	}
	for name, m := range mut {
		t.Run("negative: "+name, func(t *testing.T) {
			c := r4Compile(t)
			m(c)
			if err := AuditCompiledBrowser(c); err == nil {
				t.Fatalf("audit accepted %s", name)
			}
		})
	}
}

func r4Objects(t *testing.T, cs *fake.Clientset) string {
	t.Helper()
	var b strings.Builder
	for _, a := range cs.Actions() {
		if ca, ok := a.(k8stesting.CreateAction); ok {
			raw, _ := json.Marshal(ca.GetObject())
			b.Write(raw)
		}
		if ua, ok := a.(k8stesting.UpdateAction); ok {
			raw, _ := json.Marshal(ua.GetObject())
			b.Write(raw)
		}
	}
	return b.String()
}

func TestR4KubeBrowserClientFakeClientset(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	cl, err := NewKubeBrowserClient(cs)
	if err != nil {
		t.Fatal(err)
	}
	c := r4Compile(t)
	ref := c.Ref

	if _, err := cl.ApplyBrowser(ctx, c); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var order []string
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" {
			order = append(order, a.GetResource().Resource)
		}
	}
	if strings.Join(order, ",") != "namespaces,serviceaccounts,networkpolicies,services,pods" {
		t.Fatalf("create order %v (NetworkPolicy must precede Pod)", order)
	}
	if strings.Contains(r4Objects(t, cs), c.Capability()) {
		t.Fatal("capability written to the API server")
	}
	u1, err := cl.BrowserCDPURL(ctx, ref)
	if err != nil || u1 != "http://"+c.Session.BrokerHost+"/s/"+c.Capability()+"/" {
		t.Fatalf("cdpUrl %q %v", u1, err)
	}

	t.Run("reapply with same spec keeps pod and capability", func(t *testing.T) {
		before := len(cs.Actions())
		if _, err := cl.ApplyBrowser(ctx, r4Compile(t)); err != nil {
			t.Fatal(err)
		}
		for _, a := range cs.Actions()[before:] {
			if a.GetResource().Resource == "pods" && (a.GetVerb() == "create" || a.GetVerb() == "delete") {
				t.Fatalf("pod recreated on no-op reconcile: %v", a.GetVerb())
			}
		}
		if u, _ := cl.BrowserCDPURL(ctx, ref); u != u1 {
			t.Fatal("capability changed on no-op reconcile")
		}
	})

	t.Run("controller restart rotates the capability", func(t *testing.T) {
		cl2, _ := NewKubeBrowserClient(cs)
		cl2.PollInterval = 0
		if _, err := cl2.BrowserCDPURL(ctx, ref); err == nil {
			t.Fatal("unknown capability must fail closed")
		}
		c3 := r4Compile(t)
		if _, err := cl2.ApplyBrowser(ctx, c3); err != nil {
			t.Fatal(err)
		}
		u, err := cl2.BrowserCDPURL(ctx, ref)
		if err != nil || u == u1 || !strings.Contains(u, c3.Capability()) {
			t.Fatalf("expected rotated capability, got %v", err)
		}
		cl = cl2
	})

	t.Run("compiled spec without capability refused", func(t *testing.T) {
		c4 := r4Compile(t)
		c4.capability = nil
		if _, err := cl.ApplyBrowser(ctx, c4); err == nil {
			t.Fatal("spec without capability accepted")
		}
	})

	t.Run("status and delete", func(t *testing.T) {
		st, err := cl.GetBrowserStatus(ctx, ref)
		if err != nil || !st.Enabled || !st.SandboxVerified {
			t.Fatalf("status %+v %v", st, err)
		}
		if err := cl.DeleteBrowser(ctx, ref); err != nil {
			t.Fatal(err)
		}
		pods, _ := cs.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
		svcs, _ := cs.CoreV1().Services("").List(ctx, metav1.ListOptions{})
		nps, _ := cs.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
		sas, _ := cs.CoreV1().ServiceAccounts("").List(ctx, metav1.ListOptions{})
		if len(pods.Items)+len(svcs.Items)+len(nps.Items)+len(sas.Items) != 0 {
			t.Fatal("resources left after delete")
		}
		if _, err := cl.GetBrowserStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("expected not found, got %v", err)
		}
		if _, err := cl.BrowserCDPURL(ctx, ref); err == nil {
			t.Fatal("cdpUrl after delete")
		}
	})

	t.Run("negative: foreign namespace not adopted", func(t *testing.T) {
		c5 := r4Compile(t)
		cs2 := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c5.Pod.Namespace}})
		cl3, _ := NewKubeBrowserClient(cs2)
		if _, err := cl3.ApplyBrowser(ctx, c5); err == nil {
			t.Fatal("foreign namespace adopted")
		}
	})

	t.Run("negative: nil clientset and actor topology", func(t *testing.T) {
		if _, err := NewKubeBrowserClient(nil); err == nil {
			t.Fatal("nil clientset accepted")
		}
		c6 := r4Compile(t)
		c6.Topology = TopologySubstrateActor
		if _, err := cl.ApplyBrowser(ctx, c6); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected capability error, got %v", err)
		}
	})

	t.Run("API errors are not echoed", func(t *testing.T) {
		cs3 := fake.NewSimpleClientset()
		cs3.PrependReactor("create", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("secret-server-detail")
		})
		cl4, _ := NewKubeBrowserClient(cs3)
		_, err := cl4.ApplyBrowser(ctx, r4Compile(t))
		if err == nil || strings.Contains(err.Error(), "secret-server-detail") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestR4LivePreflightFailsClosedWithoutRuntimeClass(t *testing.T) {
	ctx := context.Background()
	for name, objs := range map[string][]runtime.Object{
		"no RuntimeClass": {&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace}}},
		"runc handler": {&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runc"},
			&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace}}},
		"no atenet-egress": {&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"}},
	} {
		t.Run(name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(objs...)
			cl, _ := NewKubeBrowserClient(cs)
			b, err := New(Config{BrokerImage: testBrokerImage, AtenetEgressRoutingAsserted: true, Client: cl, RuntimeProbe: KubeRuntimeProbe{Client: cs}, PodNamespacePrefix: "kc-e2e-browser"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.Ensure(ctx, sampleBrowserIntent(true), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected fail closed, got %v", err)
			}
			for _, a := range cs.Actions() {
				if a.GetVerb() == "create" {
					t.Fatalf("created %s while failing closed", a.GetResource().Resource)
				}
			}
		})
	}
	t.Run("positive: runsc + atenet-egress applies and exposes cdpUrl", func(t *testing.T) {
		cs := fake.NewSimpleClientset(&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
			&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace}})
		cl, _ := NewKubeBrowserClient(cs)
		b, _ := New(Config{BrokerImage: testBrokerImage, AtenetEgressRoutingAsserted: true, Client: cl, RuntimeProbe: KubeRuntimeProbe{Client: cs}, PodNamespacePrefix: "kc-e2e-browser"})
		d := sampleBrowserIntent(true)
		if _, err := b.Ensure(ctx, d, backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		u, err := b.BrowserCDPURL(ctx, backend.WorkloadRefFromIntent(d))
		if err != nil || !strings.HasPrefix(u, "http://") || !strings.Contains(u, ":9443/s/") {
			t.Fatalf("cdpUrl: %v", err)
		}
	})
}

func TestR4CarryItems(t *testing.T) {
	t.Run("ExecuteCDP rejects params.targetId != routed TargetID", func(t *testing.T) {
		c, _ := newPipeChromium(t)
		for _, p := range []string{`{"targetId":"T2"}`, `{}`, `{"targetId":1}`} {
			_, err := c.ExecuteCDP(context.Background(), "bc-a", CDPCommandRequest{ID: 1, Method: "Target.activateTarget", TargetID: "T1", Params: json.RawMessage(p)})
			if !errors.Is(err, ErrBrokerForbidden) {
				t.Fatalf("params %s: expected forbidden, got %v", p, err)
			}
		}
	})
	t.Run("openFIFO refuses symlink (O_NOFOLLOW) and regular file (Fstat)", func(t *testing.T) {
		dir := t.TempDir()
		fifo := filepath.Join(dir, "real")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link")
		_ = os.Symlink(fifo, link)
		if _, err := openFIFO(link, os.O_RDONLY|syscall.O_NONBLOCK); err == nil {
			t.Fatal("symlink followed")
		}
		reg := filepath.Join(dir, "reg")
		_ = os.WriteFile(reg, nil, 0o600)
		if _, err := openFIFO(reg, os.O_RDONLY); err == nil {
			t.Fatal("regular file accepted")
		}
		f, err := openFIFO(fifo, os.O_RDONLY|syscall.O_NONBLOCK)
		if err != nil {
			t.Fatalf("real FIFO refused: %v", err)
		}
		_ = f.Close()
	})
}
