package model_test

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// F9: agentgateway v1.7.0 rejects has() on map index expressions. The
// rendered expression must use `in` membership tests only.
func TestW4P10_F9_APIKeyExpressionUsesMembership(t *testing.T) {
	expr := k8smodel.DefaultAPIKeyLocationExpression
	if strings.Contains(expr, "has(") {
		t.Fatalf("expression still uses has(): %s", expr)
	}
	for _, want := range []string{"'x-api-key' in request.headers", "'authorization' in request.headers", "startsWith('Bearer ')"} {
		if !strings.Contains(expr, want) {
			t.Fatalf("expression missing %q: %s", want, expr)
		}
	}
	_, raw, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "has(request.headers") {
		t.Fatal("rendered config contains has(request.headers")
	}
}

// F9 negative: the validator rejects the expression agentgateway refuses.
func TestW4P10_F9_ValidatorRejectsHasMacroOnHeaders(t *testing.T) {
	cfg, _, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bad := "has(request.headers['x-api-key']) ? request.headers['x-api-key'] : (has(request.headers['authorization']) && request.headers['authorization'].startsWith('Bearer ') ? request.headers['authorization'].substring(7) : '')"
	setExpression(cfg, bad)
	if err := k8smodel.ValidateConfig(cfg); err == nil {
		t.Fatal("expected has(request.headers[...]) expression to be rejected")
	}
}

// F9: load the rendered config into the real pinned agentgateway binary.
// Opt-in (needs docker and the pinned image): KUBECLAW_AGENTGATEWAY_VALIDATE=1.
func TestW4P10_F9_RealAgentgatewayValidatesRenderedConfig(t *testing.T) {
	if os.Getenv("KUBECLAW_AGENTGATEWAY_VALIDATE") != "1" {
		t.Skip("set KUBECLAW_AGENTGATEWAY_VALIDATE=1 to validate with the real agentgateway binary")
	}
	_, raw, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, raw []byte) ([]byte, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		// Dummy values only: the binary resolves env references at load time.
		return exec.Command("docker", "run", "--rm", "-v", dir+":/cfg:ro",
			"-e", k8smodel.ClientAPIKeyEnvVar+"=dummy-client", "-e", "ANTHROPIC_API_KEY=dummy-provider",
			"-e", "OPENAI_API_KEY=d", "-e", "GEMINI_API_KEY=d", "-e", "CUSTOM_MODEL_API_KEY=d",
			"-e", k8smodel.SessionKeyEnvVar+"="+k8smodel.SessionKeyDisabled,
			k8smodel.DefaultAgentgatewayImage, "--validate-only", "-f", "/cfg/config.yaml").CombinedOutput()
	}
	if out, err := run(t, raw); err != nil {
		t.Fatalf("agentgateway rejected rendered config: %v\n%s\n--- config ---\n%s", err, out, raw)
	}
	for _, tc := range []struct {
		p       intent.ModelProvider
		model   string
		baseURL string
	}{
		{intent.ModelProviderOpenAI, "gpt-5", ""},
		{intent.ModelProviderGemini, "gemini-2.5-pro", ""},
		{intent.ModelProviderCustom, "llama-3.3-70b", "https://llm.internal.example.com/v1"},
	} {
		d := testIntent(tc.p, tc.model)
		d.Model.BaseURL = tc.baseURL
		d.Model.AllowedModels = []string{tc.model, "fallback-model-a"}
		d.Model.Fallbacks = []intent.ModelFallbackIntent{{Provider: intent.ModelProviderAnthropic, Model: "fallback-model-a"}}
		_, r, err := k8smodel.RenderConfig(d, k8smodel.RenderOptions{OTLPEndpoint: "http://otel-collector.otel-system.svc.cluster.local:4318"})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := run(t, r); err != nil {
			t.Fatalf("%s: agentgateway rejected rendered config: %v\n%s\n--- config ---\n%s", tc.p, err, out, r)
		}
	}
	// Negative control: the pre-fix has() expression must be rejected by the
	// same binary, proving this test exercises CEL compilation.
	cfg, _, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	setExpression(cfg, "has(request.headers['x-api-key']) ? request.headers['x-api-key'] : ''")
	bad, err := k8smodel.MarshalConfigYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := run(t, bad)
	if err == nil || !strings.Contains(string(out), "has()") {
		t.Fatalf("expected real agentgateway to reject has() expression, err=%v out=%s", err, out)
	}
}

func liveGatewayFixture(t *testing.T) (*fake.Clientset, *k8smodel.ModelGateway, backend.WorkloadRef) {
	t.Helper()
	cs := fake.NewSimpleClientset()
	ap, err := k8smodel.NewClientSetApplier(cs)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := k8smodel.New(k8smodel.Options{Applier: ap})
	if err != nil {
		t.Fatal(err)
	}
	desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
	st, err := gw.ReconcileGateway(context.Background(), desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// F4: no pods exist yet, so reconcile must not claim readiness.
	if st.Ready {
		t.Fatal("ReconcileGateway reported Ready=true with no running pods")
	}
	return cs, gw, backend.WorkloadRefFromIntent(desired)
}

func gatewayPod(t *testing.T, cs *fake.Clientset, ref backend.WorkloadRef, mutate func(*corev1.Pod)) {
	t.Helper()
	ns := k8smodel.DefaultGatewayNamespace
	dep, err := cs.AppsV1().Deployments(ns).Get(context.Background(), k8smodel.ResourceName(ref), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dep = markRolledOut(t, cs, dep, "2", "hash-current")
	podLabels := map[string]string{appsv1.DefaultDeploymentUniqueLabelKey: "hash-current"}
	for k, v := range dep.Spec.Selector.MatchLabels {
		podLabels[k] = v
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-0", Namespace: ns, Labels: podLabels},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "agentgateway", Ready: true,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
	if mutate != nil {
		mutate(pod)
	}
	_ = cs.CoreV1().Pods(ns).Delete(context.Background(), pod.Name, metav1.DeleteOptions{})
	if _, err := cs.CoreV1().Pods(ns).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// markRolledOut sets a completed rollout at revision rev whose current
// ReplicaSet has pod-template-hash hash.
func markRolledOut(t *testing.T, cs *fake.Clientset, dep *appsv1.Deployment, rev, hash string) *appsv1.Deployment {
	t.Helper()
	ctx := context.Background()
	if dep.UID == "" {
		dep.UID = "dep-uid"
	}
	if dep.Annotations == nil {
		dep.Annotations = map[string]string{}
	}
	dep.Annotations["deployment.kubernetes.io/revision"] = rev
	dep.Generation = 3
	dep, err := cs.AppsV1().Deployments(dep.Namespace).Update(ctx, dep, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dep.Status = appsv1.DeploymentStatus{ObservedGeneration: dep.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	if dep, err = cs.AppsV1().Deployments(dep.Namespace).UpdateStatus(ctx, dep, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	ctrl := true
	rsLabels := map[string]string{appsv1.DefaultDeploymentUniqueLabelKey: hash}
	for k, v := range dep.Spec.Selector.MatchLabels {
		rsLabels[k] = v
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: dep.Name + "-" + hash, Namespace: dep.Namespace, Labels: rsLabels,
		Annotations:     map[string]string{"deployment.kubernetes.io/revision": rev},
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: dep.Name, UID: dep.UID, Controller: &ctrl}},
	}}
	_ = cs.AppsV1().ReplicaSets(dep.Namespace).Delete(ctx, rs.Name, metav1.DeleteOptions{})
	if _, err := cs.AppsV1().ReplicaSets(dep.Namespace).Create(ctx, rs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	return dep
}

// Review fix 5: during a rollout, readiness needs an observed generation,
// all replicas updated, and a ready pod from the current ReplicaSet.
func TestReview_LiveReadinessRollout(t *testing.T) {
	ctx := context.Background()
	ns := k8smodel.DefaultGatewayNamespace
	get := func(t *testing.T, cs *fake.Clientset, ref backend.WorkloadRef) *appsv1.Deployment {
		d, err := cs.AppsV1().Deployments(ns).Get(ctx, k8smodel.ResourceName(ref), metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	check := func(t *testing.T, gw *k8smodel.ClientSetApplier, ref backend.WorkloadRef, want bool) {
		t.Helper()
		ok, msg, err := gw.LiveReady(ctx, ref, ns)
		if err != nil {
			t.Fatal(err)
		}
		if ok != want {
			t.Fatalf("ready=%v want %v (%s)", ok, want, msg)
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, cs *fake.Clientset, d *appsv1.Deployment)
	}{
		{"generation-not-observed", func(t *testing.T, cs *fake.Clientset, d *appsv1.Deployment) {
			d.Status.ObservedGeneration = d.Generation - 1
			if _, err := cs.AppsV1().Deployments(ns).UpdateStatus(ctx, d, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{"updated-replicas-behind", func(t *testing.T, cs *fake.Clientset, d *appsv1.Deployment) {
			d.Status.UpdatedReplicas = 0
			d.Status.Replicas = 2
			if _, err := cs.AppsV1().Deployments(ns).UpdateStatus(ctx, d, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{"only-old-replicaset-pod-ready", func(t *testing.T, cs *fake.Clientset, d *appsv1.Deployment) {
			markRolledOut(t, cs, d, "3", "hash-new") // pod gw-0 still has hash-current
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs, _, ref := liveGatewayFixture(t)
			gw, err := k8smodel.NewClientSetApplier(cs)
			if err != nil {
				t.Fatal(err)
			}
			gatewayPod(t, cs, ref, nil)
			check(t, gw, ref, true)
			tc.mutate(t, cs, get(t, cs, ref))
			check(t, gw, ref, false)
		})
	}
}

// F4: readiness follows live pods; failing pods are never Ready.
func TestW4P10_F4_ReadinessFromLivePods(t *testing.T) {
	waiting := func(reason string) func(*corev1.Pod) {
		return func(p *corev1.Pod) {
			p.Status.Conditions[0].Status = corev1.ConditionFalse
			p.Status.ContainerStatuses[0].Ready = false
			p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}
			if reason == "CreateContainerConfigError" {
				p.Status.Phase = corev1.PodPending
			}
		}
	}
	cases := []struct {
		name   string
		mutate func(*corev1.Pod)
		ready  bool
	}{
		{"running-ready", nil, true},
		{"CreateContainerConfigError", waiting("CreateContainerConfigError"), false},
		{"CrashLoopBackOff", waiting("CrashLoopBackOff"), false},
		{"running-but-waiting-reason-with-stale-ready", func(p *corev1.Pod) {
			p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
		}, false},
		{"pending", func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs, gw, ref := liveGatewayFixture(t)
			gatewayPod(t, cs, ref, tc.mutate)
			st, err := gw.GatewayStatus(context.Background(), ref)
			if err != nil {
				t.Fatal(err)
			}
			if st.Ready != tc.ready {
				t.Fatalf("Ready=%v want %v (msg %q)", st.Ready, tc.ready, st.Message)
			}
		})
	}
	t.Run("no-pods", func(t *testing.T) {
		_, gw, ref := liveGatewayFixture(t)
		st, err := gw.GatewayStatus(context.Background(), ref)
		if err != nil {
			t.Fatal(err)
		}
		if st.Ready {
			t.Fatal("Ready=true with no pods")
		}
	})
}

// F3: the model backend creates, owns, keeps, and deletes the client key Secret.
func TestW4P10_F3_ClientKeySecretLifecycle(t *testing.T) {
	cs, gw, ref := liveGatewayFixture(t)
	ns := k8smodel.DefaultGatewayNamespace
	name := k8smodel.ClientKeySecretNameFor(ref)
	sec, err := cs.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("client key Secret not created: %v", err)
	}
	key := string(sec.Data[k8smodel.ClientAPIKeySecretKey])
	if len(key) < 40 {
		t.Fatalf("client key too short: %d", len(key))
	}
	if sec.Labels[k8smodel.LabelClientKeyManaged] != "true" || sec.Labels["app.kubernetes.io/managed-by"] == "" {
		t.Fatalf("missing ownership labels: %v", sec.Labels)
	}
	dep, _ := cs.AppsV1().Deployments(ns).Get(context.Background(), k8smodel.ResourceName(ref), metav1.GetOptions{})
	found := false
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		if e.Name == k8smodel.ClientAPIKeyEnvVar && e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name == name {
			found = true
		}
	}
	if !found {
		t.Fatal("deployment does not reference the per-workload client key Secret")
	}

	// Idempotent: re-reconcile keeps the same key (no silent rotation).
	if _, err := gw.ReconcileGateway(context.Background(), testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	sec2, _ := cs.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	if string(sec2.Data[k8smodel.ClientAPIKeySecretKey]) != key {
		t.Fatal("client key rotated on idempotent reconcile")
	}

	// Never in status, message, or errors.
	st, _ := gw.GatewayStatus(context.Background(), ref)
	if strings.Contains(st.Message+st.Endpoint+strings.Join(st.Warnings, ","), key) {
		t.Fatal("client key leaked into status")
	}

	if err := gw.DeleteGateway(context.Background(), ref, backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{}); err == nil {
		t.Fatal("client key Secret not deleted on teardown")
	}
}

// F3 negative: a pre-existing Secret not owned by KubeClaw (for example a
// planted known key) is never adopted; reconcile fails closed.
func TestW4P10_F3_RefusesForeignClientKeySecret(t *testing.T) {
	cs := fake.NewSimpleClientset()
	desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
	ref := backend.WorkloadRefFromIntent(desired)
	planted := "attacker-known-key"
	_, err := cs.CoreV1().Secrets(k8smodel.DefaultGatewayNamespace).Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: k8smodel.ClientKeySecretNameFor(ref), Namespace: k8smodel.DefaultGatewayNamespace},
		Data:       map[string][]byte{k8smodel.ClientAPIKeySecretKey: []byte(planted)},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ap, _ := k8smodel.NewClientSetApplier(cs)
	gw, _ := k8smodel.New(k8smodel.Options{Applier: ap})
	_, err = gw.ReconcileGateway(context.Background(), desired, backend.ApplyOptions{})
	if err == nil {
		t.Fatal("expected reconcile to refuse a foreign client key Secret")
	}
	if strings.Contains(err.Error(), planted) {
		t.Fatal("error leaked Secret value")
	}
	// Teardown must not delete a Secret it does not own.
	_ = gw.DeleteGateway(context.Background(), ref, backend.DeleteOptions{})
	if _, err := cs.CoreV1().Secrets(k8smodel.DefaultGatewayNamespace).Get(context.Background(), k8smodel.ClientKeySecretNameFor(ref), metav1.GetOptions{}); err != nil {
		t.Fatal("teardown deleted a Secret it does not own")
	}
}

func setExpression(cfg *k8smodel.AgentgatewayConfig, expr string) {
	for i := range cfg.Binds {
		for j := range cfg.Binds[i].Listeners {
			for k := range cfg.Binds[i].Listeners[j].Routes {
				r := &cfg.Binds[i].Listeners[j].Routes[k]
				if r.Policies != nil && r.Policies.APIKey != nil && r.Policies.APIKey.Location != nil {
					r.Policies.APIKey.Location.Expression = expr
				}
			}
		}
	}
}

// F9 runtime: run the pinned binary with the rendered config and check the
// request matrix (strict key auth via both headers, model allowlist).
// Opt-in: KUBECLAW_AGENTGATEWAY_VALIDATE=1.
func TestW4P10_F9_RealAgentgatewayRuntimeMatrix(t *testing.T) {
	if os.Getenv("KUBECLAW_AGENTGATEWAY_VALIDATE") != "1" {
		t.Skip("set KUBECLAW_AGENTGATEWAY_VALIDATE=1 to run the real agentgateway binary")
	}
	// Upstream points at a closed port: an authorized, allowed request reaches
	// the upstream stage and fails with 503; everything else is denied first.
	_, raw, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"),
		k8smodel.RenderOptions{CustomAnthropicBaseURL: "https://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	name := "kubeclaw-agw-matrix-" + strconv.Itoa(os.Getpid())
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::8080",
		"-v", dir+":/cfg:ro", "-e", k8smodel.ClientAPIKeyEnvVar+"=good-client-key", "-e", "ANTHROPIC_API_KEY=dummy",
		k8smodel.DefaultAgentgatewayImage, "-f", "/cfg/config.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	portOut, err := exec.Command("docker", "port", name, "8080/tcp").Output()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + strings.TrimSpace(strings.Split(string(portOut), "\n")[0]) + "/v1/messages"
	do := func(hdr map[string]string, model string) int {
		body := `{"model":"` + model + `","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`
		req, _ := http.NewRequest(http.MethodPost, base, strings.NewReader(body))
		req.Header.Set("content-type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return -1
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(15 * time.Second)
	for do(nil, "claude-sonnet") == -1 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	cases := []struct {
		name  string
		hdr   map[string]string
		model string
		want  int
	}{
		{"no-key", nil, "claude-sonnet", 401},
		{"wrong-x-api-key", map[string]string{"x-api-key": "wrong"}, "claude-sonnet", 401},
		{"wrong-bearer", map[string]string{"authorization": "Bearer wrong"}, "claude-sonnet", 401},
		{"basic-not-bearer", map[string]string{"authorization": "Basic good-client-key"}, "claude-sonnet", 401},
		{"x-api-key-allowed", map[string]string{"x-api-key": "good-client-key"}, "claude-sonnet", 503},
		{"bearer-allowed", map[string]string{"authorization": "Bearer good-client-key"}, "claude-sonnet", 503},
		{"disallowed-model", map[string]string{"x-api-key": "good-client-key"}, "claude-opus", 403},
	}
	for _, tc := range cases {
		if got := do(tc.hdr, tc.model); got != tc.want {
			t.Errorf("%s: status %d want %d", tc.name, got, tc.want)
		}
	}
}
