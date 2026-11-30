package install_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/install/preflight"
	"github.com/iMerica/kubeclaw/internal/install/secrets"
	"github.com/iMerica/kubeclaw/internal/uninstall"
	"github.com/iMerica/kubeclaw/internal/upgrade"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", "..", ".."))
}

func buildArchive(t *testing.T, binPath, outTarGz string) string {
	t.Helper()
	raw, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	f, err := os.Create(outTarGz)
	if err != nil {
		t.Fatalf("create archive: %v", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "kubeclaw",
		Mode: 0o755,
		Size: int64(len(raw)),
	}); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(raw); err != nil {
		t.Fatalf("write tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}

	archiveBytes, err := os.ReadFile(outTarGz)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	sum := sha256.Sum256(archiveBytes)
	return hex.EncodeToString(sum[:])
}

func TestWebBootstrapperVerifiedAndFailClosed(t *testing.T) {
	root := repoRoot(t)
	tmp := t.TempDir()

	// Build real kubeclaw CLI binary.
	binPath := filepath.Join(tmp, "kubeclaw")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/kubeclaw")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/kubeclaw failed: %v\n%s", err, string(out))
	}

	ver := "v0.1.0-gate"
	relDir := filepath.Join(tmp, "releases", ver)
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatalf("mkdir release dir: %v", err)
	}

	archiveName := fmt.Sprintf("kubeclaw_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archivePath := filepath.Join(relDir, archiveName)
	sha := buildArchive(t, binPath, archivePath)
	checksumsPath := filepath.Join(relDir, "checksums.txt")
	if err := os.WriteFile(checksumsPath, []byte(fmt.Sprintf("%s  %s\n", sha, archiveName)), 0o644); err != nil {
		t.Fatalf("write checksums: %v", err)
	}

	installDir := filepath.Join(tmp, "bin")
	webInstall := filepath.Join(root, "scripts", "web-install.sh")
	cmd := exec.Command("bash", webInstall, "--version", ver, "--install-dir", installDir)
	cmd.Env = append(os.Environ(), "KUBECLAW_RELEASE_BASE_URL=file://"+filepath.Join(tmp, "releases"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("web-install.sh failed: %v\n%s", err, string(out))
	}

	installedBin := filepath.Join(installDir, "kubeclaw")
	// Verify installed binary runs upgrade --dry-run and uninstall --dry-run.
	manifestPath := filepath.Join(root, "deploy", "dependencies", "compatibility-manifest.yaml")
	if out, err := exec.Command(installedBin, "upgrade", "--manifest", manifestPath, "--dry-run").CombinedOutput(); err != nil {
		t.Fatalf("installed kubeclaw upgrade --dry-run failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(installedBin, "uninstall", "--dry-run").CombinedOutput(); err != nil {
		t.Fatalf("installed kubeclaw uninstall --dry-run failed: %v\n%s", err, string(out))
	}

	// Negative test: tampered archive must fail closed and not install.
	f, err := os.OpenFile(archivePath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open archive to tamper: %v", err)
	}
	_, _ = f.WriteString("tampered")
	_ = f.Close()

	tamperedDir := filepath.Join(tmp, "bin-tampered")
	bad := exec.Command("bash", webInstall, "--version", ver, "--install-dir", tamperedDir)
	bad.Env = append(os.Environ(), "KUBECLAW_RELEASE_BASE_URL=file://"+filepath.Join(tmp, "releases"))
	out, err := bad.CombinedOutput()
	if err == nil {
		t.Fatalf("expected tampered archive to fail closed, but succeeded:\n%s", string(out))
	}
	if !strings.Contains(string(out), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got:\n%s", string(out))
	}
	if _, statErr := os.Stat(filepath.Join(tamperedDir, "kubeclaw")); !os.IsNotExist(statErr) {
		t.Fatalf("tampered binary must not be installed")
	}
}

func newSupportedCluster() (*fake.Clientset, *fakediscovery.FakeDiscovery) {
	client := fake.NewSimpleClientset(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
			Status: corev1.NodeStatus{
				NodeInfo: corev1.NodeSystemInfo{Architecture: "arm64", OperatingSystem: "linux"},
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				},
			},
		},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kindnet", Namespace: "kube-system"}},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "gvisor"}, Handler: "runsc"},
		&storagev1.StorageClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "standard",
				Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"},
			},
		},
	)
	client.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		r := action.(k8stesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = true
		return true, r, nil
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
			APIResources: []metav1.APIResource{{Kind: "NetworkPolicy", Name: "networkpolicies"}},
		},
	}
	return client, disc
}

type gateApplier struct {
	failOn   string
	versions map[string]string
}

func (a *gateApplier) Apply(_ context.Context, comp dependencies.Component, _, _ map[string]string) error {
	if a.failOn != "" && comp.Name == a.failOn {
		return errors.New("injected gate apply failure")
	}
	a.versions[comp.Name] = comp.Version
	return nil
}

func (a *gateApplier) RemoveComponent(_ context.Context, rec dependencies.OwnershipRecord) error {
	delete(a.versions, rec.Component)
	return nil
}

type gateProtector struct{ suspended, resumed int }

func (p *gateProtector) CheckpointAndSuspend(_ context.Context) (string, error) {
	p.suspended++
	return "gate-snap-1", nil
}

func (p *gateProtector) Resume(_ context.Context, _ string) error {
	p.resumed++
	return nil
}

type gateDataCleaner struct{ deleted bool }

func (c *gateDataCleaner) DeleteDurableData(_ context.Context) ([]string, error) {
	c.deleted = true
	return []string{"workspace-pvc", "openclaw-state-pvc"}, nil
}

func TestFreshClusterInstallPreflightSecretsUpgradeUninstallGate(t *testing.T) {
	ctx := context.Background()
	root := repoRoot(t)

	// 1. Read-only preflight passes on supported cluster and fails closed on missing gVisor.
	client, disc := newSupportedCluster()
	checker := preflight.NewChecker(preflight.NewKubeProbe(client, disc), preflight.Options{})
	rep, err := checker.Run(ctx)
	if err != nil || !rep.Ready {
		t.Fatalf("expected supported cluster preflight Ready, err=%v\n%s", err, rep.Summary())
	}

	badClient, badDisc := newSupportedCluster()
	_ = badClient.NodeV1().RuntimeClasses().Delete(ctx, "gvisor", metav1.DeleteOptions{})
	if _, err := preflight.NewChecker(preflight.NewKubeProbe(badClient, badDisc), preflight.Options{}).Run(ctx); !errors.Is(err, preflight.ErrPreflightBlocked) {
		t.Fatalf("expected missing gVisor to fail closed, got %v", err)
	}

	// 2. Pinned dependency install + idempotent convergence.
	manifest, err := dependencies.LoadManifest(filepath.Join(root, "deploy", "dependencies", "compatibility-manifest.yaml"))
	if err != nil {
		t.Fatalf("load compatibility manifest: %v", err)
	}
	store := dependencies.NewKubeRecordStore(client, "", "")
	applier := &gateApplier{versions: map[string]string{}}
	inst := dependencies.NewInstaller(applier, store)

	r1, err := inst.Install(ctx, manifest)
	if err != nil || !r1.Converged || len(r1.Applied) != 6 {
		t.Fatalf("initial install failed: err=%v rep=%+v", err, r1)
	}
	r2, err := inst.Install(ctx, manifest)
	if err != nil || !r2.Converged || len(r2.Applied) != 0 || len(r2.Unchanged) != 6 {
		t.Fatalf("repeat install did not converge idempotently: err=%v rep=%+v", err, r2)
	}

	// 3. Secure secret bootstrap (ref-only persistence, zero log leakage).
	var logBuf bytes.Buffer
	const canary = "sk-gate-canary-secret-555"
	sb := secrets.NewBootstrapper(client, &logBuf)
	sRes, err := sb.Bootstrap(ctx, []secrets.SecretInput{
		{
			RefName:    "anthropic",
			Namespace:  "kubeclaw-model-gateway",
			SecretName: "anthropic-api-key",
			Key:        "api-key",
			Source:     secrets.SourceStdin,
			Reader:     strings.NewReader(canary + "\n"),
		},
		{
			RefName:    "gateway-auth",
			Namespace:  "kubeclaw-system",
			SecretName: "gateway-auth-token",
			Key:        "token",
			Source:     secrets.SourceGenerated,
		},
	})
	if err != nil || len(sRes.Refs) != 2 {
		t.Fatalf("secret bootstrap failed: err=%v res=%+v", err, sRes)
	}
	persisted, _ := json.Marshal(sRes)
	if strings.Contains(logBuf.String(), canary) || strings.Contains(string(persisted), canary) {
		t.Fatalf("secret canary leaked in logs or persisted config")
	}

	// 4. Upgrade + automatic rollback on failure.
	next := manifest
	next.Metadata.Name = "kubeclaw-production-dependencies-next"
	next.Spec.OpenClaw.Version = "2026.6.11"
	next.Spec.OpenClaw.Image = "ghcr.io/openclaw/openclaw:2026.6.11@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	history := upgrade.NewKubeHistoryStore(client, "", "")
	_ = history.SaveCurrent(ctx, manifest)
	protector := &gateProtector{}
	orch := upgrade.NewOrchestrator(applier, store, history, protector)

	uRes, err := orch.Upgrade(ctx, next)
	if err != nil || len(uRes.Upgraded) != 1 || uRes.Upgraded[0] != "openclaw" {
		t.Fatalf("upgrade failed: err=%v res=%+v", err, uRes)
	}
	rbRes, err := orch.Rollback(ctx)
	if err != nil || len(rbRes.Upgraded) != 1 || applier.versions["openclaw"] != "2026.6.10" {
		t.Fatalf("rollback failed: err=%v res=%+v versions=%+v", err, rbRes, applier.versions)
	}

	// 5. Uninstall preserves durable data by default, leaves 0 orphans, and requires explicit confirmation for data deletion.
	cleaner := &gateDataCleaner{}
	uninst := uninstall.NewUninstaller(store, applier, cleaner)
	if _, err := uninst.Uninstall(ctx, uninstall.Options{DeleteDurableData: true, Confirmation: "wrong"}); !errors.Is(err, uninstall.ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired, got %v", err)
	}
	unRep, err := uninst.Uninstall(ctx, uninstall.Options{})
	if err != nil || !unRep.DurableDataRetained || cleaner.deleted || unRep.OrphansRemaining != 0 || len(applier.versions) != 0 {
		t.Fatalf("default uninstall failed: err=%v rep=%+v versions=%+v", err, unRep, applier.versions)
	}
}
