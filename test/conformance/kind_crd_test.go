package conformance_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestKindCRDValidation_OpenClaw verifies that the frozen OpenClaw CRD is
// installed on the active kind cluster, accepts the canonical production
// example via server-side dry-run, and rejects an invalid OpenClaw spec
// (fail-closed schema enforcement).
//
// Gated by KUBECLAW_KIND_CRD_CHECK=1 (run by the kind-controller CI job).
func TestKindCRDValidation_OpenClaw(t *testing.T) {
	if os.Getenv("KUBECLAW_KIND_CRD_CHECK") != "1" {
		t.Skip("set KUBECLAW_KIND_CRD_CHECK=1 to run kind API-server CRD validation")
	}

	root := repoRoot(t)
	crdPath := filepath.Join(root, "config", "crd", "bases")
	prodExample := filepath.Join(root, "examples", "kubeclaw.production.yaml")

	runKubectl := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command("kubectl", args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		return out.String(), err
	}

	t.Run("CRDInstalledAndEstablished", func(t *testing.T) {
		if out, err := runKubectl("", "apply", "-f", crdPath); err != nil {
			t.Fatalf("kubectl apply CRD failed: %v\n%s", err, out)
		}
		if out, err := runKubectl("", "wait", "--for=condition=Established", "--timeout=60s", "crd/openclaws.kubeclaw.ai", "crd/kubeclawworkloads.kubeclaw.ai"); err != nil {
			t.Fatalf("CRD not established: %v\n%s", err, out)
		}
	})

	t.Run("CanonicalProductionExampleAccepted", func(t *testing.T) {
		out, err := runKubectl("", "apply", "--dry-run=server", "-f", prodExample)
		if err != nil {
			t.Fatalf("expected canonical production example to pass server dry-run, got %v\n%s", err, out)
		}
	})

	t.Run("InvalidRuntimeTargetRejected", func(t *testing.T) {
		invalidManifest := `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: invalid-ci-probe
spec:
  runtime:
    target: unsupported-target
  model:
    provider: anthropic
    model: claude-sonnet
`
		out, err := runKubectl(invalidManifest, "apply", "--dry-run=server", "-f", "-")
		if err == nil {
			t.Fatalf("expected invalid runtime.target to be rejected by CRD schema, but server accepted it:\n%s", out)
		}
	})
}
