package conformance_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type workflowDoc struct {
	Name        string                 `yaml:"name"`
	On          map[string]any         `yaml:"on"`
	Permissions map[string]string      `yaml:"permissions"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Name     string         `yaml:"name"`
	If       string         `yaml:"if"`
	Strategy map[string]any `yaml:"strategy"`
}

func loadWorkflow(t *testing.T, relPath string) (workflowDoc, string) {
	t.Helper()
	full := filepath.Join(repoRoot(t), relPath)
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var doc workflowDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", relPath, err)
	}
	return doc, string(raw)
}

func TestCIWorkflows_DeterministicPRGatesAndScheduledLiveSuites(t *testing.T) {
	t.Run("ci-go.yaml has deterministic PR conformance matrix and kind-controller gate", func(t *testing.T) {
		doc, raw := loadWorkflow(t, ".github/workflows/ci-go.yaml")

		if doc.Permissions["contents"] != "read" || len(doc.Permissions) != 1 {
			t.Fatalf("ci-go.yaml permissions = %v, want least-privilege {contents: read}", doc.Permissions)
		}

		for _, trigger := range []string{"push", "pull_request", "workflow_dispatch"} {
			if _, ok := doc.On[trigger]; !ok {
				t.Fatalf("ci-go.yaml missing trigger %q", trigger)
			}
		}

		for _, jobID := range []string{"build", "lint", "test", "conformance", "kind-controller", "security", "goreleaser-check"} {
			if _, ok := doc.Jobs[jobID]; !ok {
				t.Fatalf("ci-go.yaml missing required PR job %q", jobID)
			}
		}

		if doc.Jobs["conformance"].Strategy == nil {
			t.Fatal("ci-go.yaml conformance job must define a matrix strategy")
		}
		if !strings.Contains(raw, "target: [local, kubernetes]") {
			t.Fatal("ci-go.yaml conformance matrix must cover both local and kubernetes targets")
		}
		if !strings.Contains(raw, "KUBECLAW_KIND_CRD_CHECK") {
			t.Fatal("ci-go.yaml kind-controller job must run KUBECLAW_KIND_CRD_CHECK=1")
		}
		if strings.Contains(raw, "KUBECLAW_LIVE_SBX") || strings.Contains(raw, "KUBECLAW_LIVE_KIND") {
			t.Fatal("ci-go.yaml required PR gates must remain deterministic and not run live external suites")
		}
	})

	t.Run("ci.yaml has shellcheck and visible scheduled live conformance jobs", func(t *testing.T) {
		doc, raw := loadWorkflow(t, ".github/workflows/ci.yaml")

		if doc.Permissions["contents"] != "read" || len(doc.Permissions) != 1 {
			t.Fatalf("ci.yaml permissions = %v, want least-privilege {contents: read}", doc.Permissions)
		}

		for _, trigger := range []string{"push", "pull_request", "schedule", "workflow_dispatch"} {
			if _, ok := doc.On[trigger]; !ok {
				t.Fatalf("ci.yaml missing trigger %q", trigger)
			}
		}

		for _, jobID := range []string{"shellcheck", "live-local-conformance", "live-production-conformance"} {
			if _, ok := doc.Jobs[jobID]; !ok {
				t.Fatalf("ci.yaml missing job %q", jobID)
			}
		}

		for _, jobID := range []string{"live-local-conformance", "live-production-conformance"} {
			cond := doc.Jobs[jobID].If
			if !strings.Contains(cond, "schedule") || !strings.Contains(cond, "workflow_dispatch") {
				t.Fatalf("ci.yaml job %q must be gated on schedule or workflow_dispatch, got if=%q", jobID, cond)
			}
		}

		if !strings.Contains(raw, "actions/upload-artifact@v4") {
			t.Fatal("ci.yaml scheduled live jobs must upload logs as visible workflow artifacts")
		}
		if !strings.Contains(raw, "KUBECLAW_LIVE_SBX") || !strings.Contains(raw, "KUBECLAW_LIVE_KIND") {
			t.Fatal("ci.yaml must wire KUBECLAW_LIVE_SBX and KUBECLAW_LIVE_KIND for scheduled suites")
		}
	})
}
