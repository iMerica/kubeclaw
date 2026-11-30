package preflight

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
	"github.com/iMerica/kubeclaw/internal/intent"
	oceprod "github.com/iMerica/kubeclaw/internal/oce/production"
)

func TestCheckOCECompatibilityPreflight(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := dependencies.LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	commit := m.Spec.OpenClawEnterprise.Commit

	if err := CheckOCECompatibility(m, intent.TargetLocal, commit, "v1", ""); err != nil {
		t.Fatalf("local preflight failed: %v", err)
	}
	if err := CheckOCECompatibility(m, intent.TargetKubernetes, commit, "v1", "kubeclaw-gvisor"); err != nil {
		t.Fatalf("prod preflight failed: %v", err)
	}
	if err := CheckOCECompatibility(m, intent.TargetKubernetes, commit, "v1", "openshell"); !errors.Is(err, oceprod.ErrUnsupportedDriverComposition) {
		t.Fatalf("expected ErrUnsupportedDriverComposition, got %v", err)
	}
	if err := CheckOCECompatibility(m, intent.TargetKubernetes, "0000000000000000000000000000000000000000", "v1", ""); !errors.Is(err, dependencies.ErrVersionSkew) {
		t.Fatalf("expected ErrVersionSkew, got %v", err)
	}
}
