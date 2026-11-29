package supplychain_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/install/dependencies"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

var (
	imageLineRe = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*["']?([^\s"']+)["']?\s*$`)
	digestRefRe = regexp.MustCompile(`@sha256:[a-f0-9]{64}$`)
	latestTagRe = regexp.MustCompile(`(?i)(^latest$|:latest(?:@|$))`)
)

func TestCompatibilityManifest_AllImagesPinnedByDigest(t *testing.T) {
	path := filepath.Join(repoRoot(t), "deploy", "dependencies", "compatibility-manifest.yaml")
	m, err := dependencies.LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest(%s) failed: %v", path, err)
	}
	comps := m.Components()
	if len(comps) == 0 {
		t.Fatal("expected non-empty compatibility manifest components")
	}
	for _, c := range comps {
		if latestTagRe.MatchString(c.Version) {
			t.Errorf("component %q uses mutable :latest version %q", c.Name, c.Version)
		}
		if c.Digest == "" {
			t.Errorf("component %q is missing top-level digest", c.Name)
		}
		for k, ref := range c.Artifacts {
			if latestTagRe.MatchString(ref) {
				t.Errorf("component %q artifact %q uses mutable :latest ref %q", c.Name, k, ref)
			}
			if strings.Contains(ref, "/") && !digestRefRe.MatchString(ref) {
				t.Errorf("component %q artifact %q ref %q is not pinned with @sha256:<64hex>", c.Name, k, ref)
			}
		}
	}
}

func TestDeployManifests_NoUnpinnedImagesOrInsecureBaselineDefaults(t *testing.T) {
	root := repoRoot(t)
	deployDir := filepath.Join(root, "deploy")

	forbiddenPatterns := []struct {
		name    string
		pattern string
	}{
		{"chromium --no-sandbox", "--no-sandbox"},
		{"disabled device auth", "dangerouslyDisableDeviceAuth: true"},
		{"insecure changeme default", "changeme"},
	}

	var scanned int
	err := filepath.WalkDir(deployDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
			return nil
		}
		if filepath.Base(path) == "compatibility-manifest.yaml" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		content := string(raw)
		rel, _ := filepath.Rel(root, path)

		for _, match := range imageLineRe.FindAllStringSubmatch(content, -1) {
			img := match[1]
			if latestTagRe.MatchString(img) {
				t.Errorf("%s: mutable :latest image reference %q", rel, img)
			}
			if !digestRefRe.MatchString(img) {
				t.Errorf("%s: image %q must be pinned by @sha256:<64hex> digest", rel, img)
			}
		}

		for _, fp := range forbiddenPatterns {
			if strings.Contains(content, fp.pattern) {
				t.Errorf("%s: contains forbidden baseline security debt %q (%s)", rel, fp.pattern, fp.name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk deploy/: %v", err)
	}
	if scanned == 0 {
		t.Fatal("expected at least one YAML manifest under deploy/")
	}
}

func TestReleaseVerification_ChecksumsSignaturesAndSBOMConfigured(t *testing.T) {
	root := repoRoot(t)

	verifyScript, err := os.ReadFile(filepath.Join(root, "release", "verify.sh"))
	if err != nil {
		t.Fatalf("read release/verify.sh: %v", err)
	}
	vs := string(verifyScript)
	for _, want := range []string{"sha256", "cosign", "sbom"} {
		if !strings.Contains(strings.ToLower(vs), want) {
			t.Errorf("release/verify.sh missing %q verification step", want)
		}
	}

	goreleaser, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatalf("read .goreleaser.yaml: %v", err)
	}
	gr := string(goreleaser)
	for _, want := range []string{"checksum:", "sboms:", "signs:"} {
		if !strings.Contains(gr, want) {
			t.Errorf(".goreleaser.yaml missing %q section", want)
		}
	}
}
