package tools

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// B11 superseded by ADR-015: no broker secret is bound at all (sbx substitutes only headers,
// which OpenClaw cannot send), so no localhost-wide substitution exists.
func TestW3P07B11BrokerSecretHostIsLocalhostOnly(t *testing.T) {
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	if _, err := m.Reconcile(context.Background(), testToolsIntent("b11", false, false, true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.calls {
		if len(c.Args) > 1 && c.Args[0] == "secret" && c.Args[1] == "set-custom" {
			t.Fatalf("broker secret bound: %v", c.Args)
		}
	}
}

// B8: Delete removes the managed <base>/<sb>/tools directory.
func TestW3P07B8DeleteRemovesToolsDir(t *testing.T) {
	base := t.TempDir()
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: base, Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	in := testToolsIntent("b8", false, false, true)
	ref := backend.WorkloadRefFromIntent(in)
	sb, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, sb, "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SeccompProfileFileName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(context.Background(), ref, backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("tools dir still present: %v", err)
	}
	// Idempotent when already gone.
	if err := m.removeManagedToolsDir(sb); err != nil {
		t.Fatal(err)
	}
}

// B8 negatives: symlinked sandbox or tools dirs are never followed; a caller-supplied
// SeccompHostPath is not managed; invalid sandbox names are rejected.
func TestW3P07B8DeleteNoSymlinkFollow(t *testing.T) {
	outside := t.TempDir()
	marker := filepath.Join(outside, "tools", "keep")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("sandbox dir symlink", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(base, "kubeclaw-default-x")); err != nil {
			t.Fatal(err)
		}
		m := NewManager(Config{BaseDir: base, Runner: &fakeToolsRunner{}})
		if err := m.removeManagedToolsDir("kubeclaw-default-x"); err == nil {
			t.Fatal("symlinked sandbox dir accepted")
		}
	})
	t.Run("tools dir symlink", func(t *testing.T) {
		base := t.TempDir()
		if err := os.MkdirAll(filepath.Join(base, "kubeclaw-default-x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "tools"), filepath.Join(base, "kubeclaw-default-x", "tools")); err != nil {
			t.Fatal(err)
		}
		m := NewManager(Config{BaseDir: base, Runner: &fakeToolsRunner{}})
		if err := m.removeManagedToolsDir("kubeclaw-default-x"); err == nil {
			t.Fatal("symlinked tools dir accepted")
		}
	})
	t.Run("nested symlink not traversed", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "kubeclaw-default-x", "tools")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "tools"), filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		m := NewManager(Config{BaseDir: base, Runner: &fakeToolsRunner{}})
		if err := m.removeManagedToolsDir("kubeclaw-default-x"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("tools dir not removed")
		}
	})
	t.Run("traversal name", func(t *testing.T) {
		m := NewManager(Config{BaseDir: t.TempDir(), Runner: &fakeToolsRunner{}})
		for _, n := range []string{"..", "../x", "a/b", ""} {
			if err := m.removeManagedToolsDir(n); err == nil {
				t.Fatalf("name %q accepted", n)
			}
		}
	})
	t.Run("custom seccomp path untouched", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "kubeclaw-default-x", "tools")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		m := NewManager(Config{BaseDir: base, SeccompHostPath: filepath.Join(dir, SeccompProfileFileName), Runner: &fakeToolsRunner{}})
		if err := m.removeManagedToolsDir("kubeclaw-default-x"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); err != nil {
			t.Fatal("caller-managed dir removed")
		}
	})
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("outside marker removed: %v", err)
	}
}
