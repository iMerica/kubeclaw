package configedit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetDeleteKeepsCommentsAndMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	in := "# top\na:\n  # keep b\n  b: 1 # inline\n  c: 2\n"
	if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Set([]string{"a", "b"}, 5); err != nil {
		t.Fatal(err)
	}
	if err := d.Set([]string{"x", "y"}, "z"); err != nil {
		t.Fatal(err)
	}
	if !d.Delete([]string{"a", "c"}) || d.Delete([]string{"a", "nope"}) || d.Delete([]string{"q", "r"}) {
		t.Fatal("delete")
	}
	if err := d.Write(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	for _, want := range []string{"# top", "# keep b", "b: 5 # inline", "y: z"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "c: 2") {
		t.Error("c not deleted")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := d.Set([]string{"a", "b", "deeper"}, 1); err == nil {
		t.Error("set through scalar should fail")
	}
}

func TestLoadRejectsNonMapping(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(p, []byte("- a\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("want error")
	}
}
