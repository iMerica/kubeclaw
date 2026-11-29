package rbac_test

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

type k8sRBACDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Rules []struct {
		APIGroups []string `yaml:"apiGroups"`
		Resources []string `yaml:"resources"`
		Verbs     []string `yaml:"verbs"`
	} `yaml:"rules"`
	RoleRef struct {
		Kind string `yaml:"kind"`
		Name string `yaml:"name"`
	} `yaml:"roleRef"`
}

func TestRBACManifests_LeastPrivilege(t *testing.T) {
	root := repoRoot(t)
	roots := []string{
		filepath.Join(root, "config", "rbac"),
		filepath.Join(root, "deploy"),
	}

	var rbacDocs int
	for _, dir := range roots {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			for {
				var doc k8sRBACDoc
				if err := dec.Decode(&doc); err != nil {
					if err == io.EOF {
						break
					}
					return err
				}
				switch doc.Kind {
				case "ClusterRole", "Role":
					rbacDocs++
					for i, rule := range doc.Rules {
						for _, v := range rule.Verbs {
							if v == "*" {
								t.Errorf("%s (%s/%s rule %d): wildcard verb '*' violates least-privilege", rel, doc.Kind, doc.Metadata.Name, i)
							}
						}
						for _, r := range rule.Resources {
							if r == "*" {
								t.Errorf("%s (%s/%s rule %d): wildcard resource '*' violates least-privilege", rel, doc.Kind, doc.Metadata.Name, i)
							}
						}
						if doc.Kind == "ClusterRole" {
							for _, r := range rule.Resources {
								if r == "secrets" {
									for _, v := range rule.Verbs {
										if v == "list" || v == "watch" {
											t.Errorf("%s (ClusterRole/%s rule %d): cluster-wide secrets %q violates least-privilege", rel, doc.Metadata.Name, i, v)
										}
									}
								}
							}
						}
					}
				case "ClusterRoleBinding", "RoleBinding":
					rbacDocs++
					if doc.RoleRef.Name == "cluster-admin" {
						t.Errorf("%s (%s/%s): binding to cluster-admin is forbidden", rel, doc.Kind, doc.Metadata.Name)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	if rbacDocs == 0 {
		t.Fatal("expected at least one RBAC manifest under config/rbac/ or deploy/")
	}
}

func TestCIWorkflows_LeastPrivilegePermissions(t *testing.T) {
	root := repoRoot(t)
	for _, name := range []string{"ci.yaml", "ci-go.yaml"} {
		path := filepath.Join(root, ".github", "workflows", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var doc struct {
			Permissions map[string]string `yaml:"permissions"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if doc.Permissions["contents"] != "read" || len(doc.Permissions) != 1 {
			t.Errorf(".github/workflows/%s permissions = %v, want {contents: read}", name, doc.Permissions)
		}
	}
}
