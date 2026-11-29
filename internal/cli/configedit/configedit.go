// Package configedit edits a KubeClaw config file in place without dropping
// comments, key order or untouched formatting. Every edit is re-validated for
// the file's runtime target before it is written atomically.
package configedit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
)

// Exit codes (ADR-013).
const (
	ExitInvalid    = 1
	ExitCapability = 2
)

// ExitError carries the process exit code for a failed command.
type ExitError struct {
	Code int
	Msg  string
	Err  error
}

func (e *ExitError) Error() string { return e.Msg }
func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode implements the exit-code contract read by main.
func (e *ExitError) ExitCode() int { return e.Code }

// Fail returns an ExitError.
func Fail(code int, msg string, err error) error { return &ExitError{Code: code, Msg: msg, Err: err} }

// IsCapability reports whether err is a fail-closed capability rejection.
func IsCapability(err error) bool {
	var ve *v1alpha1.CapabilityError
	return errors.Is(err, intent.ErrCapability) || errors.Is(err, schema.ErrCapability) ||
		errors.Is(err, credential.ErrCapability) || errors.As(err, &ve)
}

// Doc is a parsed config file that keeps its YAML node tree.
type Doc struct {
	Path string
	root *yaml.Node
	mode os.FileMode
}

// Load reads path and returns the node tree. It does not validate.
func Load(path string) (*Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config is not a YAML mapping")
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return &Doc{Path: path, root: &root, mode: mode}, nil
}

func child(m *yaml.Node, key string) (int, *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i, m.Content[i+1]
		}
	}
	return -1, nil
}

// mapping walks path, creating missing mappings.
func (d *Doc) mapping(path []string) (*yaml.Node, error) {
	n := d.root.Content[0]
	for _, k := range path {
		_, c := child(n, k)
		if c == nil {
			c = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, c)
		}
		if c.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%v is not a mapping", path)
		}
		n = c
	}
	return n, nil
}

// Set replaces (or adds) the value at path. A replaced value keeps the key's comments.
func (d *Doc) Set(path []string, value any) error {
	if len(path) == 0 {
		return errors.New("empty path")
	}
	parent, err := d.mapping(path[:len(path)-1])
	if err != nil {
		return err
	}
	var v yaml.Node
	if err := v.Encode(value); err != nil {
		return err
	}
	key := path[len(path)-1]
	if i, old := child(parent, key); old != nil {
		v.HeadComment, v.LineComment, v.FootComment = old.HeadComment, old.LineComment, old.FootComment
		parent.Content[i+1] = &v
		return nil
	}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &v)
	return nil
}

// Delete removes the key at path. It reports whether the key existed.
func (d *Doc) Delete(path []string) bool {
	n := d.root.Content[0]
	for _, k := range path[:len(path)-1] {
		_, c := child(n, k)
		if c == nil || c.Kind != yaml.MappingNode {
			return false
		}
		n = c
	}
	i, c := child(n, path[len(path)-1])
	if c == nil {
		return false
	}
	n.Content = append(n.Content[:i], n.Content[i+2:]...)
	return true
}

// Bytes encodes the node tree with 2-space indent.
func (d *Doc) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d.root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decode parses and normalizes the current tree for its runtime target.
// Capability rejections are returned as-is (see IsCapability).
func (d *Doc) Decode() (*v1alpha1.OpenClaw, *intent.OpenClawIntent, error) {
	b, err := d.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return Check(b)
}

// Check loads, validates and normalizes config bytes.
func Check(b []byte) (*v1alpha1.OpenClaw, *intent.OpenClawIntent, error) {
	oc, err := configfile.LoadBytes(b)
	if err != nil {
		return nil, nil, err
	}
	if err := configfile.Validate(oc); err != nil {
		return oc, nil, err
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		return oc, nil, err
	}
	return oc, in, nil
}

// Write writes the tree atomically, keeping the file mode.
func (d *Doc) Write() error {
	b, err := d.Bytes()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(d.Path), ".kubeclaw-*.yaml")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(d.mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, d.Path)
}
