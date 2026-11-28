package main

import (
	"bytes"
	"os"
	"regexp"
	"testing"

	"github.com/spf13/cobra"
)

var backendWords = regexp.MustCompile(`(?i)docker|\bsbx\b|cilium|substrate`)

func TestPolicyCommandsBackendNeutral(t *testing.T) {
	for _, c := range []*cobra.Command{allowCmd, denyCmd, policyCmd, policyListCmd, policyCheckCmd} {
		var b bytes.Buffer
		c.SetOut(&b)
		c.SetErr(&b)
		if err := c.Help(); err != nil {
			t.Fatal(err)
		}
		if m := backendWords.FindString(b.String()); m != "" {
			t.Fatalf("%s help mentions %q", c.Name(), m)
		}
	}
	for _, p := range []string{"../../internal/cli/policy/copy.go", "allow.go", "deny.go", "policy.go"} {
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if m := backendWords.FindString(string(src)); m != "" {
			t.Fatalf("%s mentions %q", p, m)
		}
	}
}
