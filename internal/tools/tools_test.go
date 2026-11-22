package tools

import (
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func boolPtr(v bool) *bool { return &v }

func TestNormalizeToolsDefaults(t *testing.T) {
	got, err := NormalizeTools(v1alpha1.ToolsSpec{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Shell || !got.Browser || !got.Git {
		t.Fatalf("expected all tools enabled by default, got %+v", got)
	}
	if got.BrowserPolicy == nil {
		t.Fatal("expected BrowserPolicy when Browser=true")
	}
	if err := ValidateBrowserIsolationPolicy(*got.BrowserPolicy); err != nil {
		t.Fatalf("default BrowserPolicy failed validation: %v", err)
	}
}

func TestNormalizeToolsDisabled(t *testing.T) {
	got, err := NormalizeTools(v1alpha1.ToolsSpec{
		Shell:   boolPtr(false),
		Browser: boolPtr(false),
		Git:     boolPtr(false),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Shell || got.Browser || got.Git {
		t.Fatalf("expected all tools disabled, got %+v", got)
	}
	if got.BrowserPolicy != nil {
		t.Fatalf("expected nil BrowserPolicy when Browser=false, got %+v", got.BrowserPolicy)
	}
}

func TestValidateBrowserIsolationPolicyRejectsViolations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BrowserIsolationPolicy)
	}{
		{name: "shared sandbox", mutate: func(p *BrowserIsolationPolicy) { p.SeparateSandbox = false }},
		{name: "workspace access", mutate: func(p *BrowserIsolationPolicy) { p.WorkspaceAccess = true }},
		{name: "state access", mutate: func(p *BrowserIsolationPolicy) { p.StateAccess = true }},
		{name: "credential access", mutate: func(p *BrowserIsolationPolicy) { p.CredentialAccess = true }},
		{name: "allow no-sandbox", mutate: func(p *BrowserIsolationPolicy) { p.AllowNoSandbox = true }},
		{name: "writable rootfs", mutate: func(p *BrowserIsolationPolicy) { p.ReadOnlyRootFilesystem = false }},
		{name: "allow root", mutate: func(p *BrowserIsolationPolicy) { p.RunAsNonRoot = false }},
		{name: "keep capabilities", mutate: func(p *BrowserIsolationPolicy) { p.DropAllCapabilities = false }},
		{name: "privilege escalation", mutate: func(p *BrowserIsolationPolicy) { p.AllowPrivilegeEscalation = true }},
		{name: "service account token", mutate: func(p *BrowserIsolationPolicy) { p.AutomountServiceAccountToken = true }},
		{name: "bypass network policy", mutate: func(p *BrowserIsolationPolicy) { p.EgressFollowsNetworkPolicy = false }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultBrowserIsolationPolicy()
			tc.mutate(&p)
			if err := ValidateBrowserIsolationPolicy(p); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
