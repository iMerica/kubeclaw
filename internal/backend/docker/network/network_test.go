package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

type recordedCall struct {
	Bin  string
	Args []string
}

type fakeSBXRule struct {
	ID       string
	Sandbox  string
	Decision string
	Resource string
	Method   string
	Path     string
}

type fakePolicyRunner struct {
	mu sync.Mutex

	calls []recordedCall

	// Global baseline policy JSON returned for `sbx policy ls --no-input --json`.
	globalPolicyJSON string
	globalPolicyErr  error

	// Per-sandbox rules keyed by sandbox name.
	sandboxRules map[string][]fakeSBXRule
	nextID       int

	// Fault injection hooks.
	listSandboxErr error
	addRuleErr     error
	rmRuleErr      error

	// Include global baseline entries when listing `--sandbox <name>` to verify
	// our parser never mutates or prunes global baseline rules.
	includeGlobalInSandboxList bool
}

func newHealthyPolicyRunner() *fakePolicyRunner {
	return &fakePolicyRunner{
		globalPolicyJSON: `[
			{"name":"local-policy","type":"filesystem","decision":"allow","resource":"**","scope":"global","editable":false},
			{"name":"default-deny-all","type":"network","decision":"deny","resource":"**","scope":"global","editable":false}
		]`,
		sandboxRules:               make(map[string][]fakeSBXRule),
		includeGlobalInSandboxList: true,
	}
}

func (f *fakePolicyRunner) Run(_ context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, recordedCall{
		Bin:  spec.Bin,
		Args: slices.Clone(spec.Args),
	})

	// C-01 guard inside test fake: never allow shell execution or -c.
	base := strings.ToLower(spec.Bin)
	if base == "sh" || base == "bash" || base == "zsh" || strings.HasSuffix(base, "/sh") || strings.HasSuffix(base, "/bash") {
		return dockerruntime.CommandResult{ExitCode: 125}, fmt.Errorf("C-01 violation: shell %q invoked", spec.Bin)
	}
	if len(spec.Args) < 2 || spec.Args[0] != "policy" {
		return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("unexpected sbx args: %v", spec.Args)
	}

	switch spec.Args[1] {
	case "ls":
		// sbx v0.54.0 `policy ls [SANDBOX] [flags]` has NO --sandbox flag.
		if slices.Contains(spec.Args[2:], "--sandbox") {
			msg := "error: unknown flag: --sandbox"
			return dockerruntime.CommandResult{Stderr: []byte(msg), ExitCode: 1}, errors.New(msg)
		}
		sbxName := positionalArg(spec.Args[2:], map[string]bool{"--type": true})
		if sbxName == "" {
			if f.globalPolicyErr != nil {
				return dockerruntime.CommandResult{Stderr: []byte(f.globalPolicyErr.Error()), ExitCode: 1}, f.globalPolicyErr
			}
			return dockerruntime.CommandResult{Stdout: []byte(f.globalPolicyJSON)}, nil
		}
		if f.listSandboxErr != nil {
			return dockerruntime.CommandResult{Stderr: []byte(f.listSandboxErr.Error()), ExitCode: 1}, f.listSandboxErr
		}
		var entries []map[string]any
		if f.includeGlobalInSandboxList {
			entries = append(entries,
				map[string]any{"name": "local-policy", "type": "filesystem", "decision": "allow", "resource": "**", "scope": "global", "editable": false},
				map[string]any{"name": "default-deny-all", "type": "network", "decision": "deny", "resource": "**", "scope": "global", "editable": false},
			)
		}
		// Include another sandbox's rule to ensure parser strictly filters by sandboxName.
		for otherSbx, rules := range f.sandboxRules {
			if otherSbx == sbxName {
				continue
			}
			for _, r := range rules {
				entries = append(entries, map[string]any{
					"id":       r.ID,
					"sandbox":  otherSbx,
					"scope":    "sandbox",
					"type":     "network",
					"decision": r.Decision,
					"resource": r.Resource,
					"method":   r.Method,
					"path":     r.Path,
					"editable": true,
				})
			}
		}
		for _, r := range f.sandboxRules[sbxName] {
			entries = append(entries, map[string]any{
				"id":       r.ID,
				"sandbox":  sbxName,
				"scope":    "sandbox",
				"type":     "network",
				"decision": r.Decision,
				"resource": r.Resource,
				"method":   r.Method,
				"path":     r.Path,
				"editable": true,
			})
		}
		raw, _ := json.Marshal(entries)
		return dockerruntime.CommandResult{Stdout: raw}, nil

	case "allow", "deny":
		if f.addRuleErr != nil {
			return dockerruntime.CommandResult{Stderr: []byte(f.addRuleErr.Error()), ExitCode: 1}, f.addRuleErr
		}
		decision := spec.Args[1]
		if len(spec.Args) < 3 || spec.Args[2] != "network" {
			return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("expected 'policy %s network', got %v", decision, spec.Args)
		}
		sbxName := flagValue(spec.Args[3:], "--sandbox")
		if sbxName == "" {
			return dockerruntime.CommandResult{Stderr: []byte("missing --sandbox flag"), ExitCode: 1}, errors.New("global mutation forbidden")
		}
		method := flagValue(spec.Args[3:], "--method")
		path := flagValue(spec.Args[3:], "--path")
		resource := positionalArg(spec.Args[3:], map[string]bool{"--sandbox": true, "--method": true, "--path": true, "--query": true, "--protocol": true})
		if resource == "" {
			return dockerruntime.CommandResult{Stderr: []byte("missing network resource"), ExitCode: 1}, errors.New("missing resource")
		}

		// Simulate sbx same-scope opposite-decision conflict (W0-P03 §3).
		for _, existing := range f.sandboxRules[sbxName] {
			if existing.Resource == resource && existing.Method == method && existing.Path == path && existing.Decision != decision {
				msg := fmt.Sprintf("error: %s network rule: %s conflicts with existing %s rule %s for tcp", decision, resource, existing.Decision, existing.ID)
				return dockerruntime.CommandResult{Stderr: []byte(msg), ExitCode: 1}, errors.New(msg)
			}
			if existing.Resource == resource && existing.Method == method && existing.Path == path && existing.Decision == decision {
				return dockerruntime.CommandResult{Stderr: []byte("rule already exists"), ExitCode: 1}, errors.New("already exists")
			}
		}

		f.nextID++
		id := fmt.Sprintf("rule-%04d", f.nextID)
		f.sandboxRules[sbxName] = append(f.sandboxRules[sbxName], fakeSBXRule{
			ID:       id,
			Sandbox:  sbxName,
			Decision: decision,
			Resource: resource,
			Method:   method,
			Path:     path,
		})
		return dockerruntime.CommandResult{Stdout: []byte("added rule " + id)}, nil

	case "rm":
		if f.rmRuleErr != nil {
			return dockerruntime.CommandResult{Stderr: []byte(f.rmRuleErr.Error()), ExitCode: 1}, f.rmRuleErr
		}
		if len(spec.Args) < 3 || spec.Args[2] != "network" {
			return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("expected 'policy rm network', got %v", spec.Args)
		}
		sbxName := flagValue(spec.Args[3:], "--sandbox")
		if sbxName == "" {
			return dockerruntime.CommandResult{Stderr: []byte("missing --sandbox flag"), ExitCode: 1}, errors.New("global mutation forbidden")
		}
		id := flagValue(spec.Args[3:], "--id")
		resource := flagValue(spec.Args[3:], "--resource")
		method := flagValue(spec.Args[3:], "--method")
		path := flagValue(spec.Args[3:], "--path")

		rules := f.sandboxRules[sbxName]
		var kept []fakeSBXRule
		removed := false
		for _, r := range rules {
			match := false
			if id != "" {
				match = r.ID == id
			} else if resource != "" {
				match = r.Resource == resource && r.Method == method && r.Path == path
			}
			if match {
				removed = true
				continue
			}
			kept = append(kept, r)
		}
		f.sandboxRules[sbxName] = kept
		if !removed {
			return dockerruntime.CommandResult{Stderr: []byte("rule not found"), ExitCode: 1}, errors.New("rule not found")
		}
		return dockerruntime.CommandResult{Stdout: []byte("removed")}, nil
	}

	return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("unhandled sbx policy subcommand: %v", spec.Args)
}

func (f *fakePolicyRunner) recordedCalls() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCall, len(f.calls))
	for i, c := range f.calls {
		out[i] = recordedCall{Bin: c.Bin, Args: slices.Clone(c.Args)}
	}
	return out
}

func (f *fakePolicyRunner) rulesFor(sbxName string) []fakeSBXRule {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sandboxRules[sbxName])
}

func flagValue(args []string, flag string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func positionalArg(args []string, valueFlags map[string]bool) string {
	for i := 0; i < len(args); i++ {
		if valueFlags[args[i]] {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		return args[i]
	}
	return ""
}

func assertNoShellAndAlwaysExplicitHostPort(t *testing.T, calls []recordedCall) {
	t.Helper()
	for _, c := range calls {
		if c.Bin == "sh" || c.Bin == "bash" || c.Bin == "zsh" || slices.Contains(c.Args, "-c") {
			t.Fatalf("C-01 violation: detected shell execution in call %+v", c)
		}
		if len(c.Args) >= 2 && c.Args[0] == "policy" && c.Args[1] == "ls" {
			if slices.Contains(c.Args, "--sandbox") {
				t.Fatalf("sbx v0.54.0 violation: 'policy ls' must pass sandbox positionally, never --sandbox: %v", c.Args)
			}
			if !slices.Contains(c.Args, "--no-input") || !slices.Contains(c.Args, "--json") {
				t.Fatalf("policy ls missing required flags (--no-input/--json): %v", c.Args)
			}
		}
		if len(c.Args) >= 3 && c.Args[0] == "policy" && (c.Args[1] == "allow" || c.Args[1] == "deny") {
			if !slices.Contains(c.Args, "--sandbox") {
				t.Fatalf("global mutation violation: %v lacks --sandbox", c.Args)
			}
			if !slices.Contains(c.Args, "--no-input") {
				t.Fatalf("automation violation: %v lacks --no-input", c.Args)
			}
			res := positionalArg(c.Args[3:], map[string]bool{"--sandbox": true, "--method": true, "--path": true})
			if !strings.Contains(res, "/") && !strings.Contains(res, ":") {
				t.Fatalf("ADR-013 violation: bare hostname %q emitted without explicit :port in %v", res, c.Args)
			}
		}
		if len(c.Args) >= 3 && c.Args[0] == "policy" && c.Args[1] == "rm" {
			if !slices.Contains(c.Args, "--sandbox") || !slices.Contains(c.Args, "--force") || !slices.Contains(c.Args, "--no-input") {
				t.Fatalf("policy rm missing required flags (--sandbox/--force/--no-input): %v", c.Args)
			}
		}
	}
}

func TestApplyPolicy_ExplicitHostPortAndNoBareHostnames(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyPolicyRunner()
	b := New(Config{Runner: runner})

	desired := &intent.OpenClawIntent{
		Name:       "dev-agent",
		Namespace:  "team",
		Generation: 5,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
			Gateway:  intent.ModelGatewayIntent{Required: true},
		},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Protocol: "https"},            // defaults to :443
				{Host: "docs.example.com", Protocol: "http"},           // defaults to :80
				{Host: "*.slack.com", Port: 443, Protocol: "https"},    // explicit :443
				{Host: "wss.slack.com", Port: 8443, Protocol: "tls"},   // explicit :8443
				{Host: "api.github.com", Port: 443, Protocol: "https"}, // duplicate deduplicated
			},
		},
	}

	st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ApplyPolicy failed: %v", err)
	}
	if !st.Enforced || !st.DefaultDenyVerified || !st.Converged {
		t.Fatalf("unexpected PolicyStatus: %+v", st)
	}
	if st.AllowedRuleCount != 4 {
		t.Fatalf("AllowedRuleCount = %d, want 4", st.AllowedRuleCount)
	}
	if st.ObservedGeneration != 5 {
		t.Fatalf("ObservedGeneration = %d, want 5", st.ObservedGeneration)
	}

	sbxName, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(desired))
	gotRules := runner.rulesFor(sbxName)
	wantResources := []string{
		"*.slack.com:443",
		"api.github.com:443",
		"docs.example.com:80",
		"wss.slack.com:8443",
	}
	var gotResources []string
	for _, r := range gotRules {
		gotResources = append(gotResources, r.Resource)
	}
	if !slices.Equal(gotResources, wantResources) {
		t.Fatalf("applied sbx resources = %v, want deterministic %v", gotResources, wantResources)
	}

	assertNoShellAndAlwaysExplicitHostPort(t, runner.recordedCalls())

	// VerifyEnforcement confirms convergence and generation.
	verified, err := b.VerifyEnforcement(ctx, backend.WorkloadRefFromIntent(desired))
	if err != nil {
		t.Fatalf("VerifyEnforcement failed: %v", err)
	}
	if !verified.Enforced || !verified.DefaultDenyVerified || !verified.Converged || verified.AllowedRuleCount != 4 {
		t.Fatalf("unexpected VerifyEnforcement status: %+v", verified)
	}
}

func TestApplyPolicy_DeterministicPruningOnRevocationAndTransition(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyPolicyRunner()
	// Enable explicit deny on this instance to also test allow->deny conflict-free pruning.
	b := New(Config{
		Runner:             runner,
		EnableExplicitDeny: true,
	})

	// Seed a completely separate sandbox's rule to ensure isolation across sandboxes.
	runner.sandboxRules["kubeclaw-other-sandbox"] = []fakeSBXRule{
		{ID: "other-0001", Sandbox: "kubeclaw-other-sandbox", Decision: "allow", Resource: "other.example.com:443"},
	}

	desired := &intent.OpenClawIntent{
		Name:       "prune-test",
		Namespace:  "dev",
		Generation: 1,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
				{Host: "old.example.com", Port: 443, Protocol: "https"},
				{Host: "flip.example.com", Port: 443, Protocol: "https"},
			},
		},
	}

	if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("initial ApplyPolicy failed: %v", err)
	}
	sbxName, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(desired))
	if len(runner.rulesFor(sbxName)) != 3 {
		t.Fatalf("expected 3 initial rules, got %+v", runner.rulesFor(sbxName))
	}

	// Update policy:
	// - keep api.github.com:443
	// - revoke old.example.com:443
	// - flip flip.example.com:443 from allow -> deny (must prune allow BEFORE adding deny!)
	// - add new.example.com:443
	desired.Generation = 2
	desired.Network.Allow = []intent.NetworkAllowRuleIntent{
		{Host: "api.github.com", Port: 443, Protocol: "https"},
		{Host: "new.example.com", Port: 443, Protocol: "https"},
	}
	desired.Network.Extensions = &intent.NetworkExtensionsIntent{
		Deny: []intent.NetworkDenyRuleIntent{
			{Host: "flip.example.com", Port: 443, Protocol: "https"},
		},
	}

	st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("reconcile ApplyPolicy failed: %v", err)
	}
	if st.AllowedRuleCount != 2 || st.DeniedRuleCount != 1 || st.ObservedGeneration != 2 {
		t.Fatalf("unexpected updated status: %+v", st)
	}

	gotRules := runner.rulesFor(sbxName)
	var gotSummary []string
	for _, r := range gotRules {
		gotSummary = append(gotSummary, r.Decision+":"+r.Resource)
	}
	slices.Sort(gotSummary)
	wantSummary := []string{
		"allow:api.github.com:443",
		"allow:new.example.com:443",
		"deny:flip.example.com:443",
	}
	if !slices.Equal(gotSummary, wantSummary) {
		t.Fatalf("after pruning rules = %v, want %v", gotSummary, wantSummary)
	}

	// Confirm the unrelated sandbox's rule was never touched.
	if other := runner.rulesFor("kubeclaw-other-sandbox"); len(other) != 1 || other[0].ID != "other-0001" {
		t.Fatalf("unrelated sandbox rules were mutated: %+v", other)
	}

	// Confirm DeletePolicy removes all sandbox-scoped rules and is idempotent.
	ref := backend.WorkloadRefFromIntent(desired)
	if err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeletePolicy failed: %v", err)
	}
	if rem := runner.rulesFor(sbxName); len(rem) != 0 {
		t.Fatalf("expected 0 remaining rules after DeletePolicy, got %+v", rem)
	}
	if err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent DeletePolicy failed: %v", err)
	}
	// Still untouched in other sandbox.
	if other := runner.rulesFor("kubeclaw-other-sandbox"); len(other) != 1 {
		t.Fatalf("DeletePolicy affected unrelated sandbox: %+v", other)
	}
	assertNoShellAndAlwaysExplicitHostPort(t, runner.recordedCalls())
}

func TestVerifyEnforcement_FailsClosedOnMissingDefaultDenyAndDrift(t *testing.T) {
	ctx := context.Background()

	t.Run("missing default-deny-all fails closed on ApplyPolicy and VerifyEnforcement", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		runner.globalPolicyJSON = `[{"name":"local-policy","type":"filesystem","decision":"allow","resource":"**"}]`
		b := New(Config{Runner: runner})

		_, desired := conformance.CanonicalPortableIntent(t, "no-deny-all", intent.TargetLocal)
		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("ApplyPolicy without default-deny-all = %v, want ErrPolicyViolation", err)
		}
		if st.DefaultDenyVerified || st.Enforced {
			t.Fatalf("expected DefaultDenyVerified=false and Enforced=false, got %+v", st)
		}
		if caps := b.NetworkCapabilities(); caps.DefaultDeny {
			t.Fatal("NetworkCapabilities().DefaultDeny = true after failed default-deny-all check, want false")
		}
	})

	t.Run("permissive global allow-all fails closed (including nested rules)", func(t *testing.T) {
		for _, payload := range []string{
			`[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"allow-all","type":"network","decision":"allow","resource":"**"}]`,
			`[{"name":"default-deny-all","type":"network","decision":"deny","rules":[{"decision":"allow","resource":"**"}]}]`,
			`[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-cidr","type":"network","decision":"allow","resource":"0.0.0.0/0"}]`,
		} {
			runner := newHealthyPolicyRunner()
			runner.globalPolicyJSON = payload
			b := New(Config{Runner: runner})
			if err := b.VerifyDefaultDeny(ctx); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("VerifyDefaultDeny(%s) = %v, want ErrPolicyViolation", payload, err)
			}
		}
	})

	t.Run("default-deny-all revoked after ApplyPolicy fails VerifyEnforcement closed", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		_, desired := conformance.CanonicalPortableIntent(t, "revoked-baseline", intent.TargetLocal)
		ref := backend.WorkloadRefFromIntent(desired)

		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}
		runner.globalPolicyJSON = `[{"name":"allow-all","type":"network","decision":"allow","resource":"**"}]`
		st, err := b.VerifyEnforcement(ctx, ref)
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("VerifyEnforcement after permissive drift = %v, want ErrPolicyViolation", err)
		}
		if st.Enforced || st.DefaultDenyVerified || st.Converged {
			t.Fatalf("expected Enforced=false/DefaultDenyVerified=false/Converged=false, got %+v", st)
		}
	})

	t.Run("out-of-band extra or missing sandbox rule fails VerifyEnforcement closed", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		_, desired := conformance.CanonicalPortableIntent(t, "drift-check", intent.TargetLocal)
		ref := backend.WorkloadRefFromIntent(desired)
		sbxName, _ := dockerruntime.SandboxNameForRef(ref)

		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}

		// Inject unauthorized out-of-band rule.
		runner.mu.Lock()
		runner.sandboxRules[sbxName] = append(runner.sandboxRules[sbxName], fakeSBXRule{
			ID: "rogue-1", Sandbox: sbxName, Decision: "allow", Resource: "evil.example.com:443",
		})
		runner.mu.Unlock()

		st, err := b.VerifyEnforcement(ctx, ref)
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("VerifyEnforcement with rogue rule = %v, want ErrPolicyViolation", err)
		}
		if st.Converged || st.Enforced || !strings.Contains(err.Error(), "evil.example.com:443") {
			t.Fatalf("expected drift error mentioning evil.example.com:443, got st=%+v err=%v", st, err)
		}

		// Re-ApplyPolicy must deterministically prune the rogue rule and restore convergence.
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("reconcile ApplyPolicy failed: %v", err)
		}
		if st, err := b.VerifyEnforcement(ctx, ref); err != nil || !st.Converged || !st.Enforced {
			t.Fatalf("VerifyEnforcement after reconcile failed: st=%+v err=%v", st, err)
		}
	})
}

func TestC09_ForwardBypassParityBoundaryAndL7MITM(t *testing.T) {
	ctx := context.Background()

	t.Run("default forward-bypass accurately reports InnerHostVerification=false and warns", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})

		caps := b.NetworkCapabilities()
		if caps.InnerHostVerification {
			t.Fatal("forward-bypass mode must report InnerHostVerification=false (never pretend parity)")
		}
		pb := b.ParityBoundary()
		if pb.Mode != HTTPSInspectionForwardBypass || pb.InnerHostVerification || !pb.TransparentClientsSupported {
			t.Fatalf("unexpected ParityBoundary: %+v", pb)
		}

		_, desired := conformance.CanonicalPortableIntent(t, "fb-warn", intent.TargetLocal)
		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}
		joinedWarnings := strings.Join(st.Warnings, " ")
		if !strings.Contains(joinedWarnings, "forward-bypass") || !strings.Contains(joinedWarnings, "InnerHostVerification=false") {
			t.Fatalf("expected forward-bypass parity warning, got %v", st.Warnings)
		}
	})

	t.Run("RequireStrictInnerHostParity with forward-bypass fails closed with ErrCapabilityUnsupported", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{
			Runner:                       runner,
			HTTPSInspection:              HTTPSInspectionForwardBypass,
			RequireStrictInnerHostParity: true,
		})
		_, desired := conformance.CanonicalPortableIntent(t, "strict-parity-fail", intent.TargetLocal)
		_, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("ApplyPolicy with RequireStrictInnerHostParity+forward-bypass = %v, want ErrCapabilityUnsupported/intent.ErrCapability", err)
		}
		if len(runner.recordedCalls()) != 0 {
			t.Fatalf("expected zero sbx mutations on parity rejection, got %+v", runner.recordedCalls())
		}
	})

	t.Run("HTTPSInspectionL7MITM emits --method ANY --path /** on http/https but keeps tls opaque", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{
			Runner:                       runner,
			HTTPSInspection:              HTTPSInspectionL7MITM,
			RequireStrictInnerHostParity: true,
		})

		caps := b.NetworkCapabilities()
		if !caps.InnerHostVerification {
			t.Fatal("L7 MITM mode must report InnerHostVerification=true")
		}
		pb := b.ParityBoundary()
		if pb.Mode != HTTPSInspectionL7MITM || !pb.InnerHostVerification || pb.TransparentClientsSupported {
			t.Fatalf("unexpected L7 MITM ParityBoundary: %+v", pb)
		}

		desired := &intent.OpenClawIntent{
			Name:       "l7-mitm-test",
			Namespace:  "dev",
			Generation: 2,
			Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation:  intent.IsolationIntent{Level: intent.IsolationStrict},
			Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet", Gateway: intent.ModelGatewayIntent{Required: true}},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow: []intent.NetworkAllowRuleIntent{
					{Host: "api.github.com", Port: 443, Protocol: "https"},
					{Host: "docs.example.com", Port: 80, Protocol: "http"},
					{Host: "wss.slack.com", Port: 443, Protocol: "tls"},
				},
			},
		}

		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("ApplyPolicy (L7 MITM) failed: %v", err)
		}
		if !st.Enforced || st.AllowedRuleCount != 3 {
			t.Fatalf("unexpected status: %+v", st)
		}

		sbxName, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(desired))
		got := runner.rulesFor(sbxName)
		byRes := make(map[string]fakeSBXRule, len(got))
		for _, r := range got {
			byRes[r.Resource] = r
		}
		if r := byRes["api.github.com:443"]; r.Method != "ANY" || r.Path != "/**" {
			t.Fatalf("https rule under L7 MITM = %+v, want Method=ANY Path=/**", r)
		}
		if r := byRes["docs.example.com:80"]; r.Method != "ANY" || r.Path != "/**" {
			t.Fatalf("http rule under L7 MITM = %+v, want Method=ANY Path=/**", r)
		}
		if r := byRes["wss.slack.com:443"]; r.Method != "" || r.Path != "" {
			t.Fatalf("protocol: tls rule must stay opaque (no L7 MITM flags), got %+v", r)
		}
		assertNoShellAndAlwaysExplicitHostPort(t, runner.recordedCalls())
	})
}

func TestC02_DirectModelProviderEgressRejected(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name      string
		provider  intent.ModelProvider
		baseURL   string
		fallbacks []intent.ModelFallbackIntent
		allowHost string
	}{
		{name: "anthropic exact", provider: intent.ModelProviderAnthropic, allowHost: "api.anthropic.com"},
		{name: "anthropic wildcard", provider: intent.ModelProviderAnthropic, allowHost: "*.anthropic.com"},
		{name: "openai exact", provider: intent.ModelProviderOpenAI, allowHost: "api.openai.com"},
		{name: "openai wildcard", provider: intent.ModelProviderOpenAI, allowHost: "*.openai.com"},
		{name: "gemini exact", provider: intent.ModelProviderGemini, allowHost: "generativelanguage.googleapis.com"},
		{name: "vertex regional", provider: intent.ModelProviderVertex, allowHost: "us-central1-aiplatform.googleapis.com"},
		{name: "vertex wildcard", provider: intent.ModelProviderVertex, allowHost: "*.googleapis.com"},
		{name: "custom provider", provider: intent.ModelProviderCustom, baseURL: "https://llm.corp.example.com/v1", allowHost: "llm.corp.example.com"},
		{name: "fallback provider", provider: intent.ModelProviderAnthropic, fallbacks: []intent.ModelFallbackIntent{{Provider: intent.ModelProviderOpenAI, Model: "gpt-4o"}}, allowHost: "api.openai.com"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			b := New(Config{Runner: runner})

			desired := &intent.OpenClawIntent{
				Name:      "c02-test",
				Namespace: "dev",
				Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
				Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
				Model: intent.ModelIntent{
					Provider:  tc.provider,
					Model:     "test-model",
					BaseURL:   tc.baseURL,
					Fallbacks: tc.fallbacks,
					Gateway:   intent.ModelGatewayIntent{Required: true},
				},
				Credentials: []intent.CredentialIntent{
					{Name: "llm", SecretName: "s", SecretKey: "k", Expose: intent.CredentialExposeGateway},
				},
				Network: intent.NetworkIntent{
					Default: "deny",
					Allow:   []intent.NetworkAllowRuleIntent{{Host: tc.allowHost, Port: 443, Protocol: "https"}},
				},
			}

			_, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
			if !errors.Is(err, backend.ErrPolicyViolation) || !backend.IsFailClosed(err) {
				t.Fatalf("C-02 direct egress (%s) = %v, want ErrPolicyViolation", tc.allowHost, err)
			}
			if len(runner.recordedCalls()) != 0 {
				t.Fatalf("expected zero sbx calls on C-02 rejection, got %+v", runner.recordedCalls())
			}
		})
	}

	t.Run("unsafeAllowDirectEgress rejected under strict isolation", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		desired := &intent.OpenClawIntent{
			Name:      "c02-strict",
			Namespace: "dev",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation: intent.IsolationIntent{Level: intent.IsolationStrict},
			Model: intent.ModelIntent{
				Provider: intent.ModelProviderAnthropic,
				Model:    "claude-sonnet",
				Gateway:  intent.ModelGatewayIntent{Required: true, UnsafeAllowDirectEgress: true},
			},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.anthropic.com", Port: 443, Protocol: "https"}},
			},
		}
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for unsafeAllowDirectEgress under strict isolation, got %v", err)
		}
	})

	t.Run("unsafeAllowDirectEgress allowed with warning under sandboxed isolation", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		desired := &intent.OpenClawIntent{
			Name:      "c02-unsafe-optin",
			Namespace: "dev",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Model: intent.ModelIntent{
				Provider: intent.ModelProviderAnthropic,
				Model:    "claude-sonnet",
				Gateway:  intent.ModelGatewayIntent{Required: true, UnsafeAllowDirectEgress: true},
			},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.anthropic.com", Port: 443, Protocol: "https"}},
			},
		}
		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("expected sandboxed unsafeAllowDirectEgress to succeed, got %v", err)
		}
		if !strings.Contains(strings.Join(st.Warnings, " "), "unsafeAllowDirectEgress") {
			t.Fatalf("expected unsafeAllowDirectEgress warning, got %v", st.Warnings)
		}
	})
}

func TestC01AndNT12_NegativeSecurityAndCapabilityRejections(t *testing.T) {
	ctx := context.Background()

	baseIntent := func() *intent.OpenClawIntent {
		return &intent.OpenClawIntent{
			Name:       "neg-test",
			Namespace:  "dev",
			Generation: 1,
			Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet", Gateway: intent.ModelGatewayIntent{Required: true}},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
			},
		}
	}

	capabilityCases := []struct {
		name   string
		mutate func(*intent.OpenClawIntent)
		cfg    Config
	}{
		{
			name:   "network.default=allow",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Default = "allow" },
		},
		{
			name:   "network.default empty",
			mutate: func(in *intent.OpenClawIntent) { in.Network.Default = "" },
		},
		{
			name: "protocol udp",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "dns.example.com", Port: 53, Protocol: "udp"}}
			},
		},
		{
			name: "protocol raw tcp",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "db.example.com", Port: 5432, Protocol: "tcp"}}
			},
		},
		{
			name: "multi-label wildcard **.github.com",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "**.github.com", Port: 443, Protocol: "https"}}
			},
		},
		{
			name: "IP literal 1.1.1.1 in allow",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "1.1.1.1", Port: 443, Protocol: "https"}}
			},
		},
		{
			name: "CIDR literal 10.0.0.0/8 in allow",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "10.0.0.0/8", Port: 443, Protocol: "https"}}
			},
		},
		{
			name: "extensions.cidrs when unsupported",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{CIDRs: []string{"203.0.113.0/24"}}
			},
		},
		{
			name: "extensions.httpConstraints when unsupported",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					HTTPConstraints: []intent.NetworkHTTPConstraintIntent{{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/zen"}}},
				}
			},
		},
		{
			name: "extensions.deny when unsupported",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					Deny: []intent.NetworkDenyRuleIntent{{Host: "gist.github.com", Port: 443, Protocol: "https"}},
				}
			},
		},
		{
			name: "allowWebSocketOnHTTP in default mode",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{AllowWebSocketOnHTTP: true}
			},
		},
		{
			name: "allowWebSocketOnHTTP under L7 MITM",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{AllowWebSocketOnHTTP: true}
			},
			cfg: Config{HTTPSInspection: HTTPSInspectionL7MITM},
		},
		{
			name:   "kubernetes target rejected by local docker backend",
			mutate: func(in *intent.OpenClawIntent) { in.Runtime.Target = intent.TargetKubernetes },
		},
	}

	for _, tc := range capabilityCases {
		t.Run("capability/"+tc.name, func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			cfg := tc.cfg
			cfg.Runner = runner
			b := New(cfg)
			in := baseIntent()
			tc.mutate(in)
			_, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{})
			if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) || !backend.IsFailClosed(err) {
				t.Fatalf("case %q returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", tc.name, err)
			}
			if len(runner.recordedCalls()) != 0 {
				t.Fatalf("case %q mutated sbx despite capability error: %+v", tc.name, runner.recordedCalls())
			}
		})
	}

	badHosts := []string{
		"*",
		"*.com",
		"-evil.example.com",
		"api.github.com\n--allow-all",
		"api.github.com\x00",
		"https://api.github.com",
		"api.github.com:443",
		"api.github.com.",
		".api.github.com",
		"API.GITHUB.COM",
		"api.github.com;id",
	}
	for _, h := range badHosts {
		t.Run("C-01/bad-host/"+h, func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			b := New(Config{Runner: runner})
			in := baseIntent()
			in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: h, Port: 443, Protocol: "https"}}
			_, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{})
			if err == nil || !backend.IsFailClosed(err) {
				t.Fatalf("bad host %q = %v, want fail-closed error", h, err)
			}
			if len(runner.recordedCalls()) != 0 {
				t.Fatalf("bad host %q invoked sbx: %+v", h, runner.recordedCalls())
			}
		})
	}

	t.Run("C-01/tls without explicit port fails closed", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		in := baseIntent()
		in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "wss.slack.com", Port: 0, Protocol: "tls"}}
		if _, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("expected intent.ErrValidation for tls with port 0, got %v", err)
		}
	})

	t.Run("C-01/shell binary in Config.SBXBinary fails closed", func(t *testing.T) {
		for _, badBin := range []string{"sh", "/bin/sh", "/bin/bash", "zsh"} {
			runner := newHealthyPolicyRunner()
			b := New(Config{SBXBinary: badBin, Runner: runner})
			if err := b.VerifyDefaultDeny(ctx); !errors.Is(err, backend.ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("SBXBinary=%q VerifyDefaultDeny = %v, want PolicyViolation/ErrValidation", badBin, err)
			}
			if len(runner.recordedCalls()) != 0 {
				t.Fatalf("shell binary %q reached runner", badBin)
			}
		}
	})

	t.Run("C-01/invalid sandbox names rejected", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		for _, badName := range []string{"", "-bad", "bad;rm", "bad\nname"} {
			ref := backend.WorkloadRef{Name: badName, Target: intent.TargetLocal}
			if err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err == nil || !backend.IsFailClosed(err) {
				t.Fatalf("DeletePolicy(%q) = %v, want fail-closed error", badName, err)
			}
		}
	})

	t.Run("C-09/opted-in CIDRs still reject loopback, metadata, and catch-all", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner, EnableCIDRs: true})
		for _, forbidden := range []string{"127.0.0.1/32", "169.254.169.254/32", "169.254.0.0/16", "::1/128", "0.0.0.0/0", "::/0"} {
			in := baseIntent()
			in.Network.Extensions = &intent.NetworkExtensionsIntent{CIDRs: []string{forbidden}}
			if _, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("forbidden CIDR %q = %v, want ErrPolicyViolation", forbidden, err)
			}
		}
	})

	t.Run("exec.ErrNotFound returns ErrBackendUnavailable (not ErrNotFound) on DeletePolicy", func(t *testing.T) {
		b := New(Config{Runner: &missingBinRunner{}})
		ref := backend.WorkloadRef{Namespace: "dev", Name: "missing-bin", Target: intent.TargetLocal}
		err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{})
		if !errors.Is(err, backend.ErrBackendUnavailable) || errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("DeletePolicy with exec.ErrNotFound = %v, want ErrBackendUnavailable (not ErrNotFound)", err)
		}
	})
}

func TestOptedInHTTPConstraintsAndDryRun(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyPolicyRunner()
	b := New(Config{
		Runner:                runner,
		EnableHTTPConstraints: true,
	})

	desired := &intent.OpenClawIntent{
		Name:       "l7-optin",
		Namespace:  "dev",
		Generation: 3,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet", Gateway: intent.ModelGatewayIntent{Required: true}},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
			Extensions: &intent.NetworkExtensionsIntent{
				HTTPConstraints: []intent.NetworkHTTPConstraintIntent{
					{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/zen"}},
				},
			},
		},
	}

	// DryRun verifies baseline without mutating sandbox rules.
	drySt, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil || !drySt.Enforced || !drySt.DefaultDenyVerified {
		t.Fatalf("DryRun ApplyPolicy failed: st=%+v err=%v", drySt, err)
	}
	sbxName, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(desired))
	if len(runner.rulesFor(sbxName)) != 0 {
		t.Fatalf("DryRun must not mutate sbx rules, got %+v", runner.rulesFor(sbxName))
	}

	// Live ApplyPolicy emits explicit port + --method GET --path /zen.
	if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy failed: %v", err)
	}
	got := runner.rulesFor(sbxName)
	if len(got) != 1 || got[0].Resource != "api.github.com:443" || got[0].Method != "GET" || got[0].Path != "/zen" {
		t.Fatalf("unexpected L7 rule: %+v", got)
	}
	assertNoShellAndAlwaysExplicitHostPort(t, runner.recordedCalls())
}

// conformanceNetworkWrapper embeds conformance.FakeBackend while delegating
// NetworkPolicy() and network Capabilities to the real Docker network Backend.
type conformanceNetworkWrapper struct {
	*conformance.FakeBackend
	net *Backend
}

func (w *conformanceNetworkWrapper) NetworkPolicy() backend.NetworkPolicyBackend {
	return w.net
}

func (w *conformanceNetworkWrapper) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	caps, err := w.FakeBackend.Capabilities(ctx)
	if err != nil {
		return backend.Capabilities{}, err
	}
	netCaps, probeErr := w.net.ProbeNetworkCapabilities(ctx)
	if probeErr != nil {
		return backend.Capabilities{}, probeErr
	}
	caps.Network = netCaps
	return caps, nil
}

func TestConformance_PortableSuite(t *testing.T) {
	for _, mode := range []HTTPSInspectionMode{HTTPSInspectionForwardBypass, HTTPSInspectionL7MITM} {
		t.Run(string(mode), func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			netBackend := New(Config{
				Runner:          runner,
				HTTPSInspection: mode,
			})
			fake := conformance.NewFakeBackend(intent.TargetLocal)
			wrapper := &conformanceNetworkWrapper{
				FakeBackend: fake,
				net:         netBackend,
			}

			conformance.RunPortableSuite(t, conformance.SuiteConfig{
				Backend: wrapper,
				Target:  intent.TargetLocal,
			})

			assertNoShellAndAlwaysExplicitHostPort(t, runner.recordedCalls())
		})
	}
}

func TestApplyPolicy_OwnershipLabelsAndCanonicalOpenClaw(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyPolicyRunner()
	b := New(Config{Runner: runner})

	oc, desired := conformance.CanonicalPortableIntent(t, "canonical-net", intent.TargetLocal)
	// Confirm canonical fixture has v1alpha1 metadata intact.
	if oc.Kind != v1alpha1.OpenClawKind {
		t.Fatalf("unexpected kind %q", oc.Kind)
	}
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentNetworkPolicy),
	}
	st, err := b.ApplyPolicy(ctx, desired, opts)
	if err != nil {
		t.Fatalf("ApplyPolicy failed: %v", err)
	}
	if !st.Enforced || !st.DefaultDenyVerified || st.AllowedRuleCount != len(desired.Network.Allow) {
		t.Fatalf("unexpected PolicyStatus: %+v", st)
	}
}

func TestHardeningEdgeCases(t *testing.T) {
	ctx := context.Background()

	t.Run("pre-creation ApplyPolicy tolerates ErrNotFound on initial sandbox list", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		runner.listSandboxErr = errors.New("sandbox not found")
		b := New(Config{Runner: runner})

		_, desired := conformance.CanonicalPortableIntent(t, "pre-create", intent.TargetLocal)
		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("pre-creation ApplyPolicy failed: %v", err)
		}
		if !st.Enforced || st.AllowedRuleCount != len(desired.Network.Allow) {
			t.Fatalf("unexpected status: %+v", st)
		}
	})

	t.Run("pure default-deny policy with zero allow rules applies and verifies cleanly", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})

		desired := &intent.OpenClawIntent{
			Name:       "zero-allow",
			Namespace:  "dev",
			Generation: 1,
			Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation:  intent.IsolationIntent{Level: intent.IsolationStrict},
			Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet", Gateway: intent.ModelGatewayIntent{Required: true}},
			Network:    intent.NetworkIntent{Default: "deny"},
		}
		st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{})
		if err != nil || !st.Enforced || !st.DefaultDenyVerified || st.AllowedRuleCount != 0 {
			t.Fatalf("ApplyPolicy (0 allow) = st:%+v err:%v", st, err)
		}
		ver, err := b.VerifyEnforcement(ctx, backend.WorkloadRefFromIntent(desired))
		if err != nil || !ver.Enforced || !ver.Converged || ver.AllowedRuleCount != 0 {
			t.Fatalf("VerifyEnforcement (0 allow) = st:%+v err:%v", ver, err)
		}
	})

	t.Run("unmatched opted-in httpConstraints host fails closed (never silently ignored)", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner, EnableHTTPConstraints: true})
		desired := &intent.OpenClawIntent{
			Name:      "dangling-l7",
			Namespace: "dev",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Model:     intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
				Extensions: &intent.NetworkExtensionsIntent{
					HTTPConstraints: []intent.NetworkHTTPConstraintIntent{
						{Host: "unlisted.example.com", Methods: []string{"GET"}, Paths: []string{"/"}},
					},
				},
			},
		}
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("expected intent.ErrValidation for dangling httpConstraints, got %v", err)
		}
	})

	t.Run("opted-in httpConstraints on protocol tls fails closed with ErrCapabilityUnsupported", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner, EnableHTTPConstraints: true})
		desired := &intent.OpenClawIntent{
			Name:      "tls-l7",
			Namespace: "dev",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Model:     intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "wss.slack.com", Port: 443, Protocol: "tls"}},
				Extensions: &intent.NetworkExtensionsIntent{
					HTTPConstraints: []intent.NetworkHTTPConstraintIntent{
						{Host: "wss.slack.com", Methods: []string{"GET"}, Paths: []string{"/"}},
					},
				},
			},
		}
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported for httpConstraints on tls, got %v", err)
		}
	})

	t.Run("same-scope exact allow+deny collision fails closed with ErrConflict before mutating sbx", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner, EnableExplicitDeny: true})
		desired := &intent.OpenClawIntent{
			Name:      "same-scope-conflict",
			Namespace: "dev",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
			Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
			Model:     intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
			Network: intent.NetworkIntent{
				Default: "deny",
				Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
				Extensions: &intent.NetworkExtensionsIntent{
					Deny: []intent.NetworkDenyRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
				},
			},
		}
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("expected ErrConflict for exact allow+deny collision, got %v", err)
		}
		if len(runner.recordedCalls()) != 0 {
			t.Fatalf("expected zero sbx calls on compile conflict, got %+v", runner.recordedCalls())
		}
	})

	t.Run("duplicate rule drift detected by VerifyEnforcement and pruned by ApplyPolicy", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		_, desired := conformance.CanonicalPortableIntent(t, "dup-drift", intent.TargetLocal)
		ref := backend.WorkloadRefFromIntent(desired)
		sbxName, _ := dockerruntime.SandboxNameForRef(ref)

		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}
		runner.mu.Lock()
		runner.sandboxRules[sbxName] = append(runner.sandboxRules[sbxName], fakeSBXRule{
			ID: "dup-999", Sandbox: sbxName, Decision: "allow", Resource: "api.github.com:443",
		})
		runner.mu.Unlock()

		if _, err := b.VerifyEnforcement(ctx, ref); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation on duplicate rule drift, got %v", err)
		}
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("reconcile ApplyPolicy failed: %v", err)
		}
		if st, err := b.VerifyEnforcement(ctx, ref); err != nil || !st.Converged {
			t.Fatalf("VerifyEnforcement after dedup reconcile failed: st=%+v err=%v", st, err)
		}
	})

	t.Run("leading hyphen in SBXBinary fails closed", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{SBXBinary: "-sbx", Runner: runner})
		if err := b.VerifyDefaultDeny(ctx); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("expected intent.ErrValidation for leading hyphen SBXBinary, got %v", err)
		}
	})

	t.Run("untyped catch-all allow in global sbx policy ls fails closed", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		runner.globalPolicyJSON = `[
			{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},
			{"name":"custom-wide","decision":"allow","resource":"**"}
		]`
		b := New(Config{Runner: runner})
		if err := b.VerifyDefaultDeny(ctx); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for untyped catch-all allow, got %v", err)
		}
	})
}

func TestSecurityReviewRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("finding-1/listSandboxRules passes sandboxName positionally without --sandbox flag", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		_, desired := conformance.CanonicalPortableIntent(t, "pos-ls", intent.TargetLocal)
		sbxName, _ := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(desired))

		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}
		foundPositional := false
		for _, c := range runner.recordedCalls() {
			if len(c.Args) >= 2 && c.Args[0] == "policy" && c.Args[1] == "ls" {
				if slices.Contains(c.Args, "--sandbox") {
					t.Fatalf("policy ls must never pass --sandbox: %v", c.Args)
				}
				if c.Args[len(c.Args)-1] == sbxName {
					foundPositional = true
				}
			}
		}
		if !foundPositional {
			t.Fatalf("expected positional sbx policy ls --no-input --json %s call, got %+v", sbxName, runner.recordedCalls())
		}
	})

	t.Run("finding-2/malformed JSON, non-JSON text, http/https catch-all, and port-qualified catch-alls fail closed", func(t *testing.T) {
		badGlobalOutputs := []struct {
			name string
			out  string
		}{
			{
				name: "truncated malformed JSON with default-deny-all substring",
				out:  `[{"name":"default-deny-all","decision":"deny"},{"name":"wide","decision":"allow","resource":"**"`,
			},
			{
				name: "non-JSON text table fails closed when --json requested",
				out:  "default-deny-all network deny **\n",
			},
			{
				name: "global type=http catch-all allow",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-http","type":"http","decision":"allow","resource":"**"}]`,
			},
			{
				name: "global type=https catch-all allow",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-https","type":"https","decision":"allow","resource":"*"}]`,
			},
			{
				name: "port-qualified **:* catch-all",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-1","type":"network","decision":"allow","resource":"**:*"}]`,
			},
			{
				name: "port-qualified **:443 catch-all",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-2","type":"network","decision":"allow","resource":"**:443"}]`,
			},
			{
				name: "port-qualified *:443 catch-all",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-3","type":"network","decision":"allow","resource":"*:443"}]`,
			},
			{
				name: "port-qualified 0.0.0.0/0:* catch-all",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-4","type":"network","decision":"allow","resource":"0.0.0.0/0:*"}]`,
			},
			{
				name: "comma-separated resource containing **:443 catch-all",
				out:  `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**"},{"name":"wide-5","type":"network","decision":"allow","resource":"api.github.com:443,**:443"}]`,
			},
		}

		for _, tc := range badGlobalOutputs {
			t.Run(tc.name, func(t *testing.T) {
				runner := newHealthyPolicyRunner()
				runner.globalPolicyJSON = tc.out
				b := New(Config{Runner: runner})
				if err := b.VerifyDefaultDeny(ctx); !errors.Is(err, backend.ErrPolicyViolation) {
					t.Fatalf("VerifyDefaultDeny(%s) = %v, want ErrPolicyViolation", tc.name, err)
				}
			})
		}
	})

	t.Run("finding-3/sandbox-scoped allow catch-all with omitted sandbox field is detected and pruned", func(t *testing.T) {
		omittedSandboxPayload := `[
			{"name":"local-policy","type":"filesystem","decision":"allow","resource":"**","scope":"global","editable":false},
			{"name":"default-deny-all","type":"network","decision":"deny","resource":"**","scope":"global","editable":false},
			{"id":"rogue-allow-all","scope":"sandbox","sandbox":"","type":"network","decision":"allow","resource":"**","editable":true},
			{"id":"rogue-allow-cidr","scope":"sandbox","sandbox":"","type":"network","decision":"allow","resource":"0.0.0.0/0","editable":true}
		]`
		rules, err := parseSandboxNetworkRules([]byte(omittedSandboxPayload), "kubeclaw-dev-app")
		if err != nil {
			t.Fatalf("parseSandboxNetworkRules failed: %v", err)
		}
		if len(rules) != 2 {
			t.Fatalf("expected both sandbox-scoped allow catch-all rules to be observed (not dropped), got %+v", rules)
		}

		// Also verify end-to-end: VerifyEnforcement fails closed and DeletePolicy prunes them.
		custom := &staticSandboxListRunner{
			fakePolicyRunner: newHealthyPolicyRunner(),
			sandboxListJSON:  omittedSandboxPayload,
		}
		b := New(Config{Runner: custom})
		_, desired := conformance.CanonicalPortableIntent(t, "catchall-drift", intent.TargetLocal)
		ref := backend.WorkloadRefFromIntent(desired)

		// Track desired policy via normal healthy runner first, then inject omitted-sandbox catch-all output.
		if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy failed: %v", err)
		}
		// Verify ApplyPolicy pruned rogue-allow-all and rogue-allow-cidr by ID.
		var prunedIDs []string
		for _, c := range custom.recordedCalls() {
			if len(c.Args) >= 3 && c.Args[0] == "policy" && c.Args[1] == "rm" {
				if id := flagValue(c.Args[3:], "--id"); id != "" {
					prunedIDs = append(prunedIDs, id)
				}
			}
		}
		slices.Sort(prunedIDs)
		if !slices.Equal(prunedIDs, []string{"rogue-allow-all", "rogue-allow-cidr"}) {
			t.Fatalf("expected rogue catch-all IDs to be pruned, got %v", prunedIDs)
		}

		// And VerifyEnforcement sees the rogue catch-alls and fails closed.
		if _, err := b.VerifyEnforcement(ctx, ref); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("VerifyEnforcement with omitted-sandbox catch-all allow = %v, want ErrPolicyViolation", err)
		}
	})

	t.Run("finding-4/ValidateCIDR blocks 0.0.0.0/8, ::/128, and IPv4-mapped IPv6 loopback/metadata/unspecified", func(t *testing.T) {
		for _, badCIDR := range []string{
			"0.0.0.0/32",
			"0.0.0.0/8",
			"::/128",
			"::ffff:127.0.0.1/128",
			"::ffff:127.0.0.0/104",
			"::ffff:169.254.169.254/128",
			"::ffff:169.254.0.0/112",
			"::ffff:0.0.0.0/128",
			"::ffff:0.0.0.0/104",
			"::ffff:0:0/96",
		} {
			if _, err := ValidateCIDR("cidrs[0]", badCIDR); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("ValidateCIDR(%q) = %v, want ErrPolicyViolation", badCIDR, err)
			}
		}
		// Legitimate public IPv4/IPv6 CIDRs still pass.
		for _, goodCIDR := range []string{"203.0.113.0/24", "2001:db8::/32"} {
			if _, err := ValidateCIDR("cidrs[0]", goodCIDR); err != nil {
				t.Fatalf("ValidateCIDR(%q) unexpected error: %v", goodCIDR, err)
			}
		}
	})

	t.Run("finding-5/removeSandboxRule validates method/path, ValidateRuleID enforces allowlist regex, and custom provider empty/bad BaseURL fails C-02 closed", func(t *testing.T) {
		// 5a: removeSandboxRule rejects bad Method and Path (e.g. leading '-').
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner})
		badMethodRule := sbxObservedRule{
			Key: sbxRuleKey{Decision: "allow", Resource: "api.github.com:443", Method: "--all", Path: "/zen"},
		}
		if err := b.removeSandboxRule(ctx, "kubeclaw-dev-app", badMethodRule); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("removeSandboxRule with bad method = %v, want intent.ErrValidation", err)
		}
		badPathRule := sbxObservedRule{
			Key: sbxRuleKey{Decision: "allow", Resource: "api.github.com:443", Method: "GET", Path: "-evil"},
		}
		if err := b.removeSandboxRule(ctx, "kubeclaw-dev-app", badPathRule); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("removeSandboxRule with bad path = %v, want intent.ErrValidation", err)
		}
		if len(runner.recordedCalls()) != 0 {
			t.Fatalf("invalid method/path reached runner: %+v", runner.recordedCalls())
		}

		// 5b: ValidateRuleID strict allowlist regex.
		for _, goodID := range []string{"rule-0001", "local:8211dc50-19fb-41ef-a156-cb224d804da7", "r_1.2:3"} {
			if err := ValidateRuleID(goodID); err != nil {
				t.Fatalf("ValidateRuleID(%q) unexpected error: %v", goodID, err)
			}
		}
		for _, badID := range []string{"", "-id", ".id", "id;rm", "id/slash", "id$var", "id with space", strings.Repeat("a", 129)} {
			if err := ValidateRuleID(badID); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("ValidateRuleID(%q) = %v, want intent.ErrValidation", badID, err)
			}
		}

		// 5c: Custom model provider (primary or fallback) with empty or unparseable BaseURL fails C-02 closed.
		customCases := []struct {
			name      string
			provider  intent.ModelProvider
			fallbacks []intent.ModelFallbackIntent
			baseURL   string
		}{
			{name: "primary custom empty baseURL", provider: intent.ModelProviderCustom, baseURL: ""},
			{name: "primary custom unparseable baseURL", provider: intent.ModelProviderCustom, baseURL: "://bad-url"},
			{name: "primary custom scheme-only baseURL", provider: intent.ModelProviderCustom, baseURL: "https:///v1"},
			{name: "fallback custom empty baseURL", provider: intent.ModelProviderAnthropic, fallbacks: []intent.ModelFallbackIntent{{Provider: intent.ModelProviderCustom, Model: "local-llm"}}, baseURL: ""},
		}
		for _, tc := range customCases {
			t.Run(tc.name, func(t *testing.T) {
				r := newHealthyPolicyRunner()
				nb := New(Config{Runner: r})
				in := &intent.OpenClawIntent{
					Name:      "c02-custom-bad",
					Namespace: "dev",
					Runtime:   intent.RuntimeIntent{Target: intent.TargetLocal},
					Isolation: intent.IsolationIntent{Level: intent.IsolationSandboxed},
					Model: intent.ModelIntent{
						Provider:  tc.provider,
						Model:     "m",
						Fallbacks: tc.fallbacks,
						BaseURL:   tc.baseURL,
						Gateway:   intent.ModelGatewayIntent{Required: true},
					},
					Network: intent.NetworkIntent{
						Default: "deny",
						Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
					},
				}
				if _, err := nb.ApplyPolicy(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
					t.Fatalf("%s = %v, want PolicyViolation/ErrValidation", tc.name, err)
				}
				if len(r.recordedCalls()) != 0 {
					t.Fatalf("%s mutated sbx despite C-02 failure", tc.name)
				}
			})
		}
	})
}

type staticSandboxListRunner struct {
	*fakePolicyRunner
	sandboxListJSON string
}

func (s *staticSandboxListRunner) Run(ctx context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "policy" && spec.Args[1] == "ls" {
		if positionalArg(spec.Args[2:], map[string]bool{"--type": true}) != "" {
			s.mu.Lock()
			s.calls = append(s.calls, recordedCall{Bin: spec.Bin, Args: slices.Clone(spec.Args)})
			s.mu.Unlock()
			return dockerruntime.CommandResult{Stdout: []byte(s.sandboxListJSON)}, nil
		}
	}
	if len(spec.Args) >= 3 && spec.Args[0] == "policy" && spec.Args[1] == "rm" {
		s.mu.Lock()
		s.calls = append(s.calls, recordedCall{Bin: spec.Bin, Args: slices.Clone(spec.Args)})
		s.mu.Unlock()
		return dockerruntime.CommandResult{Stdout: []byte("removed")}, nil
	}
	return s.fakePolicyRunner.Run(ctx, spec)
}

type missingBinRunner struct{}

func (m *missingBinRunner) Run(_ context.Context, _ dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	return dockerruntime.CommandResult{ExitCode: -1}, fmt.Errorf("exec: %w", exec.ErrNotFound)
}
