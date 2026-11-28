package network

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Backend implements backend.NetworkPolicyBackend for Docker Sandboxes (sbx v0.54.0).
//
// All sbx commands are executed strictly via argv slices (zero sh -c, C-01),
// every host rule includes an explicit <host>:<port> suffix (ADR-013), global
// Locked Down default-deny-all posture is verified fail-closed without mutating
// global sbx state, and revoked sandbox-scoped rules are pruned deterministically
// on reconcile and delete (C-09).
type Backend struct {
	cfg    Config
	runner dockerruntime.CommandRunner

	mu                  sync.RWMutex
	defaultDenyChecked  bool
	defaultDenyVerified bool
	policies            map[string]trackedPolicy
}

type trackedPolicy struct {
	ref              backend.WorkloadRef
	sandboxName      string
	generation       int64
	rules            []sbxRuleSpec
	allowedRuleCount int
	deniedRuleCount  int
	warnings         []string
}

var _ backend.NetworkPolicyBackend = (*Backend)(nil)

// New constructs a Docker Sandboxes NetworkPolicyBackend with secure defaults.
func New(cfg Config) *Backend {
	if strings.TrimSpace(cfg.SBXBinary) == "" {
		cfg.SBXBinary = dockerruntime.DefaultSBXBinary
	}
	if cfg.HTTPSInspection == "" {
		cfg.HTTPSInspection = HTTPSInspectionForwardBypass
	}
	if cfg.Runner == nil {
		cfg.Runner = &dockerruntime.ExecCommandRunner{}
	}
	return &Backend{
		cfg:      cfg,
		runner:   cfg.Runner,
		policies: make(map[string]trackedPolicy),
	}
}

// NewWithDefaults constructs a Docker Sandboxes NetworkPolicyBackend using
// portable-intersection defaults (Locked Down default-deny, forward-bypass
// inspection with InnerHostVerification=false accurately declared).
func NewWithDefaults() *Backend {
	return New(Config{})
}

// NetworkCapabilities returns the accurate backend.NetworkCapabilities matrix
// for this Docker Sandboxes network backend without pretending parity where sbx
// cannot enforce it (ADR-013, C-09).
func (b *Backend) NetworkCapabilities() backend.NetworkCapabilities {
	b.mu.RLock()
	checked := b.defaultDenyChecked
	verified := b.defaultDenyVerified
	b.mu.RUnlock()

	defaultDeny := true
	if checked {
		defaultDeny = verified
	}

	return backend.NetworkCapabilities{
		DefaultDeny:           defaultDeny,
		ExactFQDN:             true,
		SingleLabelWildcard:   true,
		MultiLabelWildcard:    false,
		ExplicitDeny:          b.cfg.EnableExplicitDeny,
		HTTPConstraints:       b.cfg.EnableHTTPConstraints,
		CIDRs:                 b.cfg.EnableCIDRs,
		Protocols:             []string{"https", "http", "tls"},
		WebSocketOnHTTP:       false,
		InnerHostVerification: b.cfg.HTTPSInspection == HTTPSInspectionL7MITM,
		CNIEnforced:           false,
	}
}

// ProbeNetworkCapabilities verifies live global default-deny-all posture via sbx
// and returns the resulting backend.NetworkCapabilities matrix.
func (b *Backend) ProbeNetworkCapabilities(ctx context.Context) (backend.NetworkCapabilities, error) {
	err := b.VerifyDefaultDeny(ctx)
	return b.NetworkCapabilities(), err
}

// Limitations lists local enforcement gaps not expressible in backend.NetworkCapabilities
// (ADR-015). Doctor and capability output should surface these verbatim.
func (b *Backend) Limitations() []string {
	return []string{DNSRebindingLimitation}
}

// ParityBoundary returns a structured description of sbx's active HTTP/HTTPS
// inspection posture versus production Agent Substrate (atenet-egress) (C-09).
func (b *Backend) ParityBoundary() ParityBoundary {
	if b.cfg.HTTPSInspection == HTTPSInspectionL7MITM {
		return ParityBoundary{
			Mode:                          HTTPSInspectionL7MITM,
			InnerHostVerification:         true,
			TransparentClientsSupported:   false,
			CleartextKeepAliveProtected:   true,
			StrictInnerHostParityEnforced: b.cfg.RequireStrictInnerHostParity,
			Notes: []string{
				"http/https allow rules emit --method ANY --path /** so sbx terminates TLS (Docker Sandboxes Proxy CA) and enforces inner HTTP Host headers.",
				"Transparent (--noproxy '*') clients are blocked by sbx under L7 rules (W0-P03 §3).",
				"protocol: tls rules remain opaque passthrough (SNI/IP only; no inner Host inspection).",
				DNSRebindingLimitation,
			},
		}
	}
	return ParityBoundary{
		Mode:                          HTTPSInspectionForwardBypass,
		InnerHostVerification:         false,
		TransparentClientsSupported:   true,
		CleartextKeepAliveProtected:   false,
		StrictInnerHostParityEnforced: b.cfg.RequireStrictInnerHostParity,
		Notes: []string{
			"Plain http/https allow rules use sbx forward-bypass (SNI/IP check only; TLS is not decrypted unless a custom secret is bound to the host).",
			"Inner HTTP Host headers on non-MITM TLS tunnels, cleartext :80 keep-alive/CONNECT tunnels, and shared-IP unnamed-host connections are not inspected by sbx (W0-P03 §4).",
			"Set Config.HTTPSInspection=HTTPSInspectionL7MITM for strict inner-Host parity with production atenet-egress.",
			DNSRebindingLimitation,
		},
	}
}

// VerifyDefaultDeny verifies that the global sbx Locked Down default-deny-all
// baseline is active and that no permissive allow-all network rule overrides it.
// Global sbx state is inspected read-only and never mutated.
func (b *Backend) VerifyDefaultDeny(ctx context.Context) error {
	res, err := b.runSBX(ctx, "policy", "ls", "--no-input", "--json")
	if err != nil {
		b.setDefaultDenyState(false)
		var be *backend.BackendError
		if errors.As(err, &be) {
			return be
		}
		return classifySBXCommandError("inspect global sbx policy", res, err)
	}

	ok, reason := evaluateDefaultDenyOutput(res.Stdout)
	b.setDefaultDenyState(ok)
	if !ok {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			reason,
			"reset sbx global policy to Locked Down ('default-deny-all') via 'sbx policy init deny-all' or 'sbx policy reset'; permissive global baselines are forbidden",
			backend.ErrPolicyViolation,
		)
	}
	return nil
}

// ApplyPolicy validates desired intent fail-closed, verifies global Locked Down
// default-deny-all posture, deterministically prunes any previously applied
// sandbox-scoped sbx rules no longer in desired policy (C-09), and applies all
// desired rules strictly scoped via --sandbox <name> with explicit <host>:<port>.
func (b *Backend) ApplyPolicy(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.PolicyStatus, error) {
	compiled, err := b.validateAndCompile(desired)
	if err != nil {
		return backend.PolicyStatus{}, err
	}

	ref := backend.WorkloadRefFromIntent(desired)

	// Fail closed if global Locked Down default-deny-all baseline is missing or permissive.
	if err := b.VerifyDefaultDeny(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	// ADR-015 DNS-rebinding posture. Dry-run never resolves; it reports what would be checked.
	if opts.DryRun {
		warnings := slices.Clone(compiled.warnings)
		if len(compiled.resolveNames) > 0 {
			warnings = append(warnings, fmt.Sprintf("dry-run: DNS-rebinding check not performed; apply would resolve on the host: %s", strings.Join(compiled.resolveNames, ", ")))
		}
		warnings = append(warnings, DNSRebindingLimitation)
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            true,
			DefaultDenyVerified: true,
			AllowedRuleCount:    compiled.allowedRuleCount,
			DeniedRuleCount:     compiled.deniedRuleCount,
			Converged:           true,
			ObservedGeneration:  desired.Generation,
			Message:             fmt.Sprintf("dry-run: compiled %d sandbox-scoped sbx network rule(s) for %q", len(compiled.rules), compiled.sandboxName),
			Warnings:            warnings,
		}, nil
	}

	if err := b.checkDNSRebinding(ctx, compiled.resolveNames); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: true,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}
	compiled.warnings = append(compiled.warnings, DNSRebindingLimitation)

	// Inspect current sandbox-scoped rules for deterministic diff and revocation pruning (C-09).
	// When the sandbox has not yet been created or has no scoped rules, ErrNotFound means empty.
	observed, err := b.listSandboxRules(ctx, compiled.sandboxName)
	if err != nil {
		if !errors.Is(err, backend.ErrNotFound) {
			return backend.PolicyStatus{
				Ref:                 ref,
				Enforced:            false,
				DefaultDenyVerified: true,
				Converged:           false,
				ObservedGeneration:  desired.Generation,
				Message:             err.Error(),
			}, err
		}
		observed = nil
	}

	desiredKeys := compiled.desiredKeySet()
	observedCounts := make(map[sbxRuleKey]int, len(observed))
	var toPrune []sbxObservedRule

	for _, obs := range observed {
		if _, wanted := desiredKeys[obs.Key]; !wanted {
			toPrune = append(toPrune, obs)
			continue
		}
		// Deduplicate duplicate observed entries for the same canonical rule key.
		if observedCounts[obs.Key] > 0 {
			toPrune = append(toPrune, obs)
			continue
		}
		observedCounts[obs.Key]++
	}

	// Prune revoked / conflicting rules BEFORE adding new rules so same-scope
	// allow/deny transitions never fail with sbx conflict errors (W0-P03 §3, C-09).
	slices.SortFunc(toPrune, func(a, b sbxObservedRule) int {
		if c := compareRuleKey(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	for _, stale := range toPrune {
		if err := b.removeSandboxRule(ctx, compiled.sandboxName, stale); err != nil {
			return backend.PolicyStatus{
				Ref:                 ref,
				Enforced:            false,
				DefaultDenyVerified: true,
				Converged:           false,
				ObservedGeneration:  desired.Generation,
				Message:             err.Error(),
			}, err
		}
	}

	// Apply missing desired rules deterministically.
	for _, spec := range compiled.rules {
		if observedCounts[spec.Key] > 0 {
			continue
		}
		if err := b.addSandboxRule(ctx, compiled.sandboxName, spec); err != nil {
			return backend.PolicyStatus{
				Ref:                 ref,
				Enforced:            false,
				DefaultDenyVerified: true,
				Converged:           false,
				ObservedGeneration:  desired.Generation,
				Message:             err.Error(),
			}, err
		}
	}

	b.mu.Lock()
	b.policies[ref.Key()] = trackedPolicy{
		ref:              ref,
		sandboxName:      compiled.sandboxName,
		generation:       desired.Generation,
		rules:            slices.Clone(compiled.rules),
		allowedRuleCount: compiled.allowedRuleCount,
		deniedRuleCount:  compiled.deniedRuleCount,
		warnings:         slices.Clone(compiled.warnings),
	}
	b.mu.Unlock()

	return backend.PolicyStatus{
		Ref:                 ref,
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    compiled.allowedRuleCount,
		DeniedRuleCount:     compiled.deniedRuleCount,
		Converged:           true,
		ObservedGeneration:  desired.Generation,
		Message:             fmt.Sprintf("Locked Down default-deny policy enforced on Docker Sandbox %q (%d allow, %d deny)", compiled.sandboxName, compiled.allowedRuleCount, compiled.deniedRuleCount),
		Warnings:            slices.Clone(compiled.warnings),
	}, nil
}

// DeletePolicy deterministically removes all sandbox-scoped network rules for
// ref without touching global sbx baseline policy or any other sandbox.
// Repeated calls and missing sandboxes succeed idempotently (C-09).
func (b *Backend) DeletePolicy(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return err
	}

	observed, listErr := b.listSandboxRules(ctx, sandboxName)
	if listErr != nil {
		if errors.Is(listErr, backend.ErrNotFound) {
			b.deleteTrackedPolicy(ref.Key())
			return nil
		}
		return listErr
	}

	var firstErr error
	for _, obs := range observed {
		if err := b.removeSandboxRule(ctx, sandboxName, obs); err != nil {
			if errors.Is(err, backend.ErrNotFound) {
				continue
			}
			if !opts.Force {
				return err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}

	b.deleteTrackedPolicy(ref.Key())
	return nil
}

// VerifyEnforcement verifies fail-closed that:
//  1. strict inner-Host parity configuration requirements are satisfied (C-09),
//  2. global sbx Locked Down default-deny-all baseline is active and non-permissive,
//  3. sandbox-scoped network rules match the applied policy with zero drift.
func (b *Backend) VerifyEnforcement(ctx context.Context, ref backend.WorkloadRef) (backend.PolicyStatus, error) {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return backend.PolicyStatus{Ref: ref}, err
	}

	if err := b.checkParityRequirement(); err != nil {
		return backend.PolicyStatus{
			Ref:      ref,
			Enforced: false,
			Message:  err.Error(),
		}, err
	}

	if err := b.VerifyDefaultDeny(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			Message:             err.Error(),
		}, err
	}

	b.mu.RLock()
	tracked, hasTracked := b.policies[ref.Key()]
	b.mu.RUnlock()

	if !hasTracked {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: true,
			Converged:           false,
		}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("network policy for %q has not been applied", ref.Key()),
			"apply network policy with ApplyPolicy before verifying enforcement",
			backend.ErrNotFound,
		)
	}

	observed, err := b.listSandboxRules(ctx, sandboxName)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) && len(tracked.rules) == 0 {
			observed = nil
		} else {
			return backend.PolicyStatus{
				Ref:                 ref,
				Enforced:            false,
				DefaultDenyVerified: true,
				Converged:           false,
				ObservedGeneration:  tracked.generation,
				Message:             err.Error(),
			}, err
		}
	}

	desiredSet := make(map[sbxRuleKey]struct{}, len(tracked.rules))
	for _, r := range tracked.rules {
		desiredSet[r.Key] = struct{}{}
	}
	observedCounts := make(map[sbxRuleKey]int, len(observed))
	var unexpected []string
	var duplicates []string
	for _, obs := range observed {
		observedCounts[obs.Key]++
		if _, ok := desiredSet[obs.Key]; !ok {
			unexpected = append(unexpected, obs.Key.String())
		} else if observedCounts[obs.Key] > 1 {
			duplicates = append(duplicates, obs.Key.String())
		}
	}
	var missing []string
	for _, r := range tracked.rules {
		if observedCounts[r.Key] == 0 {
			missing = append(missing, r.Key.String())
		}
	}
	if len(missing) > 0 || len(unexpected) > 0 || len(duplicates) > 0 {
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, fmt.Sprintf("missing rules: [%s]", strings.Join(missing, ", ")))
		}
		if len(unexpected) > 0 {
			parts = append(parts, fmt.Sprintf("unexpected rules: [%s]", strings.Join(unexpected, ", ")))
		}
		if len(duplicates) > 0 {
			parts = append(parts, fmt.Sprintf("duplicate rules: [%s]", strings.Join(duplicates, ", ")))
		}
		msg := fmt.Sprintf("sandbox %q network policy drift detected (%s)", sandboxName, strings.Join(parts, "; "))
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: true,
			AllowedRuleCount:    tracked.allowedRuleCount,
			DeniedRuleCount:     tracked.deniedRuleCount,
			Converged:           false,
			ObservedGeneration:  tracked.generation,
			Message:             msg,
			Warnings:            slices.Clone(tracked.warnings),
		}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			msg,
			"re-run ApplyPolicy to reconcile and prune drifted sbx rules",
			backend.ErrPolicyViolation,
		)
	}

	return backend.PolicyStatus{
		Ref:                 ref,
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    tracked.allowedRuleCount,
		DeniedRuleCount:     tracked.deniedRuleCount,
		Converged:           true,
		ObservedGeneration:  tracked.generation,
		Message:             fmt.Sprintf("Locked Down default-deny and %d sandbox-scoped rule(s) verified on %q", len(tracked.rules), sandboxName),
		Warnings:            slices.Clone(tracked.warnings),
	}, nil
}

func (b *Backend) checkParityRequirement() error {
	switch b.cfg.HTTPSInspection {
	case HTTPSInspectionForwardBypass, HTTPSInspectionL7MITM:
	default:
		return validationErr(
			"config.httpsInspection",
			fmt.Sprintf("invalid HTTPSInspectionMode %q (expected %q or %q)", b.cfg.HTTPSInspection, HTTPSInspectionForwardBypass, HTTPSInspectionL7MITM),
			"configure HTTPSInspectionForwardBypass or HTTPSInspectionL7MITM",
		)
	}
	if b.cfg.RequireStrictInnerHostParity && b.cfg.HTTPSInspection != HTTPSInspectionL7MITM {
		return capabilityErr(
			"network.innerHostVerification",
			"strict inner-Host verification parity is required, but sbx forward-bypass mode does not inspect inner HTTP Host headers on non-MITM TLS tunnels (C-09)",
			"enable HTTPSInspectionL7MITM (--method ANY --path /**) or disable RequireStrictInnerHostParity",
		)
	}
	return nil
}

func (b *Backend) listSandboxRules(ctx context.Context, sandboxName string) ([]sbxObservedRule, error) {
	// sbx v0.54.0 syntax: `sbx policy ls [SANDBOX] [flags]` (no --sandbox flag on `policy ls`).
	res, err := b.runSBX(ctx, "policy", "ls", "--no-input", "--json", sandboxName)
	if err != nil {
		var be *backend.BackendError
		if errors.As(err, &be) {
			return nil, be
		}
		return nil, classifySBXCommandError("list sandbox network policies", res, err)
	}
	rules, parseErr := parseSandboxNetworkRules(res.Stdout, sandboxName)
	if parseErr != nil {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeTransient,
			parseErr.Error(),
			"verify sbx CLI version compatibility (>= v0.54.0)",
			parseErr,
		)
	}
	return rules, nil
}

func (b *Backend) addSandboxRule(ctx context.Context, sandboxName string, spec sbxRuleSpec) error {
	verb := spec.Key.Decision
	if verb != "allow" && verb != "deny" {
		return validationErr("rule.decision", fmt.Sprintf("invalid rule decision %q", verb), "use allow or deny")
	}
	if spec.Key.Resource == "" || strings.HasPrefix(spec.Key.Resource, "-") || hasControlChars(spec.Key.Resource) {
		return validationErr("rule.resource", fmt.Sprintf("invalid rule resource %q (C-01)", spec.Key.Resource), "specify a validated <host>:<port> or CIDR resource")
	}

	args := []string{
		"policy", verb, "network",
		"--no-input",
		"--sandbox", sandboxName,
		spec.Key.Resource,
	}
	if spec.Key.Method != "" {
		args = append(args, "--method", spec.Key.Method)
	}
	if spec.Key.Path != "" {
		args = append(args, "--path", spec.Key.Path)
	}

	res, err := b.runSBX(ctx, args...)
	if err != nil {
		if isAlreadyExistsOutput(res) {
			return nil
		}
		var be *backend.BackendError
		if errors.As(err, &be) {
			return be
		}
		return classifySBXCommandError(fmt.Sprintf("%s network rule %s", verb, spec.Key.Resource), res, err)
	}
	return nil
}

func (b *Backend) removeSandboxRule(ctx context.Context, sandboxName string, obs sbxObservedRule) error {
	args := []string{
		"policy", "rm", "network",
		"--no-input",
		"--force",
		"--sandbox", sandboxName,
	}
	if obs.ID != "" {
		if err := ValidateRuleID(obs.ID); err != nil {
			return err
		}
		args = append(args, "--id", obs.ID)
	} else {
		if obs.Key.Resource == "" || strings.HasPrefix(obs.Key.Resource, "-") || hasControlChars(obs.Key.Resource) {
			return validationErr("rule.resource", fmt.Sprintf("invalid observed rule resource %q (C-01)", obs.Key.Resource), "ensure observed sbx rule resources are valid")
		}
		args = append(args, "--resource", obs.Key.Resource)
		if obs.Key.Method != "" {
			method, err := ValidateHTTPMethod("rule.method", obs.Key.Method)
			if err != nil {
				return err
			}
			args = append(args, "--method", method)
		}
		if obs.Key.Path != "" {
			path, err := ValidateHTTPPath("rule.path", obs.Key.Path)
			if err != nil {
				return err
			}
			args = append(args, "--path", path)
		}
	}

	res, err := b.runSBX(ctx, args...)
	if err != nil {
		var be *backend.BackendError
		if errors.As(err, &be) {
			return be
		}
		classified := classifySBXCommandError(fmt.Sprintf("remove network rule %s", obs.Key.Resource), res, err)
		if errors.Is(classified, backend.ErrNotFound) {
			return nil
		}
		return classified
	}
	return nil
}

// runSBX enforces C-01 before delegating to the CommandRunner: rejects empty
// binaries, shell interpreters, and control characters in binary or arguments.
func (b *Backend) runSBX(ctx context.Context, args ...string) (dockerruntime.CommandResult, error) {
	bin := strings.TrimSpace(b.cfg.SBXBinary)
	if bin == "" || hasControlChars(bin) || strings.HasPrefix(bin, "-") {
		return dockerruntime.CommandResult{}, validationErr("config.sbxBinary", "sbx binary must be non-empty without leading '-' or control characters (C-01)", "configure a clean sbx binary path")
	}
	base := strings.ToLower(filepath.Base(bin))
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh":
		return dockerruntime.CommandResult{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("shell execution (%q) is forbidden (C-01)", base),
			"invoke sbx directly via argv slices without a shell",
			intent.ErrValidation,
		)
	}
	for _, a := range args {
		if hasControlChars(a) {
			return dockerruntime.CommandResult{}, validationErr("sbx.args", fmt.Sprintf("command argument %q contains control characters (C-01)", a), "sanitize sbx CLI arguments")
		}
	}
	return b.runner.Run(ctx, dockerruntime.CommandSpec{
		Bin:  bin,
		Args: args,
	})
}

func (b *Backend) setDefaultDenyState(verified bool) {
	b.mu.Lock()
	b.defaultDenyChecked = true
	b.defaultDenyVerified = verified
	b.mu.Unlock()
}

func (b *Backend) deleteTrackedPolicy(key string) {
	b.mu.Lock()
	delete(b.policies, key)
	b.mu.Unlock()
}
