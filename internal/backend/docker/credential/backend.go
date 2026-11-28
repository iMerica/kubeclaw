package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// DefaultSBXBinary is the default Docker Sandboxes CLI binary name.
	DefaultSBXBinary = dockerruntime.DefaultSBXBinary

	// DefaultPlaceholderTemplate is passed to `sbx secret set-custom --placeholder`.
	DefaultPlaceholderTemplate = "kc-ph-{rand}"
)

var kubeclawPlaceholderRegex = regexp.MustCompile(`kc-ph-[a-zA-Z0-9_-]+`)

// CommandSpec describes an explicit argv-slice process invocation.
// Secret values must only ever be placed in Stdin, never in Args or Env.
type CommandSpec = dockerruntime.CommandSpec

// CommandResult captures stdout, stderr, and exit code from a SecretRunner execution.
type CommandResult = dockerruntime.CommandResult

// SecretRunner executes external binaries (such as sbx) via argv slices and supports
// delivering secret values strictly via stdin (C-01 / ADR-009).
type SecretRunner interface {
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
}

// Config configures the local Docker Sandboxes (sbx v0.54.0) CredentialBackend.
type Config struct {
	// SBXBinary is the sbx CLI binary name or path (defaults to "sbx").
	SBXBinary string

	// Runner executes sbx secret commands via argv slices and stdin (never sh -c).
	Runner SecretRunner

	// Resolver resolves secret references locally without exposing values in errors.
	Resolver SecretResolver

	// SecretsDir optionally configures a host secret file directory for the default resolver.
	SecretsDir string

	// EnableKeychain enables macOS keychain lookup in the default resolver when Resolver is nil.
	EnableKeychain bool

	// HostOS optionally overrides runtime.GOOS for the default KeychainResolver.
	HostOS string
}

type boundCredentialRecord struct {
	Env         string
	Placeholder string
	Header      string
	Prefix      string
	Hosts       []string
}

// Backend implements backend.CredentialBackend for Docker Sandboxes (sbx v0.54.0).
type Backend struct {
	cfg      Config
	runner   SecretRunner
	resolver SecretResolver

	mu       sync.RWMutex
	bound    map[string]map[string]boundCredentialRecord // ref.Key() -> credName -> record
	lastBind map[string]backend.CredentialStatus         // ref.Key() -> last successful non-dry-run bind
}

var _ backend.CredentialBackend = (*Backend)(nil)

// New constructs a Docker Sandbox CredentialBackend with fail-closed defaults.
func New(cfg Config) *Backend {
	if strings.TrimSpace(cfg.SBXBinary) == "" {
		cfg.SBXBinary = DefaultSBXBinary
	}
	if cfg.Runner == nil {
		cfg.Runner = &dockerruntime.ExecCommandRunner{}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = NewDefaultResolver(cfg.SecretsDir, cfg.Runner, cfg.EnableKeychain, cfg.HostOS)
	}
	return &Backend{
		cfg:      cfg,
		runner:   cfg.Runner,
		resolver: cfg.Resolver,
		bound:    make(map[string]map[string]boundCredentialRecord),
		lastBind: make(map[string]backend.CredentialStatus),
	}
}

// NewWithDefaults constructs a Docker Sandbox CredentialBackend using default configuration.
func NewWithDefaults() *Backend {
	return New(Config{})
}

// ValidateSources verifies that desired credential intent is valid and that every
// referenced secret resolves to a non-empty value without leaking secret bytes into errors.
func (b *Backend) ValidateSources(ctx context.Context, desired *intent.OpenClawIntent) error {
	plan, err := validateWorkloadIntent(desired)
	if err != nil {
		return err
	}
	resolved, err := b.resolvePlanSecrets(ctx, plan.creds)
	wipeResolvedSecrets(resolved)
	return err
}

// BindCredentials validates sources, reconciles mediated custom secrets via
// `sbx secret set-custom --value-stdin`, prunes stale sandbox-scoped custom secrets,
// and reports CredentialStatus matching C-03 and conformance invariants.
func (b *Backend) BindCredentials(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.CredentialStatus, error) {
	plan, err := validateWorkloadIntent(desired)
	if err != nil {
		return backend.CredentialStatus{}, err
	}

	resolvedSecrets, err := b.resolvePlanSecrets(ctx, plan.creds)
	if err != nil {
		return backend.CredentialStatus{}, err
	}
	defer wipeResolvedSecrets(resolvedSecrets)

	if opts.DryRun {
		return buildCredentialStatus(plan, desired.Generation, "dry-run: verified credential sources and mediation plan"), nil
	}

	// Inspect currently bound sandbox-scoped custom secrets so stale ones are pruned deterministically.
	// BindCredentials can run before Runtime.Ensure creates the sandbox, so ErrNotFound means none exist yet.
	existingEntries, err := b.listSandboxSecrets(ctx, plan.sandboxName, resolvedSecrets)
	if err != nil {
		if !errors.Is(err, backend.ErrNotFound) {
			return backend.CredentialStatus{}, err
		}
		existingEntries = nil
	}
	existingPlaceholders := placeholdersOf(existingEntries)
	existingByEnv := make(map[string]secretListEntry, len(existingEntries))
	for _, e := range existingEntries {
		if env := firstNonEmpty(e.Env, e.EnvName, e.EnvSnake); env != "" {
			existingByEnv[env] = e
		}
	}
	removed := make(map[string]struct{})

	activePlaceholders := make(map[string]struct{})
	newRecords := make(map[string]boundCredentialRecord)

	for _, cred := range plan.creds {
		if cred.Expose != intent.CredentialExposeMediated {
			continue
		}
		secretVal := resolvedSecrets[cred.Name]
		// B6b: an env already bound in this sandbox scope is updated in place by reusing its
		// placeholder. If its host targets differ, remove it first so no stale target survives.
		reuse := ""
		if prev, ok := existingByEnv[cred.Env]; ok {
			if sameHostSet(prev.Targets, cred.Hosts) {
				reuse = prev.Placeholder
			} else {
				if rmErr := b.removeCustomSecret(ctx, plan.sandboxName, prev.Placeholder, resolvedSecrets); rmErr != nil && !errors.Is(rmErr, backend.ErrNotFound) {
					return backend.CredentialStatus{}, rmErr
				}
				removed[prev.Placeholder] = struct{}{}
			}
		}
		ph, bindErr := b.setCustomSecret(ctx, plan.sandboxName, cred, secretVal, reuse, resolvedSecrets)
		if bindErr != nil {
			return backend.CredentialStatus{}, bindErr
		}
		if ph != "" {
			activePlaceholders[ph] = struct{}{}
		}
		newRecords[cred.Name] = boundCredentialRecord{
			Env:         cred.Env,
			Placeholder: ph,
			Header:      cred.Inject.Header,
			Prefix:      cred.Inject.Prefix,
			Hosts:       slices.Clone(cred.Hosts),
		}
	}

	// Merge previously tracked placeholders for this workload so stale entries are pruned even if
	// an external listing omits them.
	b.mu.RLock()
	prevRecords := b.bound[plan.ref.Key()]
	for _, rec := range prevRecords {
		if rec.Placeholder != "" && !slices.Contains(existingPlaceholders, rec.Placeholder) {
			existingPlaceholders = append(existingPlaceholders, rec.Placeholder)
		}
	}
	b.mu.RUnlock()
	sort.Strings(existingPlaceholders)

	for _, oldPh := range existingPlaceholders {
		if _, keep := activePlaceholders[oldPh]; keep {
			continue
		}
		if _, done := removed[oldPh]; done {
			continue
		}
		if rmErr := b.removeCustomSecret(ctx, plan.sandboxName, oldPh, resolvedSecrets); rmErr != nil {
			if errors.Is(rmErr, backend.ErrNotFound) {
				continue
			}
			return backend.CredentialStatus{}, rmErr
		}
	}

	msg := fmt.Sprintf("bound %d mediated and %d gateway credentials for sandbox %q",
		len(newRecords), plan.gatewayCnt, plan.sandboxName)
	if plan.unsafeEnv {
		msg = fmt.Sprintf("bound credentials for sandbox %q with unsafe expose=env active", plan.sandboxName)
	}
	st := buildCredentialStatus(plan, desired.Generation, msg)

	b.mu.Lock()
	if len(newRecords) == 0 {
		delete(b.bound, plan.ref.Key())
	} else {
		b.bound[plan.ref.Key()] = newRecords
	}
	b.lastBind[plan.ref.Key()] = cloneCredentialStatus(st)
	b.mu.Unlock()

	return st, nil
}

// UnbindCredentials deterministically removes all sandbox-scoped custom secrets for ref.
// Missing secrets or already-deleted sandboxes (ErrNotFound) succeed idempotently.
func (b *Backend) UnbindCredentials(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return err
	}

	placeholders, listErr := b.listSandboxPlaceholders(ctx, sandboxName, nil)
	if listErr != nil && !errors.Is(listErr, backend.ErrNotFound) {
		return listErr
	}

	seen := make(map[string]struct{}, len(placeholders))
	for _, ph := range placeholders {
		seen[ph] = struct{}{}
	}

	b.mu.RLock()
	for _, rec := range b.bound[ref.Key()] {
		if rec.Placeholder != "" {
			seen[rec.Placeholder] = struct{}{}
		}
	}
	b.mu.RUnlock()

	all := make([]string, 0, len(seen))
	for ph := range seen {
		all = append(all, ph)
	}
	sort.Strings(all)

	for _, ph := range all {
		if rmErr := b.removeCustomSecret(ctx, sandboxName, ph, nil); rmErr != nil {
			if errors.Is(rmErr, backend.ErrNotFound) {
				continue
			}
			if opts.Force && !errors.Is(rmErr, backend.ErrBackendUnavailable) {
				continue
			}
			return rmErr
		}
	}

	b.mu.Lock()
	delete(b.bound, ref.Key())
	delete(b.lastBind, ref.Key())
	b.mu.Unlock()
	return nil
}

// CredentialStatus is a cheap read-only accessor returning the last successful non-dry-run
// BindCredentials result for ref. It runs no commands and holds no secret values. It returns
// backend.ErrNotFound when nothing is bound (never bound, or unbound since). It satisfies the
// W3-P06 doctor CredentialProbe.
func (b *Backend) CredentialStatus(_ context.Context, ref backend.WorkloadRef) (backend.CredentialStatus, error) {
	b.mu.RLock()
	st, ok := b.lastBind[ref.Key()]
	b.mu.RUnlock()
	if !ok {
		return backend.CredentialStatus{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			"no credential bind recorded for workload",
			"run BindCredentials first",
			backend.ErrNotFound,
		)
	}
	return cloneCredentialStatus(st), nil
}

func cloneCredentialStatus(st backend.CredentialStatus) backend.CredentialStatus {
	st.Warnings = slices.Clone(st.Warnings)
	return st
}

// Placeholders returns a defensive copy of env-var -> placeholder bindings recorded for ref.
// It never contains real secret values.
func (b *Backend) Placeholders(ref backend.WorkloadRef) map[string]string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	recs := b.bound[ref.Key()]
	if len(recs) == 0 {
		return nil
	}
	out := make(map[string]string, len(recs))
	for _, r := range recs {
		if r.Env != "" && r.Placeholder != "" {
			out[r.Env] = r.Placeholder
		}
	}
	return maps.Clone(out)
}

func (b *Backend) resolvePlanSecrets(ctx context.Context, creds []intent.CredentialIntent) (map[string][]byte, error) {
	resolved := make(map[string][]byte, len(creds))
	cleanupOnErr := func() {
		wipeResolvedSecrets(resolved)
	}

	for _, cred := range creds {
		val, err := b.resolver.Resolve(ctx, SecretQuery{
			CredentialName: cred.Name,
			Provider:       cred.Provider,
			SecretName:     cred.SecretName,
			SecretKey:      cred.SecretKey,
		})
		if err != nil {
			cleanupOnErr()
			return nil, sanitizeResolverError(cred, err)
		}
		if len(val) == 0 {
			cleanupOnErr()
			return nil, emptySecretError(SecretQuery{
				CredentialName: cred.Name,
				Provider:       cred.Provider,
				SecretName:     cred.SecretName,
				SecretKey:      cred.SecretKey,
			})
		}
		resolved[cred.Name] = val
	}
	return resolved, nil
}

func (b *Backend) setCustomSecret(
	ctx context.Context,
	sandboxName string,
	cred intent.CredentialIntent,
	secretVal []byte,
	reusePlaceholder string,
	allSecrets map[string][]byte,
) (string, error) {
	placeholderArg := DefaultPlaceholderTemplate
	if reusePlaceholder != "" {
		if err := validatePlaceholder(reusePlaceholder); err != nil {
			return "", err
		}
		placeholderArg = reusePlaceholder
	}
	args := []string{
		"secret",
		"set-custom",
		"--no-input",
		"--sandbox", sandboxName,
	}
	for _, host := range cred.Hosts {
		args = append(args, "--host", host)
	}
	args = append(args,
		"--env", cred.Env,
		"--placeholder", placeholderArg,
		"--value-stdin",
	)

	res, err := b.runSBX(ctx, CommandSpec{
		Bin:   b.cfg.SBXBinary,
		Args:  args,
		Stdin: secretVal,
	}, allSecrets)
	if err != nil {
		return "", classifySBXSecretError("set custom secret", res, err, allSecrets)
	}

	ph := parsePlaceholderFromOutput(res.Stdout)
	if reusePlaceholder != "" {
		// In-place update may print nothing; it must never swap to a different placeholder.
		if ph != "" && ph != reusePlaceholder {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("sbx secret set-custom changed placeholder for credential %q during in-place update", cred.Name),
				"verify sbx CLI version compatibility (>= v0.54.0)",
				backend.ErrPolicyViolation,
			)
		}
		ph = reusePlaceholder
	}
	if ph == "" {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeTransient,
			fmt.Sprintf("sbx secret set-custom did not emit a kc-ph-* placeholder for credential %q", cred.Name),
			"verify sbx CLI version compatibility (>= v0.54.0)",
			nil,
		)
	}
	if err := validatePlaceholder(ph); err != nil {
		return "", err
	}
	return ph, nil
}

func (b *Backend) listSandboxPlaceholders(
	ctx context.Context,
	sandboxName string,
	allSecrets map[string][]byte,
) ([]string, error) {
	entries, err := b.listSandboxSecrets(ctx, sandboxName, allSecrets)
	if err != nil {
		return nil, err
	}
	return placeholdersOf(entries), nil
}

// sameHostSet compares sbx targets to desired hosts as case-insensitive sets.
func sameHostSet(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, h := range in {
			out = append(out, strings.ToLower(strings.TrimSpace(h)))
		}
		sort.Strings(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func placeholdersOf(entries []secretListEntry) []string {
	seen := make(map[string]struct{}, len(entries))
	var out []string
	for _, e := range entries {
		if _, ok := seen[e.Placeholder]; !ok {
			seen[e.Placeholder] = struct{}{}
			out = append(out, e.Placeholder)
		}
	}
	sort.Strings(out)
	return out
}

func (b *Backend) listSandboxSecrets(
	ctx context.Context,
	sandboxName string,
	allSecrets map[string][]byte,
) ([]secretListEntry, error) {
	res, err := b.runSBX(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"secret", "ls", "--no-input", "--sandbox", sandboxName, "--json"},
	}, allSecrets)
	if err != nil {
		return nil, classifySBXSecretError("list sandbox secrets", res, err, allSecrets)
	}

	return parseSandboxSecretEntries(res.Stdout, sandboxName)
}

func (b *Backend) removeCustomSecret(
	ctx context.Context,
	sandboxName string,
	placeholder string,
	allSecrets map[string][]byte,
) error {
	if err := validatePlaceholder(placeholder); err != nil {
		return err
	}
	res, err := b.runSBX(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"secret", "rm", "-f", "--no-input", "--sandbox", sandboxName, "--placeholder", placeholder},
	}, allSecrets)
	if err != nil {
		return classifySBXSecretError("remove custom secret", res, err, allSecrets)
	}
	return nil
}

func (b *Backend) runSBX(ctx context.Context, spec CommandSpec, secrets map[string][]byte) (CommandResult, error) {
	if err := enforceSafeSecretArgs(spec); err != nil {
		return CommandResult{}, err
	}
	res, err := b.runner.Run(ctx, spec)
	if len(secrets) > 0 {
		res.Stdout = redactSecretBytes(res.Stdout, secrets)
		res.Stderr = redactSecretBytes(res.Stderr, secrets)
	}
	return res, err
}

func enforceSafeSecretArgs(spec CommandSpec) error {
	for _, arg := range spec.Args {
		trimmed := strings.TrimSpace(arg)
		lower := strings.ToLower(trimmed)
		switch {
		case lower == "--value", strings.HasPrefix(lower, "--value="),
			lower == "--token", strings.HasPrefix(lower, "--token="),
			lower == "-t", strings.HasPrefix(lower, "-t="),
			strings.HasPrefix(trimmed, "-t") && len(trimmed) > 2,
			lower == "--show-error", strings.HasPrefix(lower, "--show-error="):
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("forbidden sbx secret flag %q: secret values must only be delivered via stdin (C-01 / ADR-009)", arg),
				"use --value-stdin and pass secret material only in CommandSpec.Stdin",
				backend.ErrPolicyViolation,
			)
		}
	}
	return nil
}

func buildCredentialStatus(plan validatedPlan, generation int64, msg string) backend.CredentialStatus {
	return backend.CredentialStatus{
		Ref:                plan.ref,
		Mediated:           !plan.unsafeEnv,
		UnsafeEnvActive:    plan.unsafeEnv,
		BoundCount:         len(plan.creds),
		GatewayBoundCount:  plan.gatewayCnt,
		ValidatedSources:   true,
		ObservedGeneration: generation,
		Message:            msg,
		Warnings:           slices.Clone(plan.warnings),
	}
}

func parsePlaceholderFromOutput(stdout []byte) string {
	m := kubeclawPlaceholderRegex.Find(stdout)
	if len(m) == 0 {
		return ""
	}
	return string(m)
}

type secretListEntry struct {
	Sandbox     string   `json:"sandbox"`
	SandboxName string   `json:"sandboxName"`
	Scope       string   `json:"scope"`
	Placeholder string   `json:"placeholder"`
	Env         string   `json:"env"`
	EnvName     string   `json:"envName"`
	EnvSnake    string   `json:"env_name"`
	Targets     []string `json:"targets"`
}

// secretListKeys are the top-level array keys accepted in a wrapped `sbx secret ls --json`
// object. sbx v0.54 emits "custom_secrets" (B6a); "customSecrets" is kept for older builds.
var secretListKeys = []string{"secrets", "items", "custom", "customSecrets", "custom_secrets"}

func parseSandboxPlaceholders(stdout []byte, sandboxName string) ([]string, error) {
	entries, err := parseSandboxSecretEntries(stdout, sandboxName)
	if err != nil {
		return nil, err
	}
	return placeholdersOf(entries), nil
}

// parseSandboxSecretEntries returns validated custom-secret entries scoped to sandboxName,
// excluding the reserved broker token. JSON that does not match a known shape fails closed.
func parseSandboxSecretEntries(stdout []byte, sandboxName string) ([]secretListEntry, error) {
	trimmed := strings.TrimSpace(string(stdout))
	if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "no secrets found") {
		return nil, nil
	}

	if strings.HasPrefix(trimmed, "[") {
		var entries []secretListEntry
		if err := json.Unmarshal([]byte(trimmed), &entries); err != nil {
			return nil, unknownSecretListShape(err)
		}
		return filterSecretEntries(entries, sandboxName)
	}

	if strings.HasPrefix(trimmed, "{") {
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &raw) == nil {
			var combined []secretListEntry
			known := false
			for _, k := range secretListKeys {
				v, ok := raw[k]
				if !ok {
					continue
				}
				known = true
				var part []secretListEntry
				if err := json.Unmarshal(v, &part); err != nil {
					return nil, unknownSecretListShape(fmt.Errorf("key %q: %w", k, err))
				}
				combined = append(combined, part...)
			}
			if !known {
				// A single NDJSON object is a bare entry; anything else is unknown.
				if _, hasPh := raw["placeholder"]; !hasPh {
					return nil, unknownSecretListShape(errors.New("no known secret list key"))
				}
				var e secretListEntry
				if err := json.Unmarshal([]byte(trimmed), &e); err != nil {
					return nil, unknownSecretListShape(err)
				}
				combined = []secretListEntry{e}
			}
			return filterSecretEntries(combined, sandboxName)
		}

		// NDJSON (one JSON object per line).
		var ndEntries []secretListEntry
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var e secretListEntry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, unknownSecretListShape(err)
			}
			ndEntries = append(ndEntries, e)
		}
		return filterSecretEntries(ndEntries, sandboxName)
	}

	// Table text fallback: only accept lines where sandboxName matches an exact token.
	seen := make(map[string]struct{})
	var out []secretListEntry
	for _, line := range strings.Split(trimmed, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !slices.Contains(fields, sandboxName) {
			continue
		}
		if slices.Contains(fields, ReservedBrokerTokenEnv) {
			continue
		}
		for _, match := range kubeclawPlaceholderRegex.FindAllString(line, -1) {
			if err := validatePlaceholder(match); err != nil {
				return nil, err
			}
			if _, ok := seen[match]; !ok {
				seen[match] = struct{}{}
				out = append(out, secretListEntry{Scope: sandboxName, Placeholder: match})
			}
		}
	}
	return out, nil
}

func unknownSecretListShape(cause error) error {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodeTransient,
		fmt.Sprintf("unrecognized sbx secret ls --json shape: %v", cause),
		"verify sbx CLI version compatibility (>= v0.54.0)",
		cause,
	)
}

func filterSecretEntries(entries []secretListEntry, sandboxName string) ([]secretListEntry, error) {
	var out []secretListEntry
	for _, e := range entries {
		sb := firstNonEmpty(e.Sandbox, e.SandboxName, e.Scope)
		if sb != "" && sb != sandboxName {
			continue
		}
		ph := strings.TrimSpace(e.Placeholder)
		if ph == "" {
			continue
		}
		// Preserve only the exact reserved broker token env (owned by tools.Manager).
		if firstNonEmpty(e.Env, e.EnvName, e.EnvSnake) == ReservedBrokerTokenEnv {
			continue
		}
		if err := validatePlaceholder(ph); err != nil {
			return nil, err
		}
		e.Placeholder = ph
		out = append(out, e)
	}
	return out, nil
}

func classifySBXSecretError(op string, res CommandResult, runErr error, secrets map[string][]byte) *backend.BackendError {
	if errors.Is(runErr, exec.ErrNotFound) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: sbx CLI binary unavailable", op),
			"install Docker Sandboxes CLI (sbx >= v0.54.0)",
			backend.ErrBackendUnavailable,
		)
	}

	// If runErr is already a structured BackendError (e.g., from validateCommandSpec / enforceSafeSecretArgs),
	// preserve its code and sentinel while ensuring zero secret leakage.
	var existing *backend.BackendError
	if errors.As(runErr, &existing) {
		return existing
	}

	combined := combineSanitizedOutput(res, secrets)
	lower := strings.ToLower(combined)

	if strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such sandbox") ||
		strings.Contains(lower, "no such secret") ||
		strings.Contains(lower, "does not exist") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: resource not found (%s)", op, combined),
			"verify the sandbox and secret reference exist",
			backend.ErrNotFound,
		)
	}

	if isLoginOrDaemonError(lower) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: %s", op, combined),
			"ensure sandboxd daemon is running ('sbx daemon start') and Docker login is active ('sbx login')",
			backend.ErrBackendUnavailable,
		)
	}

	errText := ""
	if runErr != nil {
		errText = string(redactSecretBytes([]byte(runErr.Error()), secrets))
	}
	msg := combined
	if msg == "" {
		msg = errText
	}
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed (exit=%d): %s", op, res.ExitCode, msg),
		"inspect sbx daemon logs or verify sbx secret configuration",
		nil,
	)
}

func sanitizeResolverError(cred intent.CredentialIntent, err error) error {
	var bErr *backend.BackendError
	if errors.As(err, &bErr) {
		return bErr
	}
	if errors.Is(err, backend.ErrNotFound) {
		return secretNotFoundError(SecretQuery{
			CredentialName: cred.Name,
			Provider:       cred.Provider,
			SecretName:     cred.SecretName,
			SecretKey:      cred.SecretKey,
		}, "secret not found")
	}
	if errors.Is(err, backend.ErrCapabilityUnsupported) || errors.Is(err, intent.ErrCapability) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("credential %q source cannot be resolved on local backend", cred.Name),
			"configure a supported local secret resolver",
			backend.ErrCapabilityUnsupported,
		)
	}
	if errors.Is(err, backend.ErrPolicyViolation) || errors.Is(err, intent.ErrValidation) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("credential %q failed source policy validation", cred.Name),
			"verify secret source permissions and identifiers",
			backend.ErrPolicyViolation,
		)
	}
	// Do not embed arbitrary third-party error text that might echo secret payloads.
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodeBackendUnavailable,
		fmt.Sprintf("failed to resolve secret %q key %q for credential %q (provider=%s)",
			cred.SecretName, cred.SecretKey, cred.Name, cred.Provider),
		"verify local secret store configuration and permissions",
		backend.ErrBackendUnavailable,
	)
}

func combineSanitizedOutput(res CommandResult, secrets map[string][]byte) string {
	out := strings.TrimSpace(string(redactSecretBytes(res.Stdout, secrets)))
	errOut := strings.TrimSpace(string(redactSecretBytes(res.Stderr, secrets)))
	switch {
	case out != "" && errOut != "":
		return out + "; " + errOut
	case errOut != "":
		return errOut
	default:
		return out
	}
}

func redactSecretBytes(in []byte, secrets map[string][]byte) []byte {
	if len(in) == 0 || len(secrets) == 0 {
		return in
	}
	out := bytes.Clone(in)
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		out = bytes.ReplaceAll(out, secret, []byte("[REDACTED]"))
		trimmed := bytes.TrimSpace(secret)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, secret) {
			out = bytes.ReplaceAll(out, trimmed, []byte("[REDACTED]"))
		}
	}
	return out
}

func wipeResolvedSecrets(secrets map[string][]byte) {
	for k, v := range secrets {
		clear(v)
		delete(secrets, k)
	}
}

func isLoginOrDaemonError(lower string) bool {
	return strings.Contains(lower, "docker login") ||
		strings.Contains(lower, "not authenticated") ||
		strings.Contains(lower, "login service unavailable") ||
		strings.Contains(lower, "daemon") ||
		strings.Contains(lower, "sandboxd")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
