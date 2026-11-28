package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var semverRegex = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)

type preflightState struct {
	checked             bool
	ready               bool
	defaultDenyVerified bool
	lastResult          backend.PreflightResult
}

type diagnoseReport struct {
	Version string          `json:"version"`
	Checks  []diagnoseCheck `json:"checks"`
}

type diagnoseCheck struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
	Hint    string `json:"hint"`
}

type policyEntry struct {
	Name      string     `json:"name"`
	ID        string     `json:"id"`
	Policy    string     `json:"policy"`
	Decision  string     `json:"decision"`
	Action    string     `json:"action"`
	Type      string     `json:"type"`
	Resource  string     `json:"resource"`
	Resources stringList `json:"resources"`
	// ResourceType is the sbx v0.54 rule class: "network", "filesystem:read", ...
	ResourceType string        `json:"resource_type"`
	Status       string        `json:"status"`
	Protocol     string        `json:"protocol"`
	Rules        []policyEntry `json:"rules"`
	Policies     []policyEntry `json:"policies"`
}

// stringList decodes either a JSON string or an array of strings (sbx v0.54 emits
// "resources" as an array). Any other shape fails decoding, which fails closed.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = stringList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = stringList(many)
	return nil
}

// Preflight verifies fail-closed local Docker Sandbox prerequisites:
//  1. sbx binary presence and version >= v0.54.0
//  2. host hardware virtualization (kern.hv_support=1 on darwin or /dev/kvm on linux)
//  3. sandboxd daemon & Docker login readiness
//  4. active Locked Down default-deny-all baseline network policy
//
// Missing prerequisites fail closed with a structured *backend.BackendError and
// actionable remediation; unsandboxed runc fallback is strictly forbidden.
func (b *Backend) Preflight(ctx context.Context) (backend.PreflightResult, error) {
	now := time.Now().UTC()
	res := backend.PreflightResult{
		Target:  intent.TargetLocal,
		Checked: now,
	}

	var firstErr *backend.BackendError
	recordFailure := func(code backend.ErrorCode, msg, remediation string, cause error) {
		if firstErr == nil {
			firstErr = backend.NewError(intent.TargetLocal, backend.ComponentPreflight, code, msg, remediation, cause)
		}
	}

	// 1. sbx binary and minimum version check (>= v0.54.0).
	binPath, lookErr := b.prober.LookPath(b.cfg.SBXBinary)
	if lookErr != nil {
		check := backend.PreflightCheck{
			Name:        "sbx-binary",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("sbx CLI %q not found in PATH: %v", b.cfg.SBXBinary, lookErr),
			Remediation: "Install Docker Sandboxes CLI (sbx >= v0.54.0); unsandboxed runc fallback is forbidden.",
		}
		res.Checks = append(res.Checks, check)
		recordFailure(backend.ErrorCodeBackendUnavailable, check.Message, check.Remediation, lookErr)
	} else {
		verRes, verErr := b.runner.Run(ctx, CommandSpec{
			Bin:  b.cfg.SBXBinary,
			Args: []string{"--version"},
		})
		combined := combineOutput(verRes)
		if verErr != nil {
			check := backend.PreflightCheck{
				Name:        "sbx-version",
				Passed:      false,
				Required:    true,
				Message:     fmt.Sprintf("failed to execute %s --version: %s", b.cfg.SBXBinary, combined),
				Remediation: "Verify sbx CLI installation (>= v0.54.0).",
			}
			res.Checks = append(res.Checks, check)
			recordFailure(backend.ErrorCodeBackendUnavailable, check.Message, check.Remediation, verErr)
		} else if ver, ok := parseSemver(combined); !ok || compareSemver(ver, minSBXSemver()) < 0 {
			check := backend.PreflightCheck{
				Name:        "sbx-version",
				Passed:      false,
				Required:    true,
				Message:     fmt.Sprintf("sbx version %q is incompatible (require >= v%s)", combined, MinSBXVersion),
				Remediation: fmt.Sprintf("Upgrade Docker Sandboxes CLI to v%s or newer.", MinSBXVersion),
			}
			res.Checks = append(res.Checks, check)
			recordFailure(backend.ErrorCodeCapabilityUnsupported, check.Message, check.Remediation, backend.ErrCapabilityUnsupported)
		} else {
			res.Checks = append(res.Checks, backend.PreflightCheck{
				Name:     "sbx-version",
				Passed:   true,
				Required: true,
				Message:  fmt.Sprintf("sbx v%d.%d.%d verified (%s)", ver[0], ver[1], ver[2], binPath),
			})
		}
	}

	// 2. Host hardware virtualization check (kern.hv_support=1 on darwin or /dev/kvm on linux).
	virtOK, virtDetail, virtErr := b.prober.CheckVirtualization(ctx)
	if !virtOK {
		msg := fmt.Sprintf("hardware virtualization unavailable on %s/%s (%s)", b.prober.OS(), b.prober.Arch(), virtDetail)
		if virtErr != nil && !strings.Contains(msg, virtErr.Error()) {
			msg = fmt.Sprintf("%s: %v", msg, virtErr)
		}
		rem := virtualizationRemediation(b.prober.OS())
		res.Checks = append(res.Checks, backend.PreflightCheck{
			Name:        "hardware-virtualization",
			Passed:      false,
			Required:    true,
			Message:     msg,
			Remediation: rem,
		})
		recordFailure(backend.ErrorCodeCapabilityUnsupported, msg, rem, backend.ErrCapabilityUnsupported)
	} else {
		res.Checks = append(res.Checks, backend.PreflightCheck{
			Name:     "hardware-virtualization",
			Passed:   true,
			Required: true,
			Message:  fmt.Sprintf("hardware virtualization verified (%s)", virtDetail),
		})
	}

	// 3 & 4. Daemon/login readiness and Locked Down default-deny-all baseline policy.
	defaultDenyPassed := false
	if lookErr == nil {
		daemonCheck, authCheck, diagPolicyCheck := b.runDiagnoseChecks(ctx)
		res.Checks = append(res.Checks, daemonCheck)
		if !daemonCheck.Passed {
			recordFailure(backend.ErrorCodeBackendUnavailable, daemonCheck.Message, daemonCheck.Remediation, backend.ErrBackendUnavailable)
		}

		res.Checks = append(res.Checks, authCheck)
		if !authCheck.Passed {
			recordFailure(backend.ErrorCodeBackendUnavailable, authCheck.Message, authCheck.Remediation, backend.ErrBackendUnavailable)
		}

		policyCheck := b.verifyDefaultDenyPolicy(ctx, diagPolicyCheck)
		defaultDenyPassed = policyCheck.Passed
		res.Checks = append(res.Checks, policyCheck)
		if !policyCheck.Passed {
			code := backend.ErrorCodePolicyViolation
			var cause error = backend.ErrPolicyViolation
			if isLoginOrDaemonError(policyCheck.Message) {
				code = backend.ErrorCodeBackendUnavailable
				cause = backend.ErrBackendUnavailable
			}
			recordFailure(code, policyCheck.Message, policyCheck.Remediation, cause)
		}
	} else {
		daemonCheck := backend.PreflightCheck{
			Name:        "sbx-daemon",
			Passed:      false,
			Required:    true,
			Message:     "skipped: sbx CLI binary unavailable",
			Remediation: "Install sbx >= v0.54.0 and start sandboxd via 'sbx daemon start'.",
		}
		authCheck := backend.PreflightCheck{
			Name:        "docker-login",
			Passed:      false,
			Required:    true,
			Message:     "skipped: sbx CLI binary unavailable",
			Remediation: "Install sbx >= v0.54.0 and authenticate via 'sbx login'.",
		}
		policyCheck := backend.PreflightCheck{
			Name:        "default-deny-all",
			Passed:      false,
			Required:    true,
			Message:     "skipped: sbx CLI binary unavailable",
			Remediation: "Install sbx >= v0.54.0 and ensure Locked Down default-deny-all policy is active.",
		}
		res.Checks = append(res.Checks, daemonCheck, authCheck, policyCheck)
	}

	res.Ready = len(res.FailedRequired()) == 0 && firstErr == nil

	b.mu.Lock()
	b.preflight = preflightState{
		checked:             true,
		ready:               res.Ready,
		defaultDenyVerified: defaultDenyPassed,
		lastResult:          res,
	}
	b.mu.Unlock()

	if !res.Ready {
		if firstErr == nil {
			failed := res.FailedRequired()
			firstErr = backend.NewError(
				intent.TargetLocal,
				backend.ComponentPreflight,
				backend.ErrorCodeBackendUnavailable,
				failed[0].Message,
				failed[0].Remediation,
				backend.ErrBackendUnavailable,
			)
		}
		return res, firstErr
	}
	return res, nil
}

func (b *Backend) runDiagnoseChecks(ctx context.Context) (daemonCheck, authCheck backend.PreflightCheck, diagPolicy *diagnoseCheck) {
	diagRes, diagErr := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"diagnose", "--no-input", "--json"},
	})

	var rep diagnoseReport
	if jsonBytes := extractJSONObject(diagRes.Stdout); len(jsonBytes) > 0 {
		_ = json.Unmarshal(jsonBytes, &rep)
	}

	if len(rep.Checks) == 0 && diagErr != nil {
		msg := fmt.Sprintf("sbx diagnose failed: %s", combineOutput(diagRes))
		return backend.PreflightCheck{
			Name:        "sbx-daemon",
			Passed:      false,
			Required:    true,
			Message:     msg,
			Remediation: "Start the sbx daemon via 'sbx daemon start' and verify sandboxd socket permissions.",
		}, backend.PreflightCheck{
			Name:        "docker-login",
			Passed:      false,
			Required:    true,
			Message:     "Docker login state unavailable because sbx diagnose failed",
			Remediation: "Sign in via 'sbx login' (or headless 'sbx login --username <user> --password-stdin').",
		}, nil
	}

	byID := make(map[string]diagnoseCheck, len(rep.Checks))
	for _, c := range rep.Checks {
		byID[strings.ToLower(strings.TrimSpace(c.ID))] = c
	}

	// Daemon check (fail closed if missing from diagnose report).
	if dc, ok := byID["daemon"]; ok {
		passed := strings.EqualFold(dc.Status, "pass")
		hint := strings.TrimSpace(dc.Hint)
		if hint == "" {
			hint = "Start the Docker Sandboxes daemon via 'sbx daemon start'."
		}
		daemonCheck = backend.PreflightCheck{
			Name:        "sbx-daemon",
			Passed:      passed,
			Required:    true,
			Message:     formatDiagnoseMessage("sandboxd daemon", dc),
			Remediation: hint,
		}
	} else {
		daemonCheck = backend.PreflightCheck{
			Name:        "sbx-daemon",
			Passed:      false,
			Required:    true,
			Message:     "sandboxd daemon check missing from sbx diagnose output",
			Remediation: "Start the Docker Sandboxes daemon via 'sbx daemon start'.",
		}
	}

	// Authentication / Docker login check.
	if ac, ok := byID["authentication"]; ok {
		passed := strings.EqualFold(ac.Status, "pass")
		rem := strings.TrimSpace(ac.Hint)
		if rem == "" {
			rem = "Sign in to Docker via 'sbx login' (or 'echo \"$DOCKER_PAT\" | sbx login --username \"$DOCKER_USER\" --password-stdin')."
		}
		authCheck = backend.PreflightCheck{
			Name:        "docker-login",
			Passed:      passed,
			Required:    true,
			Message:     formatDiagnoseMessage("docker login", ac),
			Remediation: rem,
		}
	} else {
		authCheck = backend.PreflightCheck{
			Name:        "docker-login",
			Passed:      false,
			Required:    true,
			Message:     "docker authentication check missing from sbx diagnose output",
			Remediation: "Sign in to Docker via 'sbx login' (or 'echo \"$DOCKER_PAT\" | sbx login --username \"$DOCKER_USER\" --password-stdin').",
		}
	}

	if pc, ok := byID["global-network-policy"]; ok {
		copyPC := pc
		diagPolicy = &copyPC
	}
	return daemonCheck, authCheck, diagPolicy
}

func (b *Backend) verifyDefaultDenyPolicy(ctx context.Context, diagPolicy *diagnoseCheck) backend.PreflightCheck {
	polRes, polErr := b.runner.Run(ctx, CommandSpec{
		Bin:  b.cfg.SBXBinary,
		Args: []string{"policy", "ls", "--no-input", "--json"},
	})
	combined := combineOutput(polRes)
	if polErr != nil {
		if isLoginOrDaemonError(combined) {
			return backend.PreflightCheck{
				Name:        "default-deny-all",
				Passed:      false,
				Required:    true,
				Message:     fmt.Sprintf("cannot inspect sbx global policy: %s", combined),
				Remediation: "Ensure sandboxd is running ('sbx daemon start') and Docker login is active ('sbx login').",
			}
		}
		return backend.PreflightCheck{
			Name:        "default-deny-all",
			Passed:      false,
			Required:    true,
			Message:     fmt.Sprintf("sbx policy ls failed: %s", combined),
			Remediation: "Ensure Locked Down 'default-deny-all' policy is configured via 'sbx policy init deny-all'.",
		}
	}

	if ok, reason := evaluateDefaultDenyOutput(polRes.Stdout); ok {
		if diagPolicy != nil && strings.EqualFold(diagPolicy.Status, "fail") {
			return backend.PreflightCheck{
				Name:        "default-deny-all",
				Passed:      false,
				Required:    true,
				Message:     formatDiagnoseMessage("global-network-policy", *diagPolicy),
				Remediation: "Reset sbx policy to Locked Down via 'sbx policy init deny-all' or 'sbx policy reset'.",
			}
		}
		return backend.PreflightCheck{
			Name:     "default-deny-all",
			Passed:   true,
			Required: true,
			Message:  reason,
		}
	} else {
		return backend.PreflightCheck{
			Name:        "default-deny-all",
			Passed:      false,
			Required:    true,
			Message:     reason,
			Remediation: "Reset sbx global policy to Locked Down ('default-deny-all') via 'sbx policy init deny-all' or 'sbx policy reset'; permissive baseline policies are forbidden.",
		}
	}
}

// evaluateDefaultDenyOutput checks sbx policy ls JSON (or fallback text) output to confirm
// that default-deny-all is active and no permissive global allow-all network rule overrides it.
func evaluateDefaultDenyOutput(stdout []byte) (bool, string) {
	trimmed := strings.TrimSpace(string(stdout))
	if trimmed == "" {
		return false, "sbx policy ls returned empty output; default-deny-all baseline could not be verified"
	}

	var entries []policyEntry
	if json.Unmarshal([]byte(trimmed), &entries) == nil && len(entries) > 0 {
		hasDefaultDeny, permissiveErr := inspectPolicyEntries(entries, "")
		if permissiveErr != "" {
			return false, permissiveErr
		}
		if !hasDefaultDeny {
			return false, "Locked Down 'default-deny-all' baseline policy is missing from sbx policy ls"
		}
		return true, "Locked Down default-deny-all baseline policy verified"
	}

	// Support wrapped JSON object forms like {"policies":[...]}.
	var wrapped struct {
		Policies []policyEntry `json:"policies"`
		Rules    []policyEntry `json:"rules"`
	}
	if json.Unmarshal([]byte(trimmed), &wrapped) == nil && (len(wrapped.Policies) > 0 || len(wrapped.Rules) > 0) {
		combined := append(wrapped.Policies, wrapped.Rules...)
		hasDefaultDeny, permissiveErr := inspectPolicyEntries(combined, "")
		if permissiveErr != "" {
			return false, permissiveErr
		}
		if !hasDefaultDeny {
			return false, "Locked Down 'default-deny-all' baseline policy is missing from sbx policy ls"
		}
		return true, "Locked Down default-deny-all baseline policy verified"
	}

	// Text table fallback if sbx outputs human-readable table lines.
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "allow-all") || strings.Contains(lower, "allow when no rule") {
		return false, "permissive global network policy detected (must be Locked Down default-deny-all)"
	}
	if strings.Contains(lower, "default-deny-all") && strings.Contains(lower, "deny") {
		return true, "Locked Down default-deny-all baseline policy verified"
	}
	return false, "Locked Down 'default-deny-all' baseline policy could not be verified in sbx policy ls output"
}

func inspectPolicyEntries(entries []policyEntry, inheritedType string) (hasDefaultDeny bool, permissiveErr string) {
	for _, e := range entries {
		rawName := firstNonEmpty(e.Name, e.Policy, e.ID)
		name := strings.ToLower(strings.TrimSpace(rawName))
		decision := strings.ToLower(strings.TrimSpace(firstNonEmpty(e.Decision, e.Action)))
		resources := append([]string{}, e.Resources...)
		if r := strings.TrimSpace(e.Resource); r != "" {
			resources = append(resources, r)
		}
		wildcard := false
		for _, r := range resources {
			if r = strings.TrimSpace(r); r == "**" || r == "*" {
				wildcard = true
			}
		}
		typ := strings.ToLower(strings.TrimSpace(firstNonEmpty(e.Type, e.ResourceType)))
		if typ == "" {
			typ = inheritedType
		}
		status := strings.ToLower(strings.TrimSpace(e.Status))
		active := status == "" || status == "active" || status == "enabled"
		// Unknown statuses are treated as live for permissive detection (fail closed).
		disabled := status == "inactive" || status == "disabled"

		// B1: filesystem rules (default-fs-*-allow-all) do not govern network egress.
		// Rules with an unknown/empty type stay in scope so they fail closed.
		isFilesystem := strings.HasPrefix(typ, "filesystem") || strings.HasPrefix(typ, "fs")
		isNetworkRule := typ == "network" || typ == "net"
		if !isFilesystem && !disabled {
			if (typ == "" || isNetworkRule) && strings.Contains(name, "allow-all") ||
				(isNetworkRule || typ == "") && strings.Contains(decision, "allow") && wildcard {
				label := rawName
				if label == "" {
					label = strings.Join(resources, ",")
				}
				return false, fmt.Sprintf("permissive global network policy %q detected (must be Locked Down default-deny-all)", label)
			}
		}

		if len(e.Rules) > 0 {
			nestedDeny, nestedPermissive := inspectPolicyEntries(e.Rules, typ)
			if nestedPermissive != "" {
				return false, nestedPermissive
			}
			if nestedDeny {
				hasDefaultDeny = true
			}
		}
		if len(e.Policies) > 0 {
			nestedDeny, nestedPermissive := inspectPolicyEntries(e.Policies, typ)
			if nestedPermissive != "" {
				return false, nestedPermissive
			}
			if nestedDeny {
				hasDefaultDeny = true
			}
		}

		// The baseline must be an active network deny; when resources are declared
		// they must cover "**".
		if name == "default-deny-all" && active && !isFilesystem && (typ == "" || isNetworkRule) &&
			(decision == "" || strings.Contains(decision, "deny")) &&
			(len(resources) == 0 || wildcard) {
			hasDefaultDeny = true
		}
	}
	return hasDefaultDeny, ""
}

func formatDiagnoseMessage(prefix string, c diagnoseCheck) string {
	msg := strings.TrimSpace(c.Message)
	detail := strings.TrimSpace(c.Detail)
	switch {
	case msg != "" && detail != "":
		return fmt.Sprintf("%s: %s (%s)", prefix, msg, detail)
	case msg != "":
		return fmt.Sprintf("%s: %s", prefix, msg)
	case detail != "":
		return fmt.Sprintf("%s: %s", prefix, detail)
	default:
		return fmt.Sprintf("%s: status=%s", prefix, c.Status)
	}
}

func extractJSONObject(b []byte) []byte {
	s := string(b)
	idx := strings.IndexByte(s, '{')
	if idx < 0 {
		return nil
	}
	return []byte(s[idx:])
}

func isLoginOrDaemonError(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "docker login") ||
		strings.Contains(l, "not authenticated") ||
		strings.Contains(l, "login service unavailable") ||
		strings.Contains(l, "daemon") ||
		strings.Contains(l, "sandboxd")
}

func virtualizationRemediation(goos string) string {
	switch goos {
	case "darwin":
		return "Run on Apple Silicon macOS with Apple Virtualization enabled (kern.hv_support=1); unsandboxed runc fallback is forbidden."
	case "linux":
		return "Enable KVM hardware virtualization (/dev/kvm) and ensure the runner user belongs to the kvm group; unsandboxed runc fallback is forbidden."
	default:
		return "Run on a supported host OS (macOS Apple Silicon or Linux with /dev/kvm); unsandboxed runc fallback is forbidden."
	}
}

func minSBXSemver() [3]int {
	v, _ := parseSemver(MinSBXVersion)
	return v
}

func parseSemver(s string) ([3]int, bool) {
	m := semverRegex.FindStringSubmatch(s)
	if len(m) != 4 {
		return [3]int{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return [3]int{}, false
	}
	return [3]int{maj, min, pat}, true
}

func compareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func combineOutput(res CommandResult) string {
	out := strings.TrimSpace(string(res.Stdout))
	errOut := strings.TrimSpace(string(res.Stderr))
	switch {
	case out != "" && errOut != "":
		return out + "; " + errOut
	case errOut != "":
		return errOut
	default:
		return out
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
