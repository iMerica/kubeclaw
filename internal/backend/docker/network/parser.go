package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type sbxPolicyEntry struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Policy    string           `json:"policy"`
	Sandbox   string           `json:"sandbox"`
	Scope     string           `json:"scope"`
	Decision  string           `json:"decision"`
	Action    string           `json:"action"`
	Type      string           `json:"type"`
	Resource  string           `json:"resource"`
	Resources string           `json:"resources"`
	Host      string           `json:"host"`
	Target    string           `json:"target"`
	Protocol  string           `json:"protocol"`
	Method    string           `json:"method"`
	Path      string           `json:"path"`
	Editable  *bool            `json:"editable"`
	Rules     []sbxPolicyEntry `json:"rules"`
	Policies  []sbxPolicyEntry `json:"policies"`
}

// evaluateDefaultDenyOutput inspects `sbx policy ls --no-input --json` output
// to confirm Locked Down default-deny-all is active and no permissive global
// allow-all network/HTTP rule overrides it. Malformed or non-JSON output fails closed.
func evaluateDefaultDenyOutput(stdout []byte) (bool, string) {
	trimmed := strings.TrimSpace(string(stdout))
	if trimmed == "" {
		return false, "sbx policy ls returned empty output; Locked Down default-deny-all baseline could not be verified"
	}

	entries, ok := decodePolicyEntries(trimmed)
	if !ok {
		return false, "sbx policy ls --json returned malformed or non-JSON output; refusing to trust default-deny-all baseline (fail-closed)"
	}
	if len(entries) == 0 {
		return false, "Locked Down 'default-deny-all' baseline policy is missing from sbx policy ls"
	}
	hasDefaultDeny, permissiveErr := inspectGlobalDefaultDeny(entries, "")
	if permissiveErr != "" {
		return false, permissiveErr
	}
	if !hasDefaultDeny {
		return false, "Locked Down 'default-deny-all' baseline policy is missing from sbx policy ls"
	}
	return true, "Locked Down default-deny-all baseline policy verified"
}

func inspectGlobalDefaultDeny(entries []sbxPolicyEntry, inheritedType string) (hasDefaultDeny bool, permissiveErr string) {
	for _, e := range entries {
		rawName := firstNonEmpty(e.Name, e.Policy, e.ID)
		name := strings.ToLower(strings.TrimSpace(rawName))
		decision := strings.ToLower(strings.TrimSpace(firstNonEmpty(e.Decision, e.Action)))
		res := normalizeSBXResource(firstNonEmpty(e.Resource, e.Resources, e.Host, e.Target))
		typ := strings.ToLower(strings.TrimSpace(e.Type))
		if typ == "" {
			typ = inheritedType
		}

		isFilesystemRule := typ == "filesystem" || typ == "fs" || name == "local-policy" || strings.HasPrefix(name, "default-fs-")
		isNetworkRule := typ == "network" || typ == "net" || typ == "http" || typ == "https" || (typ == "" && !isFilesystemRule)
		if strings.Contains(name, "allow-all") || (isNetworkRule && strings.Contains(decision, "allow") && isPermissiveCatchAllResource(res)) {
			label := rawName
			if label == "" {
				label = res
			}
			return false, fmt.Sprintf("permissive global network policy %q detected (must be Locked Down default-deny-all)", label)
		}

		if len(e.Rules) > 0 {
			nestedDeny, nestedPermissive := inspectGlobalDefaultDeny(e.Rules, typ)
			if nestedPermissive != "" {
				return false, nestedPermissive
			}
			if nestedDeny {
				hasDefaultDeny = true
			}
		}
		if len(e.Policies) > 0 {
			nestedDeny, nestedPermissive := inspectGlobalDefaultDeny(e.Policies, typ)
			if nestedPermissive != "" {
				return false, nestedPermissive
			}
			if nestedDeny {
				hasDefaultDeny = true
			}
		}

		if name == "default-deny-all" && (decision == "" || strings.Contains(decision, "deny")) {
			hasDefaultDeny = true
		}
	}
	return hasDefaultDeny, ""
}

func isPermissiveCatchAllResource(res string) bool {
	for _, part := range strings.Split(res, ",") {
		if isSingleCatchAllToken(part) {
			return true
		}
	}
	return false
}

func isSingleCatchAllToken(raw string) bool {
	tok := normalizeSBXResource(raw)
	if tok == "" {
		return false
	}
	switch tok {
	case "**", "*", "*:*", "**:*", "0.0.0.0/0", "::/0", "[::/0]":
		return true
	}

	// Handle bracketed IPv6/CIDR with optional port, e.g. "[::/0]:443" or "[::/0]:*".
	host := tok
	if strings.HasPrefix(tok, "[") {
		if end := strings.IndexByte(tok, ']'); end > 1 {
			host = tok[1:end]
		}
	} else if strings.Count(tok, ":") == 1 {
		// Strip single host:port or cidr:port suffix (e.g. "**:443", "*:443", "0.0.0.0/0:*").
		host = tok[:strings.IndexByte(tok, ':')]
	} else if strings.HasPrefix(tok, "::/0:") {
		host = "::/0"
	}

	switch host {
	case "**", "*", "0.0.0.0/0", "::/0":
		return true
	}
	if pfx, err := netip.ParsePrefix(host); err == nil && pfx.Masked().Bits() == 0 {
		return true
	}
	return false
}

// parseSandboxNetworkRules extracts ONLY sandbox-scoped network rules belonging
// to sandboxName from `sbx policy ls --no-input --json <sandboxName>` output.
// Global baseline policies (default-deny-all, local-policy, global scope,
// non-editable) and rules belonging to any other sandbox are strictly excluded.
func parseSandboxNetworkRules(stdout []byte, sandboxName string) ([]sbxObservedRule, error) {
	trimmed := strings.TrimSpace(string(stdout))
	if trimmed == "" || trimmed == "[]" || trimmed == "{}" || strings.Contains(strings.ToLower(trimmed), "no policies found") || strings.Contains(strings.ToLower(trimmed), "no rules found") {
		return nil, nil
	}

	entries, ok := decodePolicyEntries(trimmed)
	if !ok {
		return nil, fmt.Errorf("failed to parse JSON from sbx policy ls %s", sandboxName)
	}

	var out []sbxObservedRule
	collectSandboxRules(entries, sandboxName, inheritedEntryMeta{}, &out)

	slices.SortFunc(out, func(a, b sbxObservedRule) int {
		if c := compareRuleKey(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

type inheritedEntryMeta struct {
	typ      string
	sandbox  string
	scope    string
	name     string
	editable *bool
}

func collectSandboxRules(entries []sbxPolicyEntry, sandboxName string, parent inheritedEntryMeta, out *[]sbxObservedRule) {
	for _, e := range entries {
		meta := inheritedEntryMeta{
			typ:      firstNonEmpty(strings.ToLower(strings.TrimSpace(e.Type)), parent.typ),
			sandbox:  firstNonEmpty(strings.TrimSpace(e.Sandbox), parent.sandbox),
			scope:    firstNonEmpty(strings.TrimSpace(e.Scope), parent.scope),
			name:     firstNonEmpty(strings.TrimSpace(e.Name), strings.TrimSpace(e.Policy), parent.name),
			editable: e.Editable,
		}
		if meta.editable == nil {
			meta.editable = parent.editable
		}

		if len(e.Rules) > 0 {
			collectSandboxRules(e.Rules, sandboxName, meta, out)
		}
		if len(e.Policies) > 0 {
			collectSandboxRules(e.Policies, sandboxName, meta, out)
		}
		if len(e.Rules) > 0 || len(e.Policies) > 0 {
			continue
		}

		// Strictly exclude global/system baseline entries and non-editable policies.
		nameLower := strings.ToLower(meta.name)
		if nameLower == "default-deny-all" || nameLower == "local-policy" {
			continue
		}
		if meta.editable != nil && !*meta.editable {
			continue
		}
		scopeLower := strings.ToLower(meta.scope)
		if scopeLower == "global" || scopeLower == "default" || scopeLower == "system" {
			continue
		}

		// Strictly exclude rules scoped to another sandbox.
		if meta.sandbox != "" && meta.sandbox != sandboxName {
			continue
		}
		if meta.sandbox == "" && meta.scope != "" && scopeLower != "sandbox" && meta.scope != sandboxName && !strings.EqualFold(meta.scope, "sandbox:"+sandboxName) {
			continue
		}

		// Exclude non-network rules (e.g. filesystem, secret).
		if meta.typ != "" && meta.typ != "network" && meta.typ != "net" && meta.typ != "http" && meta.typ != "https" {
			continue
		}

		decision := normalizeDecision(firstNonEmpty(e.Decision, e.Action))
		if decision == "" {
			continue
		}
		resource := normalizeSBXResource(firstNonEmpty(e.Resource, e.Resources, e.Host, e.Target))
		if resource == "" {
			continue
		}
		// Never drop sandbox-scoped allow catch-all rules when sbx omits repeating the
		// sandbox field; restrict fallback catch-all skipping strictly to global-like deny rules.
		if decision == "deny" && isPermissiveCatchAllResource(resource) && meta.sandbox != sandboxName {
			continue
		}

		*out = append(*out, sbxObservedRule{
			ID:      strings.TrimSpace(e.ID),
			Sandbox: sandboxName,
			Key: sbxRuleKey{
				Decision: decision,
				Resource: resource,
				Method:   strings.ToUpper(strings.TrimSpace(e.Method)),
				Path:     strings.TrimSpace(e.Path),
			},
		})
	}
}

func decodePolicyEntries(trimmed string) ([]sbxPolicyEntry, bool) {
	var arr []sbxPolicyEntry
	if json.Unmarshal([]byte(trimmed), &arr) == nil {
		return arr, true
	}

	var wrapped struct {
		Policies []sbxPolicyEntry `json:"policies"`
		Rules    []sbxPolicyEntry `json:"rules"`
		Network  []sbxPolicyEntry `json:"network"`
	}
	if json.Unmarshal([]byte(trimmed), &wrapped) == nil {
		if wrapped.Policies != nil || wrapped.Rules != nil || wrapped.Network != nil {
			combined := make([]sbxPolicyEntry, 0, len(wrapped.Policies)+len(wrapped.Rules)+len(wrapped.Network))
			combined = append(combined, wrapped.Policies...)
			combined = append(combined, wrapped.Rules...)
			combined = append(combined, wrapped.Network...)
			return combined, true
		}
	}
	return nil, false
}

func normalizeDecision(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow", "allowed", "permit":
		return "allow"
	case "deny", "denied", "block", "blocked":
		return "deny"
	default:
		return ""
	}
}

func normalizeSBXResource(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"net:domain:", "net:cidr:", "net:ip:", "net:host:"} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func classifySBXCommandError(op string, res dockerruntime.CommandResult, runErr error) *backend.BackendError {
	if errors.Is(runErr, exec.ErrNotFound) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: sbx CLI binary unavailable: %v", op, runErr),
			"install Docker Sandboxes CLI (sbx >= v0.54.0)",
			backend.ErrBackendUnavailable,
		)
	}

	combined := combineOutput(res)
	lower := strings.ToLower(combined)

	if strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such sandbox") ||
		strings.Contains(lower, "no such rule") ||
		strings.Contains(lower, "does not exist") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: resource not found (%s)", op, combined),
			"ensure the target sandbox and network policy exist",
			backend.ErrNotFound,
		)
	}

	if isLoginOrDaemonError(combined) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s failed: %s", op, combined),
			"ensure sandboxd daemon is running ('sbx daemon start') and Docker login is active ('sbx login')",
			backend.ErrBackendUnavailable,
		)
	}

	if strings.Contains(lower, "conflicts with existing") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeConflict,
			fmt.Sprintf("%s failed: %s", op, combined),
			"prune conflicting sandbox-scoped rules before applying updated policy",
			backend.ErrConflict,
		)
	}

	msg := combined
	if msg == "" && runErr != nil {
		msg = runErr.Error()
	}
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed (exit=%d): %s", op, res.ExitCode, msg),
		"inspect sbx policy logs or re-run 'kubeclaw doctor'",
		runErr,
	)
}

func isAlreadyExistsOutput(res dockerruntime.CommandResult) bool {
	lower := strings.ToLower(combineOutput(res))
	return strings.Contains(lower, "already exists") || strings.Contains(lower, "duplicate rule")
}

func isLoginOrDaemonError(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "docker login") ||
		strings.Contains(l, "not authenticated") ||
		strings.Contains(l, "login service unavailable") ||
		strings.Contains(l, "daemon") ||
		strings.Contains(l, "sandboxd")
}

func combineOutput(res dockerruntime.CommandResult) string {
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
