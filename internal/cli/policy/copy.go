// Package policy implements the backend-neutral egress policy commands
// (allow, deny, policy list, policy check) over the KubeClaw config file.
package policy

import "fmt"

// User-facing copy for the egress policy commands. Every string a user reads
// lives here. Values are passed through small functions, never assembled in
// the commands.

const (
	DefaultFile = "openclaw.yaml"

	AllowUse   = "allow <host>"
	AllowShort = "Allow outbound traffic to a host"
	AllowLong  = `Add an egress allow rule to the KubeClaw config file.

Outbound traffic is denied by default. Each allow rule opens one host, port
and protocol. The result is validated for the file's runtime target and for
the portable contract before anything is written. If the target cannot
enforce the result, nothing is written and the command exits with code 2.`

	DenyUse   = "deny <host>"
	DenyShort = "Remove allow rules for a host"
	DenyLong  = `Remove the matching egress allow rules from the KubeClaw config file.

Default deny is the only portable deny: removing every allow rule for a host
blocks it. No explicit deny rules are written. If no allow rule matches, the
host is already denied and the file is left unchanged.`

	PolicyUse   = "policy"
	PolicyShort = "Inspect egress policy"
	PolicyLong  = "List and check the egress policy in the KubeClaw config file."

	ListUse   = "list"
	ListShort = "List egress allow rules"

	CheckUse   = "check <host>"
	CheckShort = "Check whether a destination is allowed"
	CheckLong  = `Evaluate one destination against the egress policy and print the verdict,
the reason and the matching rule.`

	FlagFile     = "Path to the KubeClaw config file"
	FlagPort     = "Destination TCP port (default 443 for https, 80 for http; required for tls)"
	FlagProtocol = "Destination protocol: https, http or tls"
	FlagDryRun   = "Print the resulting rules and validation without writing the file"

	ListHeader       = "Egress policy: default deny"
	ListEmpty        = "No allow rules. All outbound traffic is denied."
	ResultHeader     = "Resulting allow rules:"
	DryRunNotice     = "Dry run: file not written."
	PortableYes      = "Portable: yes, valid on every runtime target."
	ExplicitDenyNote = "Explicit deny rules are not portable. Use default deny: remove the allow rule instead."

	ErrTLSPort = "port is required when protocol is tls"
)

// ErrProtocol reports an unsupported protocol flag value.
func ErrProtocol(p string) string {
	return fmt.Sprintf("unsupported protocol %q (allowed: https, http, tls)", p)
}

// ErrPort reports an out-of-range port flag value.
func ErrPort(p int) string { return fmt.Sprintf("port %d out of range [1, 65535]", p) }

// ErrLoad reports a config file that could not be loaded.
func ErrLoad(file string, err error) string {
	return fmt.Sprintf("cannot load %s: %v", file, err)
}

// ErrInvalid reports a change rejected by validation.
func ErrInvalid(err error) string {
	return fmt.Sprintf("change rejected, file not written: %v", err)
}

// ErrWrite reports a write failure.
func ErrWrite(file string, err error) string {
	return fmt.Sprintf("cannot write %s: %v", file, err)
}

// ErrUnsupported is the headline for a capability failure.
func ErrUnsupported(target string) string {
	return fmt.Sprintf("the %s target cannot enforce this policy", target)
}

// RuleLine formats one allow rule.
func RuleLine(host string, port int32, protocol string) string {
	return fmt.Sprintf("  allow %s:%d (%s)", host, port, protocol)
}

// TargetLine names the file's runtime target.
func TargetLine(target string) string { return fmt.Sprintf("Target: %s", target) }

// TargetValid reports that the result passed validation for the target.
func TargetValid(target string) string {
	return fmt.Sprintf("Validation: ok for target %s.", target)
}

// PortableNo reports that the result is valid on the target but not portable.
func PortableNo(field, msg string) string {
	return fmt.Sprintf("Portable: no. %s: %s", field, msg)
}

// Added reports a new allow rule written to file.
func Added(rule, file string) string { return fmt.Sprintf("Added %s to %s.", rule, file) }

// AlreadyAllowed reports that an identical rule already exists.
func AlreadyAllowed(rule string) string {
	return fmt.Sprintf("Already allowed: %s. File unchanged.", rule)
}

// Removed reports allow rules removed from file.
func Removed(n int, host, file string) string {
	return fmt.Sprintf("Removed %d allow rule(s) for %s from %s. %s is now denied by default unless another rule matches.", n, host, file, host)
}

// NothingToRemove reports that no allow rule matched; the host stays denied.
func NothingToRemove(host string) string {
	return fmt.Sprintf("No allow rule matches %s. It is already denied by default. File unchanged.", host)
}

// Unsupported explains one unsupported capability.
func Unsupported(field, msg string) string {
	return fmt.Sprintf("Unsupported capability: %s: %s", field, msg)
}

// Remediation prints the fix for an unsupported capability.
func Remediation(text string) string { return fmt.Sprintf("Remediation: %s", text) }

// Verdict prints a check result.
func Verdict(verdict, host string, port int32, protocol string) string {
	return fmt.Sprintf("%s %s:%d (%s)", verdict, host, port, protocol)
}

// ReasonLine prints the decision reason.
func ReasonLine(reason string) string { return fmt.Sprintf("Reason: %s", reason) }

// RuleMatch prints the matching rule, or none for default deny.
func RuleMatch(rule string) string {
	if rule == "" {
		return "Matching rule: none"
	}
	return fmt.Sprintf("Matching rule: %s", rule)
}

// remediations maps an unsupported field to its fix.
var remediations = map[string]string{
	"spec.network.extensions.deny":                 "remove the explicit deny rule. Default deny already blocks every host without an allow rule; run `kubeclaw deny <host>` to remove an allow rule.",
	"spec.network.extensions.httpConstraints":      "remove the HTTP method or path constraint, or keep it only on the local target.",
	"spec.network.extensions.cidrs":                "replace CIDR rules with DNS host allow rules.",
	"spec.network.extensions.allowWebSocketOnHTTP": "allow the WebSocket host with protocol tls and an explicit port.",
}

// DefaultRemediation applies when no field-specific fix is known.
const DefaultRemediation = "remove the non-portable setting, or switch to a runtime target that supports it."

// RemediationFor returns the fix for an unsupported field.
func RemediationFor(field string) string {
	if r, ok := remediations[field]; ok {
		return r
	}
	return DefaultRemediation
}
