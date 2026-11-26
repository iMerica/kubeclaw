package network

import (
	"fmt"
	"strings"

	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// HTTPSInspectionMode controls how Docker Sandboxes (sbx v0.54.0) enforces
// outbound HTTP/HTTPS rules with respect to TLS MITM and inner HTTP Host
// header verification (ADR-013, Security Condition C-09, NT-05).
type HTTPSInspectionMode string

const (
	// HTTPSInspectionForwardBypass emits network-only <host>:<port> rules to sbx.
	//
	// In this mode, sbx enforces exact/wildcard host + port via SNI/CONNECT without
	// decrypting TLS (unless a custom secret is also bound to the host). Transparent
	// (--noproxy '*') clients continue to work, but inner HTTP Host headers on
	// non-MITM TLS tunnels and cleartext keep-alive requests are NOT verified
	// (W0-P03 §4). NetworkCapabilities().InnerHostVerification is reported as false.
	HTTPSInspectionForwardBypass HTTPSInspectionMode = "forward-bypass"

	// HTTPSInspectionL7MITM attaches --method ANY --path /** to http and https allow
	// rules on sbx, forcing L7 TLS MITM and inner HTTP Host header verification to
	// match production Agent Substrate (atenet-egress) semantics (C-09, NT-05).
	//
	// Tradeoff documented in W0-P03 §3–§4: transparent (--noproxy '*') clients fail
	// with l7 enforcement unavailable under sbx L7 rules, and protocol: tls rules
	// remain opaque passthrough without MITM. NetworkCapabilities().InnerHostVerification
	// is reported as true.
	HTTPSInspectionL7MITM HTTPSInspectionMode = "l7-mitm"
)

// ParityBoundary explicitly documents the active local sbx enforcement boundary
// relative to production Agent Substrate (atenet-egress) so callers never assume
// parity where sbx cannot enforce it (ADR-013, C-09).
type ParityBoundary struct {
	Mode                         HTTPSInspectionMode
	InnerHostVerification        bool
	TransparentClientsSupported  bool
	CleartextKeepAliveProtected  bool
	StrictInnerHostParityEnforced bool
	Notes                        []string
}

// Config configures the local Docker Sandboxes (sbx v0.54.0) NetworkPolicyBackend.
type Config struct {
	// SBXBinary is the sbx CLI binary name or path (defaults to "sbx").
	SBXBinary string

	// Runner executes external binaries strictly via argv slices (zero sh -c, C-01).
	Runner dockerruntime.CommandRunner

	// HTTPSInspection selects sbx forward-bypass vs L7 MITM inner-Host inspection (C-09).
	// Defaults to HTTPSInspectionForwardBypass.
	HTTPSInspection HTTPSInspectionMode

	// RequireStrictInnerHostParity fails closed with ErrCapabilityUnsupported whenever
	// inner-Host verification parity is required but HTTPSInspection is forward-bypass.
	RequireStrictInnerHostParity bool

	// EnableExplicitDeny opts into sbx-only spec.network.extensions.deny rules.
	// Defaults to false to preserve the cross-backend portable intersection (ADR-013).
	EnableExplicitDeny bool

	// EnableHTTPConstraints opts into sbx-only spec.network.extensions.httpConstraints.
	// Defaults to false so unsupported method/path constraints fail closed (W3-P03).
	EnableHTTPConstraints bool

	// EnableCIDRs opts into sbx-only spec.network.extensions.cidrs rules (still
	// blocking host loopback and cloud metadata CIDRs per C-09).
	// Defaults to false so unsupported CIDR rules fail closed (W3-P03).
	EnableCIDRs bool
}

// sbxRuleKey canonically identifies a single sandbox-scoped sbx network rule
// for deterministic diffing, pruning, and convergence verification (C-09).
type sbxRuleKey struct {
	Decision string // "allow" or "deny"
	Resource string // explicit "<host>:<port>" or validated "<cidr>"
	Method   string // uppercase HTTP method (e.g. "ANY", "GET") or ""
	Path     string // HTTP path pattern (e.g. "/**") or ""
}

func (k sbxRuleKey) String() string {
	var b strings.Builder
	b.WriteString(k.Decision)
	b.WriteByte(' ')
	b.WriteString(k.Resource)
	if k.Method != "" {
		b.WriteString(" method=")
		b.WriteString(k.Method)
	}
	if k.Path != "" {
		b.WriteString(" path=")
		b.WriteString(k.Path)
	}
	return b.String()
}

func compareRuleKey(a, b sbxRuleKey) int {
	if c := strings.Compare(a.Decision, b.Decision); c != 0 {
		return c
	}
	if c := strings.Compare(a.Resource, b.Resource); c != 0 {
		return c
	}
	if c := strings.Compare(a.Method, b.Method); c != 0 {
		return c
	}
	return strings.Compare(a.Path, b.Path)
}

type sbxRuleSpec struct {
	Key      sbxRuleKey
	Protocol string // "https", "http", "tls", or "cidr"
}

type sbxObservedRule struct {
	ID      string
	Sandbox string
	Key     sbxRuleKey
}

type compiledPolicy struct {
	sandboxName      string
	rules            []sbxRuleSpec
	allowedRuleCount int
	deniedRuleCount  int
	warnings         []string
}

func (c compiledPolicy) desiredKeySet() map[sbxRuleKey]struct{} {
	out := make(map[sbxRuleKey]struct{}, len(c.rules))
	for _, r := range c.rules {
		out[r.Key] = struct{}{}
	}
	return out
}

func formatExplicitHostPort(host string, port int32) string {
	return fmt.Sprintf("%s:%d", host, port)
}
