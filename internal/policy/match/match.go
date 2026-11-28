// Package match holds the single host-matching implementation shared by every
// KubeClaw policy decision (egress allow/deny, credential scope, C-02 bypass).
package match

import "strings"

// NormalizeHost lowercases, trims whitespace and strips one trailing dot.
func NormalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// Rule reports whether a concrete host is matched by a portable rule pattern:
// an exact host, or a leftmost single-label wildcard ("*.example.com") that
// matches exactly one extra label (never the apex, never nested labels).
// A wildcard host matches only an identical pattern (credential hosts).
// This is the enforcement semantic shared by both backends (ADR-013).
func Rule(host, pattern string) bool {
	host, pattern = NormalizeHost(host), NormalizeHost(pattern)
	if host == "" || pattern == "" {
		return false
	}
	if host == pattern {
		return true
	}
	if strings.Contains(host, "*") {
		return false
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:]
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(host, suffix)
	return prefix != "" && !strings.Contains(prefix, ".")
}

// Covers reports whether a rule pattern could reach target under ANY backend
// reading of the pattern. It is deliberately wider than Rule (bare "*", "**",
// "**.domain" and "*.domain" all cover nested subdomains) and is used only to
// reject rules that would open a forbidden path, never to grant access.
func Covers(pattern, target string) bool {
	pattern, target = NormalizeHost(pattern), NormalizeHost(target)
	if pattern == "" || target == "" {
		return false
	}
	if pattern == "*" || pattern == "**" || pattern == target {
		return true
	}
	for _, p := range []string{"**.", "*."} {
		if strings.HasPrefix(pattern, p) {
			domain := strings.TrimPrefix(pattern, p)
			return domain != "" && (target == domain && p == "**." || strings.HasSuffix(target, "."+domain))
		}
	}
	return false
}

// CoversVertex reports whether a rule pattern covers any regional Vertex AI
// upstream ("<region>-aiplatform.googleapis.com") or the global endpoint.
func CoversVertex(pattern string) bool {
	const suffix = "-aiplatform.googleapis.com"
	p := NormalizeHost(pattern)
	switch {
	case p == "":
		return false
	case p == "*" || p == "**" || p == "aiplatform.googleapis.com" || p == "*"+suffix || p == "*aiplatform.googleapis.com":
		return true
	case strings.HasSuffix(p, suffix):
		prefix := strings.TrimSuffix(p, suffix)
		return prefix != "" && !strings.Contains(prefix, ".")
	}
	for _, w := range []string{"**.", "*."} {
		if strings.HasPrefix(p, w) {
			domain := strings.TrimPrefix(p, w)
			return domain == "googleapis.com" || strings.HasSuffix("googleapis.com", "."+domain)
		}
	}
	return false
}
