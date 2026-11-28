package browser

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ADR-015 capability URL for the production broker (ADR-016.2). OpenClaw 2026.6.10 can only be
// given browser.cdpUrl, so the broker authenticates the owning session by a per-pod bearer
// capability carried in the URL path: http://<broker svc>:9443/s/<capability>/. The broker pod
// spec carries only the SHA-256 of the capability; the capability itself lives in controller
// memory and is rotated whenever the broker pod is recreated.
const (
	// CapabilityPathPrefix is the path prefix that carries the capability segment.
	CapabilityPathPrefix = "/s/"

	// capabilityBytes is the entropy of a capability (256 bits).
	capabilityBytes = 32
)

// capabilityRegex is the exact encoding of a capability: unpadded base64url of 32 bytes.
var capabilityRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// capabilityDigestRegex is the lowercase hex SHA-256 passed to the broker as --capability-sha256.
var capabilityDigestRegex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// GenerateCapability returns a fresh random capability and its hex SHA-256 digest.
func GenerateCapability() (capability, digest string, err error) {
	var b [capabilityBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("generate broker capability: %w", err)
	}
	capability = base64.RawURLEncoding.EncodeToString(b[:])
	return capability, CapabilityDigest(capability), nil
}

// CapabilityDigest returns the lowercase hex SHA-256 of capability.
func CapabilityDigest(capability string) string {
	d := sha256.Sum256([]byte(capability))
	return hex.EncodeToString(d[:])
}

// validCapability reports whether s has the exact capability encoding.
func validCapability(s string) bool { return capabilityRegex.MatchString(s) }

// BuildCDPURL renders the browser.cdpUrl for OpenClaw: scheme://brokerHost/s/<capability>/.
// The returned string is a secret; callers must never log it.
func BuildCDPURL(scheme, brokerHost, capability string) (string, error) {
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("cdpUrl scheme must be http or https")
	}
	if brokerHost == "" || strings.ContainsAny(brokerHost, "/?#@ ") {
		return "", fmt.Errorf("invalid broker host for cdpUrl")
	}
	if !validCapability(capability) {
		return "", fmt.Errorf("invalid broker capability")
	}
	return (&url.URL{Scheme: scheme, Host: brokerHost, Path: CapabilityPathPrefix + capability + "/"}).String(), nil
}

// splitCapabilityPath strips a leading /s/<capability> segment. present reports whether the
// prefix was found; rest is the remaining path (starting with "/"). Errors never echo the input.
func splitCapabilityPath(path string) (capability, rest string, present bool, err error) {
	if !strings.HasPrefix(path, CapabilityPathPrefix) {
		return "", path, false, nil
	}
	tail := path[len(CapabilityPathPrefix):]
	capability, after, found := strings.Cut(tail, "/")
	if !found || !validCapability(capability) {
		return "", "", true, fmt.Errorf("%w: malformed broker capability", ErrBrokerUnauthorized)
	}
	return capability, "/" + after, true, nil
}
