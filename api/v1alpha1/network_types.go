package v1alpha1

// NetworkSpec defines the portable default-deny outbound network policy contract.
// Only semantics proven portable across local and Kubernetes runtime targets belong
// in the top-level fields. Non-portable capabilities live under Extensions and fail
// closed on any target that cannot enforce them.
type NetworkSpec struct {
	// Default specifies the default outbound egress action. Must be "deny".
	// +kubebuilder:validation:Enum=deny
	// +kubebuilder:default=deny
	// +optional
	Default string `json:"default,omitempty" yaml:"default,omitempty"`

	// Allow lists permitted outbound destinations in the portable contract.
	// +optional
	Allow []NetworkAllowRule `json:"allow,omitempty" yaml:"allow,omitempty"`

	// Extensions declares explicitly non-portable, capability-gated network
	// controls. Any non-empty Extensions block fails closed on targets that do
	// not support the requested semantics (including the Kubernetes target and
	// portable validation mode).
	// +optional
	Extensions *NetworkExtensions `json:"extensions,omitempty" yaml:"extensions,omitempty"`
}

// NetworkAllowRule permits outbound traffic to a specific DNS host, TCP port,
// and protocol within the portable network contract.
type NetworkAllowRule struct {
	// Host is a lowercase RFC 1123 DNS hostname or a leftmost single-label
	// wildcard (*.example.com). Bare "*", TLD-only wildcards (*.com), multi-label
	// wildcards (**.example.com), IP/CIDR literals, URLs, trailing dots, and
	// embedded :port suffixes are rejected.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host" yaml:"host"`

	// Port is the destination TCP port (1-65535). Defaults to 443 for https and
	// 80 for http; required when protocol is tls.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port *int32 `json:"port,omitempty" yaml:"port,omitempty"`

	// Protocol is the outbound transport or application protocol:
	// "https" (HTTP over TLS), "http" (cleartext HTTP), or "tls" (opaque TLS
	// suitable for non-HTTP TLS and WebSocket connections without credential
	// mediation). Defaults to "https".
	// +kubebuilder:validation:Enum=https;http;tls
	// +kubebuilder:default=https
	// +optional
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
}

// NetworkExtensions groups explicitly non-portable, capability-gated outbound
// network controls. These fields are NOT part of the portable contract and MUST
// fail closed with a capability error on unsupported runtime targets (including
// the Kubernetes target).
type NetworkExtensions struct {
	// Deny lists explicit outbound deny overrides evaluated ahead of allow rules.
	// Non-portable: fails closed on targets that only support allow-only policies.
	// +optional
	Deny []NetworkDenyRule `json:"deny,omitempty" yaml:"deny,omitempty"`

	// HTTPConstraints restricts allowed HTTP/HTTPS requests by method or path.
	// Non-portable: fails closed on targets without L7 HTTP route filtering.
	// +optional
	HTTPConstraints []NetworkHTTPConstraint `json:"httpConstraints,omitempty" yaml:"httpConstraints,omitempty"`

	// CIDRs lists destination IP CIDR blocks permitted for outbound access.
	// Non-portable: fails closed on DNS-only egress targets.
	// +optional
	CIDRs []string `json:"cidrs,omitempty" yaml:"cidrs,omitempty"`

	// AllowWebSocketOnHTTP permits WebSocket upgrades over http/https rules.
	// Non-portable: fails closed on targets that require protocol "tls" for WebSockets.
	// +optional
	AllowWebSocketOnHTTP bool `json:"allowWebSocketOnHTTP,omitempty" yaml:"allowWebSocketOnHTTP,omitempty"`
}

// NetworkDenyRule explicitly denies outbound traffic to a host, port, and protocol.
// Non-portable; valid only inside NetworkExtensions on targets that support explicit deny.
type NetworkDenyRule struct {
	// Host is a lowercase RFC 1123 DNS hostname or leftmost single-label wildcard (*.example.com).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host" yaml:"host"`

	// Port is the destination TCP port (1-65535). Defaults to 443 for https and
	// 80 for http; required when protocol is tls.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port *int32 `json:"port,omitempty" yaml:"port,omitempty"`

	// Protocol is the outbound protocol (https, http, or tls). Defaults to "https".
	// +kubebuilder:validation:Enum=https;http;tls
	// +kubebuilder:default=https
	// +optional
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
}

// NetworkHTTPConstraint narrows an allowed HTTP/HTTPS host by HTTP methods and/or paths.
// Non-portable; valid only inside NetworkExtensions on targets that support L7 filtering.
type NetworkHTTPConstraint struct {
	// Host is the lowercase RFC 1123 DNS hostname or leftmost single-label wildcard
	// to which the HTTP constraints apply.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host" yaml:"host"`

	// Methods lists permitted uppercase HTTP request methods (e.g. GET, POST).
	// +optional
	Methods []string `json:"methods,omitempty" yaml:"methods,omitempty"`

	// Paths lists permitted URL path prefixes starting with "/".
	// +optional
	Paths []string `json:"paths,omitempty" yaml:"paths,omitempty"`
}
