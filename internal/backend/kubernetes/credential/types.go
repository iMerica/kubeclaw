package credential

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// EgressPolicy mirrors Agent Substrate v1.0.1 ateapi/v1 EgressPolicy for mediated
// credential header injection. Strictly internal to this backend adapter (ADR-001 / ADR-009).
type EgressPolicy struct {
	Rules []EgressRule `json:"rules" yaml:"rules"`
}

// Clone returns a deep copy of EgressPolicy.
func (p EgressPolicy) Clone() EgressPolicy {
	if p.Rules == nil {
		return EgressPolicy{Rules: []EgressRule{}}
	}
	out := EgressPolicy{
		Rules: make([]EgressRule, len(p.Rules)),
	}
	for i, r := range p.Rules {
		out.Rules[i] = r.Clone()
	}
	return out
}

// EgressRule represents a single ateapi/v1 EgressRule union item.
type EgressRule struct {
	HTTP           *HTTPRule           `json:"http,omitempty" yaml:"http,omitempty"`
	HTTPS          *HTTPSRule          `json:"https,omitempty" yaml:"https,omitempty"`
	TLSPassthrough *TLSPassthroughRule `json:"tlsPassthrough,omitempty" yaml:"tlsPassthrough,omitempty"`
}

// Clone returns a deep copy of EgressRule.
func (r EgressRule) Clone() EgressRule {
	var out EgressRule
	if r.HTTP != nil {
		cp := r.HTTP.Clone()
		out.HTTP = &cp
	}
	if r.HTTPS != nil {
		cp := r.HTTPS.Clone()
		out.HTTPS = &cp
	}
	if r.TLSPassthrough != nil {
		cp := r.TLSPassthrough.Clone()
		out.TLSPassthrough = &cp
	}
	return out
}

// HTTPRule represents ateapi/v1 HttpRule.
type HTTPRule struct {
	Hostnames []string         `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports           `json:"ports,omitempty" yaml:"ports,omitempty"`
	Effects   *HttpRuleEffects `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// Clone returns a deep copy of HTTPRule.
func (r HTTPRule) Clone() HTTPRule {
	out := HTTPRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		cp := Ports{Numbers: slices.Clone(r.Ports.Numbers)}
		out.Ports = &cp
	}
	if r.Effects != nil {
		cp := r.Effects.Clone()
		out.Effects = &cp
	}
	return out
}

// HTTPSRule represents ateapi/v1 HttpsRule (TLS MITM with inner-Host verification).
type HTTPSRule struct {
	Hostnames []string         `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports           `json:"ports,omitempty" yaml:"ports,omitempty"`
	Effects   *HttpRuleEffects `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// Clone returns a deep copy of HTTPSRule.
func (r HTTPSRule) Clone() HTTPSRule {
	out := HTTPSRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		cp := Ports{Numbers: slices.Clone(r.Ports.Numbers)}
		out.Ports = &cp
	}
	if r.Effects != nil {
		cp := r.Effects.Clone()
		out.Effects = &cp
	}
	return out
}

// TLSPassthroughRule represents ateapi/v1 TlsPassthroughRule.
// By design it carries NO HttpRuleEffects: opaque TLS cannot mediate HTTP headers (ADR-009).
type TLSPassthroughRule struct {
	Hostnames []string `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports   `json:"ports" yaml:"ports"`
}

// Clone returns a deep copy of TLSPassthroughRule.
func (r TLSPassthroughRule) Clone() TLSPassthroughRule {
	out := TLSPassthroughRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		cp := Ports{Numbers: slices.Clone(r.Ports.Numbers)}
		out.Ports = &cp
	}
	return out
}

// Ports represents ateapi/v1 Ports.
type Ports struct {
	Numbers []int32 `json:"numbers,omitempty" yaml:"numbers,omitempty"`
}

// HttpRuleEffects represents ateapi/v1 HttpRuleEffects.
// Only header replacement (replaceHeaders) is supported; query/body injection fails closed.
type HttpRuleEffects struct {
	ReplaceHeaders []ReplaceHeader `json:"replaceHeaders,omitempty" yaml:"replaceHeaders,omitempty"`
}

// Clone returns a deep copy of HttpRuleEffects.
func (e HttpRuleEffects) Clone() HttpRuleEffects {
	return HttpRuleEffects{
		ReplaceHeaders: slices.Clone(e.ReplaceHeaders),
	}
}

// ReplaceHeader represents ateapi/v1 CredentialHeader inside HttpRuleEffects.replaceHeaders.
type ReplaceHeader struct {
	Header        string `json:"header" yaml:"header"`
	Prefix        string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	CredentialURI string `json:"credentialUri" yaml:"credentialUri"`
}

// NamespacePolicyDocument models the YAML payload stored in
// ConfigMap ate-system/k8s-credential-provider-namespace-policy under key namespace-policy.yaml.
// An empty Policies slice encodes as default-deny (`policies: []`).
type NamespacePolicyDocument struct {
	Policies []NamespacePolicyEntry `json:"policies" yaml:"policies"`
}

// Clone returns a deep copy of NamespacePolicyDocument.
func (d NamespacePolicyDocument) Clone() NamespacePolicyDocument {
	if d.Policies == nil {
		return NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}
	}
	out := NamespacePolicyDocument{
		Policies: make([]NamespacePolicyEntry, len(d.Policies)),
	}
	for i, e := range d.Policies {
		out.Policies[i] = NamespacePolicyEntry{
			Atespace:          e.Atespace,
			AllowedNamespaces: slices.Clone(e.AllowedNamespaces),
		}
	}
	return out
}

// NamespacePolicyEntry grants a single Agent Substrate atespace read access
// to Secrets in the listed dedicated tenant Kubernetes namespaces.
// Note: upstream k8s-credential-provider enforces grants at Kubernetes namespace granularity (C-05).
type NamespacePolicyEntry struct {
	Atespace          string   `json:"atespace" yaml:"atespace"`
	AllowedNamespaces []string `json:"allowedNamespaces" yaml:"allowedNamespaces"`
}

// ActorEnvVar represents a single environment variable exposed to an OpenClaw Actor.
// For mediated credentials this holds ONLY a non-secret kc-ph-* placeholder token (C-04 / ADR-009).
type ActorEnvVar struct {
	Name        string `json:"name" yaml:"name"`
	Value       string `json:"value" yaml:"value"`
	Placeholder bool   `json:"placeholder" yaml:"placeholder"`
}

// GatewaySecretBinding records a Model Gateway-only Secret reference mounted exclusively
// inside the isolated Model Gateway namespace (C-05 / ADR-010). It is NEVER passed to
// agent EgressPolicy rules, k8s-credential-provider-namespace-policy, or credential-provider RBAC.
type GatewaySecretBinding struct {
	CredentialName string `json:"credentialName" yaml:"credentialName"`
	Namespace      string `json:"namespace" yaml:"namespace"`
	SecretName     string `json:"secretName" yaml:"secretName"`
	SecretKey      string `json:"secretKey" yaml:"secretKey"`
}

// UnsafeEnvSecretBinding records an explicitly opted-in expose: env SecretKeyRef (C-03).
// Never contains plaintext secret values and is forbidden alongside memory/golden snapshots.
type UnsafeEnvSecretBinding struct {
	CredentialName string `json:"credentialName" yaml:"credentialName"`
	Env            string `json:"env" yaml:"env"`
	Namespace      string `json:"namespace" yaml:"namespace"`
	SecretName     string `json:"secretName" yaml:"secretName"`
	SecretKey      string `json:"secretKey" yaml:"secretKey"`
}

// CredentialRBACBundle contains the least-privilege namespaced RBAC manifests
// granting k8s-credential-provider `get` access strictly to declared mediated Secret names.
// It NEVER contains ClusterRole, ClusterRoleBinding, cluster-admin, or wildcard rules (C-05 / C-10).
type CredentialRBACBundle struct {
	Roles        []*rbacv1.Role        `json:"roles,omitempty" yaml:"roles,omitempty"`
	RoleBindings []*rbacv1.RoleBinding `json:"roleBindings,omitempty" yaml:"roleBindings,omitempty"`
}

// Clone returns a deep copy of CredentialRBACBundle.
func (b CredentialRBACBundle) Clone() CredentialRBACBundle {
	var out CredentialRBACBundle
	if len(b.Roles) > 0 {
		out.Roles = make([]*rbacv1.Role, len(b.Roles))
		for i, r := range b.Roles {
			if r != nil {
				out.Roles[i] = r.DeepCopy()
			}
		}
	}
	if len(b.RoleBindings) > 0 {
		out.RoleBindings = make([]*rbacv1.RoleBinding, len(b.RoleBindings))
		for i, rb := range b.RoleBindings {
			if rb != nil {
				out.RoleBindings[i] = rb.DeepCopy()
			}
		}
	}
	return out
}

// CompiledBinding aggregates all generated, audited Kubernetes credential artifacts
// for a single OpenClaw workload. It NEVER stores real secret values.
type CompiledBinding struct {
	Ref                      backend.WorkloadRef      `json:"ref"`
	Atespace                 string                   `json:"atespace"`
	Actor                    string                   `json:"actor"`
	TenantSecretNamespace    string                   `json:"tenantSecretNamespace,omitempty"`
	GatewayNamespace         string                   `json:"gatewayNamespace"`
	EgressPolicy             EgressPolicy             `json:"egressPolicy"`
	EgressPolicyYAML         []byte                   `json:"egressPolicyYaml,omitempty"`
	NamespacePolicyGrant     *NamespacePolicyEntry    `json:"namespacePolicyGrant,omitempty"`
	NamespacePolicyConfigMap *corev1.ConfigMap        `json:"namespacePolicyConfigMap,omitempty"`
	RBAC                     CredentialRBACBundle     `json:"rbac"`
	ActorEnv                 []ActorEnvVar            `json:"actorEnv,omitempty"`
	GatewayBindings          []GatewaySecretBinding   `json:"gatewayBindings,omitempty"`
	UnsafeEnvBindings        []UnsafeEnvSecretBinding `json:"unsafeEnvBindings,omitempty"`
	UnsafeEnvActive          bool                     `json:"unsafeEnvActive"`
}

// Clone returns a deep copy of CompiledBinding.
func (c CompiledBinding) Clone() CompiledBinding {
	out := c
	out.EgressPolicy = c.EgressPolicy.Clone()
	out.EgressPolicyYAML = slices.Clone(c.EgressPolicyYAML)
	if c.NamespacePolicyGrant != nil {
		cp := NamespacePolicyEntry{
			Atespace:          c.NamespacePolicyGrant.Atespace,
			AllowedNamespaces: slices.Clone(c.NamespacePolicyGrant.AllowedNamespaces),
		}
		out.NamespacePolicyGrant = &cp
	}
	if c.NamespacePolicyConfigMap != nil {
		out.NamespacePolicyConfigMap = c.NamespacePolicyConfigMap.DeepCopy()
	}
	out.RBAC = c.RBAC.Clone()
	out.ActorEnv = slices.Clone(c.ActorEnv)
	out.GatewayBindings = slices.Clone(c.GatewayBindings)
	out.UnsafeEnvBindings = slices.Clone(c.UnsafeEnvBindings)
	return out
}
