package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Target identifies a compilation target or portability check.
type Target string

const (
	TargetSBX       Target = "sbx"
	TargetSubstrate Target = "substrate"
	TargetPortable  Target = "portable"
)

// PolicyDocument represents the backend-neutral KubeClaw policy intent YAML.
type PolicyDocument struct {
	APIVersion string     `yaml:"apiVersion"`
	Kind       string     `yaml:"kind"`
	Metadata   Metadata   `yaml:"metadata"`
	Spec       PolicySpec `yaml:"spec"`
}

// Metadata identifies a policy intent document.
type Metadata struct {
	Name string `yaml:"name"`
}

// PolicySpec holds backend-neutral network and credential intents.
type PolicySpec struct {
	Network     NetworkPolicyIntent         `yaml:"network"`
	Credentials map[string]CredentialIntent `yaml:"credentials,omitempty"`
}

// NetworkPolicyIntent defines default-deny egress and allow/deny rules.
type NetworkPolicyIntent struct {
	Default string        `yaml:"default"`
	Allow   []NetworkRule `yaml:"allow"`
	Deny    []NetworkRule `yaml:"deny,omitempty"`
}

// NetworkRule defines a single egress allow or deny rule.
type NetworkRule struct {
	Host      string            `yaml:"host"`
	Port      int               `yaml:"port,omitempty"`
	Protocol  string            `yaml:"protocol,omitempty"`
	Method    string            `yaml:"method,omitempty"`
	Path      string            `yaml:"path,omitempty"`
	Query     map[string]string `yaml:"query,omitempty"`
	WebSocket bool              `yaml:"websocket,omitempty"`
}

// CredentialIntent defines a mediated credential binding.
type CredentialIntent struct {
	Source CredentialSource `yaml:"source"`
	Expose string           `yaml:"expose"`
	Env    string           `yaml:"env"`
	Hosts  []string         `yaml:"hosts"`
	Inject CredentialInject `yaml:"inject"`
}

// CredentialSource references a logical secret without embedding its value.
type CredentialSource struct {
	SecretRef SecretRef `yaml:"secretRef"`
}

// SecretRef names an abstract secret and key.
type SecretRef struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

// CredentialInject defines how a mediated credential is injected outbound.
type CredentialInject struct {
	Location string `yaml:"location,omitempty"`
	Header   string `yaml:"header,omitempty"`
	Prefix   string `yaml:"prefix,omitempty"`
	Query    string `yaml:"query,omitempty"`
}

// CapabilityError indicates a backend cannot enforce a requested policy intent.
type CapabilityError struct {
	Target  Target
	Field   string
	Message string
}

func (e *CapabilityError) Error() string {
	return fmt.Sprintf("capability error [%s] %s: %s", e.Target, e.Field, e.Message)
}

// ErrCapability is a sentinel matched by errors.Is for exit-code differentiation.
var ErrCapability = errors.New("unsupported backend capability")

// CompileOptions configures target-specific compilation parameters.
type CompileOptions struct {
	SandboxName string
	Atespace    string
	Namespace   string
}

// SBXPlan holds compiled Docker Sandbox CLI invocations.
type SBXPlan struct {
	Sandbox         string   `json:"sandbox" yaml:"sandbox"`
	NetworkCommands []string `json:"networkCommands" yaml:"networkCommands"`
	SecretCommands  []string `json:"secretCommands" yaml:"secretCommands"`
	Notes           []string `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// SubstrateEgressPolicy mirrors ateapi/v1 EgressPolicy for YAML generation.
type SubstrateEgressPolicy struct {
	Rules []SubstrateEgressRule `json:"rules" yaml:"rules"`
}

// SubstrateEgressRule represents one ateapi.EgressRule union item.
type SubstrateEgressRule struct {
	HTTP           *SubstrateHTTPRule           `json:"http,omitempty" yaml:"http,omitempty"`
	HTTPS          *SubstrateHTTPSRule          `json:"https,omitempty" yaml:"https,omitempty"`
	TLSPassthrough *SubstrateTLSPassthroughRule `json:"tlsPassthrough,omitempty" yaml:"tlsPassthrough,omitempty"`
}

// SubstrateHTTPRule represents ateapi.HttpRule.
type SubstrateHTTPRule struct {
	Hostnames []string             `json:"hostnames" yaml:"hostnames"`
	Ports     *SubstratePorts      `json:"ports,omitempty" yaml:"ports,omitempty"`
	Effects   *SubstrateRuleEffect `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// SubstrateHTTPSRule represents ateapi.HttpsRule.
type SubstrateHTTPSRule struct {
	Hostnames []string             `json:"hostnames" yaml:"hostnames"`
	Ports     *SubstratePorts      `json:"ports,omitempty" yaml:"ports,omitempty"`
	Effects   *SubstrateRuleEffect `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// SubstrateTLSPassthroughRule represents ateapi.TlsPassthroughRule.
type SubstrateTLSPassthroughRule struct {
	Hostnames []string        `json:"hostnames" yaml:"hostnames"`
	Ports     *SubstratePorts `json:"ports" yaml:"ports"`
}

// SubstratePorts represents ateapi.Ports.
type SubstratePorts struct {
	Numbers []int `json:"numbers,omitempty" yaml:"numbers,omitempty"`
}

// SubstrateRuleEffect represents ateapi.HttpRuleEffects.
type SubstrateRuleEffect struct {
	ReplaceHeaders []SubstrateReplaceHeader `json:"replaceHeaders,omitempty" yaml:"replaceHeaders,omitempty"`
}

// SubstrateReplaceHeader represents ateapi.CredentialHeader.
type SubstrateReplaceHeader struct {
	Header        string `json:"header" yaml:"header"`
	Prefix        string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	CredentialURI string `json:"credentialUri" yaml:"credentialUri"`
}

// SubstratePlan holds compiled Agent Substrate artifacts and prerequisites.
type SubstratePlan struct {
	Atespace        string                `json:"atespace" yaml:"atespace"`
	EgressPolicy    SubstrateEgressPolicy `json:"egressPolicy" yaml:"egressPolicy"`
	NamespaceGrants []string              `json:"namespaceGrants,omitempty" yaml:"namespaceGrants,omitempty"`
	Notes           []string              `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// CompiledResult holds outputs from compiling for a target.
type CompiledResult struct {
	Policy    PolicyDocument `json:"policy" yaml:"policy"`
	SBX       *SBXPlan       `json:"sbx,omitempty" yaml:"sbx,omitempty"`
	Substrate *SubstratePlan `json:"substrate,omitempty" yaml:"substrate,omitempty"`
}

// ParsePolicies decodes one or more YAML documents from raw bytes using strict field checking.
func ParsePolicies(data []byte) ([]PolicyDocument, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var docs []PolicyDocument
	for {
		var doc PolicyDocument
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, errors.New("no policy documents found")
	}
	return docs, nil
}

// SelectPolicy picks a named policy document (or the single document if caseName is empty).
func SelectPolicy(docs []PolicyDocument, caseName string) (PolicyDocument, error) {
	if caseName == "" {
		if len(docs) != 1 {
			return PolicyDocument{}, fmt.Errorf("expected 1 YAML document, got %d (use --case)", len(docs))
		}
		return docs[0], nil
	}
	for _, d := range docs {
		if d.Metadata.Name == caseName {
			return d, nil
		}
	}
	return PolicyDocument{}, fmt.Errorf("policy case %q not found", caseName)
}

// NormalizeAndValidate validates structural invariants and normalizes defaults fail-closed.
func NormalizeAndValidate(doc PolicyDocument) (PolicyDocument, error) {
	if doc.APIVersion != "kubeclaw.ai/v1alpha1" {
		return doc, fmt.Errorf("invalid apiVersion %q: expected kubeclaw.ai/v1alpha1", doc.APIVersion)
	}
	if doc.Kind != "EgressPolicyIntent" {
		return doc, fmt.Errorf("invalid kind %q: expected EgressPolicyIntent", doc.Kind)
	}
	if doc.Metadata.Name == "" {
		return doc, errors.New("metadata.name is required")
	}
	if doc.Spec.Network.Default != "deny" {
		return doc, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetPortable,
			Field:   "spec.network.default",
			Message: fmt.Sprintf("must be \"deny\" (default-deny invariant); got %q", doc.Spec.Network.Default),
		})
	}

	normAllow := make([]NetworkRule, 0, len(doc.Spec.Network.Allow))
	for i, r := range doc.Spec.Network.Allow {
		nr, err := normalizeRule(fmt.Sprintf("spec.network.allow[%d]", i), r)
		if err != nil {
			return doc, err
		}
		normAllow = append(normAllow, nr)
	}
	doc.Spec.Network.Allow = normAllow

	normDeny := make([]NetworkRule, 0, len(doc.Spec.Network.Deny))
	for i, r := range doc.Spec.Network.Deny {
		nr, err := normalizeRule(fmt.Sprintf("spec.network.deny[%d]", i), r)
		if err != nil {
			return doc, err
		}
		normDeny = append(normDeny, nr)
	}
	doc.Spec.Network.Deny = normDeny

	for name, cred := range doc.Spec.Credentials {
		if err := validateCredential(name, &cred, doc.Spec.Network.Allow); err != nil {
			return doc, err
		}
		doc.Spec.Credentials[name] = cred
	}
	return doc, nil
}

func normalizeRule(field string, r NetworkRule) (NetworkRule, error) {
	r.Host = strings.TrimSpace(strings.ToLower(r.Host))
	if r.Host == "" {
		return r, fmt.Errorf("%s.host is required", field)
	}
	if strings.Contains(r.Host, "://") || strings.Contains(r.Host, "/") && !isCIDR(r.Host) {
		return r, fmt.Errorf("%s.host %q must be a hostname, wildcard, IP, or CIDR (no URL scheme/path)", field, r.Host)
	}
	if strings.HasSuffix(r.Host, ".") {
		return r, fmt.Errorf("%s.host %q must not have a trailing dot", field, r.Host)
	}
	if hasEmbeddedPort(r.Host) {
		return r, fmt.Errorf("%s.host %q must not embed :port; use spec.network.*.port", field, r.Host)
	}

	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "" {
		proto = "https"
	}
	switch proto {
	case "https", "http", "tls", "udp", "tcp":
	default:
		return r, fmt.Errorf("%s.protocol %q is unsupported (allowed: https, http, tls, udp, tcp)", field, r.Protocol)
	}
	r.Protocol = proto

	if r.Port == 0 {
		switch proto {
		case "https":
			r.Port = 443
		case "http":
			r.Port = 80
		default:
			return r, fmt.Errorf("%s.port is required for protocol %q", field, proto)
		}
	}
	if r.Port < 1 || r.Port > 65535 {
		return r, fmt.Errorf("%s.port %d out of range [1, 65535]", field, r.Port)
	}

	if (r.Method != "" || r.Path != "" || len(r.Query) > 0) && proto != "http" && proto != "https" {
		return r, fmt.Errorf("%s: HTTP method/path/query constraints require protocol http or https (got %q)", field, proto)
	}
	if r.WebSocket && proto != "http" && proto != "https" && proto != "tls" {
		return r, fmt.Errorf("%s.websocket is not valid with protocol %q", field, proto)
	}
	return r, nil
}

func validateCredential(name string, cred *CredentialIntent, allow []NetworkRule) error {
	if cred.Source.SecretRef.Name == "" || cred.Source.SecretRef.Key == "" {
		return fmt.Errorf("spec.credentials.%s.source.secretRef.{name,key} are required (never pass literal secrets)", name)
	}
	if cred.Expose != "mediated" {
		return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetPortable,
			Field:   fmt.Sprintf("spec.credentials.%s.expose", name),
			Message: fmt.Sprintf("only \"mediated\" is permitted by default policy compiler; got %q", cred.Expose),
		})
	}
	if strings.TrimSpace(cred.Env) == "" {
		return fmt.Errorf("spec.credentials.%s.env is required", name)
	}
	if len(cred.Hosts) == 0 {
		return fmt.Errorf("spec.credentials.%s.hosts must list at least one destination host", name)
	}
	loc := strings.ToLower(strings.TrimSpace(cred.Inject.Location))
	if loc == "" {
		loc = "header"
	}
	cred.Inject.Location = loc
	if loc == "header" && strings.TrimSpace(cred.Inject.Header) == "" {
		return fmt.Errorf("spec.credentials.%s.inject.header is required when location is header", name)
	}

	for i, h := range cred.Hosts {
		hn := strings.ToLower(strings.TrimSpace(h))
		cred.Hosts[i] = hn
		matchedProto, ok := findAllowedHTTPProto(hn, allow)
		if !ok {
			return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetPortable,
				Field:   fmt.Sprintf("spec.credentials.%s.hosts[%d]", name, i),
				Message: fmt.Sprintf("credential host %q is not permitted by any HTTP/HTTPS rule in spec.network.allow (refusing implicit egress widening)", hn),
			})
		}
		if matchedProto == "tls" {
			return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetPortable,
				Field:   fmt.Sprintf("spec.credentials.%s.hosts[%d]", name, i),
				Message: fmt.Sprintf("credential mediation cannot operate on opaque tlsPassthrough host %q; requires http or https", hn),
			})
		}
	}
	return nil
}

func findAllowedHTTPProto(host string, allow []NetworkRule) (string, bool) {
	for _, r := range allow {
		if r.Host == host {
			return r.Protocol, true
		}
	}
	return "", false
}

// Compile validates backend capabilities and compiles the policy for target.
func Compile(doc PolicyDocument, target Target, opts CompileOptions) (*CompiledResult, error) {
	norm, err := NormalizeAndValidate(doc)
	if err != nil {
		return nil, err
	}
	if opts.SandboxName == "" {
		opts.SandboxName = "kubeclaw-sandbox"
	}
	if opts.Atespace == "" {
		opts.Atespace = "default"
	}
	if opts.Namespace == "" {
		opts.Namespace = opts.Atespace
	}

	res := &CompiledResult{Policy: norm}
	switch target {
	case TargetSBX:
		plan, err := compileSBX(norm, opts)
		if err != nil {
			return nil, err
		}
		res.SBX = plan
		return res, nil
	case TargetSubstrate:
		plan, err := compileSubstrate(norm, opts)
		if err != nil {
			return nil, err
		}
		res.Substrate = plan
		return res, nil
	case TargetPortable:
		sbxPlan, sbxErr := compileSBX(norm, opts)
		subPlan, subErr := compileSubstrate(norm, opts)
		if sbxErr != nil || subErr != nil {
			return nil, joinCapabilityErrors(sbxErr, subErr)
		}
		res.SBX = sbxPlan
		res.Substrate = subPlan
		return res, nil
	default:
		return nil, fmt.Errorf("unknown target %q (expected sbx, substrate, or portable)", target)
	}
}

func joinCapabilityErrors(errs ...error) error {
	var parts []string
	hasCap := false
	for _, err := range errs {
		if err == nil {
			continue
		}
		if errors.Is(err, ErrCapability) {
			hasCap = true
		}
		parts = append(parts, err.Error())
	}
	joined := strings.Join(parts, "; ")
	if hasCap {
		return fmt.Errorf("%w: %s", ErrCapability, joined)
	}
	return errors.New(joined)
}

func compileSBX(doc PolicyDocument, opts CompileOptions) (*SBXPlan, error) {
	plan := &SBXPlan{
		Sandbox: opts.SandboxName,
	}

	// Track hosts that have L7 rules or mediated credentials (which force TLS MITM on sbx).
	l7Hosts := map[string]bool{}
	for i, r := range doc.Spec.Network.Allow {
		if r.Protocol == "udp" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSBX,
				Field:   fmt.Sprintf("spec.network.allow[%d].protocol", i),
				Message: "UDP egress is disabled by default in sbx v0.54.0 (requires experimental feature.udp-egress); failing closed",
			})
		}
		if r.Protocol == "tcp" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSBX,
				Field:   fmt.Sprintf("spec.network.allow[%d].protocol", i),
				Message: "raw TCP without HTTP/TLS framing is not portable; failing closed",
			})
		}
		if r.Method != "" || r.Path != "" || len(r.Query) > 0 {
			l7Hosts[r.Host] = true
		}
		cmd := formatSBXNetworkCommand("allow", opts.SandboxName, r)
		plan.NetworkCommands = append(plan.NetworkCommands, cmd)
	}

	for i, r := range doc.Spec.Network.Deny {
		if r.Protocol == "udp" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSBX,
				Field:   fmt.Sprintf("spec.network.deny[%d].protocol", i),
				Message: "UDP rules are disabled by default in sbx v0.54.0; failing closed",
			})
		}
		cmd := formatSBXNetworkCommand("deny", opts.SandboxName, r)
		plan.NetworkCommands = append(plan.NetworkCommands, cmd)
	}

	credNames := sortedCredentialNames(doc.Spec.Credentials)
	for _, name := range credNames {
		cred := doc.Spec.Credentials[name]
		if cred.Inject.Location != "header" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSBX,
				Field:   fmt.Sprintf("spec.credentials.%s.inject.location", name),
				Message: fmt.Sprintf("sbx secret set-custom only substitutes placeholders in HTTP headers, not %q", cred.Inject.Location),
			})
		}
		for _, h := range cred.Hosts {
			l7Hosts[h] = true
		}
		var hostFlags []string
		for _, h := range cred.Hosts {
			hostFlags = append(hostFlags, fmt.Sprintf("--host '%s'", h))
		}
		plan.SecretCommands = append(plan.SecretCommands, fmt.Sprintf(
			"sbx secret set-custom --sandbox '%s' %s --env '%s' --placeholder 'kc-ph-{rand}' --value-stdin",
			opts.SandboxName, strings.Join(hostFlags, " "), cred.Env,
		))
	}

	for i, r := range doc.Spec.Network.Allow {
		if r.WebSocket && l7Hosts[r.Host] {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSBX,
				Field:   fmt.Sprintf("spec.network.allow[%d].websocket", i),
				Message: fmt.Sprintf("WebSocket on %q cannot be combined with L7 HTTP/credential MITM rules on sbx", r.Host),
			})
		}
	}

	plan.Notes = append(plan.Notes,
		"All host rules include explicit :<port> (bare hostnames in sbx allow all TCP ports).",
		"Plain https rules without L7 filters or custom secrets use sbx forward-bypass (SNI/IP check only, no inner Host check).",
	)
	return plan, nil
}

func formatSBXNetworkCommand(verb, sandbox string, r NetworkRule) string {
	resource := formatHostPort(r.Host, r.Port)
	parts := []string{
		"sbx", "policy", verb, "network",
		"--sandbox", fmt.Sprintf("'%s'", sandbox),
		fmt.Sprintf("'%s'", resource),
	}
	if r.Method != "" {
		parts = append(parts, "--method", fmt.Sprintf("'%s'", r.Method))
	}
	if r.Path != "" {
		parts = append(parts, "--path", fmt.Sprintf("'%s'", r.Path))
	}
	if len(r.Query) > 0 {
		keys := make([]string, 0, len(r.Query))
		for k := range r.Query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, "--query", fmt.Sprintf("'%s=%s'", k, r.Query[k]))
		}
	}
	return strings.Join(parts, " ")
}

func formatHostPort(host string, port int) string {
	if isCIDR(host) {
		return host
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func compileSubstrate(doc PolicyDocument, opts CompileOptions) (*SubstratePlan, error) {
	if len(doc.Spec.Network.Deny) > 0 {
		return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetSubstrate,
			Field:   "spec.network.deny",
			Message: "Agent Substrate ateapi/v1 EgressPolicy is allow-only and does not support explicit deny rules",
		})
	}

	// Build credential effects per host.
	hostEffects := map[string][]SubstrateReplaceHeader{}
	nsGrantSet := map[string]bool{}
	credNames := sortedCredentialNames(doc.Spec.Credentials)
	for _, name := range credNames {
		cred := doc.Spec.Credentials[name]
		if cred.Inject.Location != "header" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSubstrate,
				Field:   fmt.Sprintf("spec.credentials.%s.inject.location", name),
				Message: fmt.Sprintf("Agent Substrate ateapi/v1 HttpRuleEffects only supports replaceHeaders, not %q", cred.Inject.Location),
			})
		}
		uri := fmt.Sprintf("ate-secret://k8s.io/default/%s/%s/%s",
			opts.Namespace, cred.Source.SecretRef.Name, cred.Source.SecretRef.Key)
		nsGrantSet[opts.Namespace] = true
		for _, h := range cred.Hosts {
			hostEffects[h] = append(hostEffects[h], SubstrateReplaceHeader{
				Header:        cred.Inject.Header,
				Prefix:        cred.Inject.Prefix,
				CredentialURI: uri,
			})
		}
	}

	seenHostPort := map[string]bool{}
	var rules []SubstrateEgressRule

	for i, r := range doc.Spec.Network.Allow {
		fieldPrefix := fmt.Sprintf("spec.network.allow[%d]", i)
		if err := validateSubstrateHostname(fieldPrefix+".host", r.Host); err != nil {
			return nil, err
		}
		if r.Method != "" || r.Path != "" || len(r.Query) > 0 {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSubstrate,
				Field:   fieldPrefix,
				Message: "Agent Substrate ateapi/v1 EgressPolicy does not support HTTP method, path, or query filtering",
			})
		}
		if r.Protocol == "udp" || r.Protocol == "tcp" {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSubstrate,
				Field:   fieldPrefix + ".protocol",
				Message: fmt.Sprintf("Agent Substrate ateapi/v1 EgressPolicy supports only http, https, and tls (tlsPassthrough), not %q", r.Protocol),
			})
		}
		if r.WebSocket && (r.Protocol == "http" || r.Protocol == "https") {
			return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
				Target:  TargetSubstrate,
				Field:   fieldPrefix + ".websocket",
				Message: fmt.Sprintf("Agent Substrate atenet-egress blocks WebSocket upgrades under %s MITM with 403; use protocol: tls (without mediated credentials)", r.Protocol),
			})
		}

		hpKey := fmt.Sprintf("%s:%d", r.Host, r.Port)
		if seenHostPort[hpKey] {
			return nil, fmt.Errorf("%s: duplicate host/port %q would be rejected at ateapi admission", fieldPrefix, hpKey)
		}
		seenHostPort[hpKey] = true

		var effects *SubstrateRuleEffect
		if rhs := hostEffects[r.Host]; len(rhs) > 0 {
			effects = &SubstrateRuleEffect{ReplaceHeaders: rhs}
		}

		ports := &SubstratePorts{Numbers: []int{r.Port}}
		switch r.Protocol {
		case "https":
			rules = append(rules, SubstrateEgressRule{
				HTTPS: &SubstrateHTTPSRule{
					Hostnames: []string{r.Host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case "http":
			rules = append(rules, SubstrateEgressRule{
				HTTP: &SubstrateHTTPRule{
					Hostnames: []string{r.Host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case "tls":
			if effects != nil {
				return nil, fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
					Target:  TargetSubstrate,
					Field:   fieldPrefix,
					Message: "tlsPassthrough rules cannot carry replaceHeaders effects",
				})
			}
			rules = append(rules, SubstrateEgressRule{
				TLSPassthrough: &SubstrateTLSPassthroughRule{
					Hostnames: []string{r.Host},
					Ports:     ports,
				},
			})
		}
	}

	var grants []string
	for ns := range nsGrantSet {
		grants = append(grants, ns)
	}
	sort.Strings(grants)

	return &SubstratePlan{
		Atespace: opts.Atespace,
		EgressPolicy: SubstrateEgressPolicy{
			Rules: rules,
		},
		NamespaceGrants: grants,
		Notes: []string{
			"Actors behind https rules must mount systemInfo trustBundle (egress-mitm.ate.dev + system-roots.ate.dev).",
			"atenet-egress caches EgressPolicy for 10s (DefaultPolicyCacheTTL) and atunnel caches DNS for ~5s.",
		},
	}, nil
}

func validateSubstrateHostname(field, host string) error {
	if isCIDR(host) || net.ParseIP(host) != nil {
		return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetSubstrate,
			Field:   field,
			Message: fmt.Sprintf("Agent Substrate ateapi/v1 rejects IP/CIDR literals (%q) in hostnames", host),
		})
	}
	if strings.Contains(host, "**") {
		return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetSubstrate,
			Field:   field,
			Message: fmt.Sprintf("Agent Substrate ateapi/v1 rejects multi-label wildcard %q (only exact DNS or leftmost single-label *.domain is valid)", host),
		})
	}
	if strings.ContainsAny(host, "?[]") {
		return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetSubstrate,
			Field:   field,
			Message: fmt.Sprintf("Agent Substrate ateapi/v1 rejects glob characters in %q", host),
		})
	}
	if host == "*" {
		return nil
	}
	trimmed := host
	if strings.HasPrefix(host, "*.") {
		trimmed = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(trimmed, "*") {
		return fmt.Errorf("%w: %w", ErrCapability, &CapabilityError{
			Target:  TargetSubstrate,
			Field:   field,
			Message: fmt.Sprintf("wildcard * is valid only as complete leftmost label in %q", host),
		})
	}
	return nil
}

func sortedCredentialNames(m map[string]CredentialIntent) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func isCIDR(s string) bool {
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func hasEmbeddedPort(host string) bool {
	if net.ParseIP(host) != nil || isCIDR(host) {
		return false
	}
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		if _, err := strconv.Atoi(host[idx+1:]); err == nil {
			return true
		}
	}
	return false
}
