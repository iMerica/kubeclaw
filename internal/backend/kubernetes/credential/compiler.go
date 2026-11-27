package credential

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

// AtespaceNameForRef derives a collision-free, deterministic RFC 1123 Agent Substrate
// atespace name from a WorkloadRef (matching internal/backend/kubernetes/substrate).
func AtespaceNameForRef(ref backend.WorkloadRef) string {
	rawNS := strings.TrimSpace(ref.Namespace)
	if rawNS == "" {
		rawNS = "default"
	}
	rawName := strings.TrimSpace(ref.Name)
	sanNS := sanitizeDNSLabel(rawNS)
	if sanNS == "" {
		sanNS = "default"
	}
	sanName := sanitizeDNSLabel(rawName)
	if sanName == "" {
		sanName = "openclaw"
	}
	base := "kc-" + sanNS + "-" + sanName
	suffix := shortHash(rawNS + "\x00" + rawName)
	return joinDNSLabelSuffix(base, suffix, 63)
}

// canonicalRefParts trims a WorkloadRef and maps an empty namespace to "default",
// matching AtespaceNameForRef and internal/backend/kubernetes/network canonicalRefParts.
func canonicalRefParts(ref backend.WorkloadRef) (string, string) {
	ns := strings.TrimSpace(ref.Namespace)
	if ns == "" {
		ns = "default"
	}
	return ns, strings.TrimSpace(ref.Name)
}

// CanonicalWorkloadKey is the alias-free tracking key for ref ("<ns>\x00<name>", trimmed,
// "" namespace -> "default"). Every ref that maps to the same atespace/actor maps to the
// same key, so locks, RBAC, and binding records can never diverge between aliases.
// The NUL separator cannot occur in a valid namespace or name, so {ns, "b/c"} and
// {"ns/b", "c"} never share a key (defense-in-depth; such refs are also rejected by
// validateWorkloadRefParts).
func CanonicalWorkloadKey(ref backend.WorkloadRef) string {
	ns, name := canonicalRefParts(ref)
	return ns + "\x00" + name
}

// ActorNameForRef derives a deterministic Agent Substrate Actor name from a WorkloadRef.
func ActorNameForRef(ref backend.WorkloadRef) string {
	rawName := strings.TrimSpace(ref.Name)
	san := sanitizeDNSLabel(rawName)
	if san == "" {
		return "openclaw"
	}
	if len(san) <= 44 && san == rawName {
		return san
	}
	return joinDNSLabelSuffix(san, shortHash(rawName), 44)
}

// CredentialURI constructs and validates the canonical Agent Substrate k8s-credential-provider
// URI: ate-secret://k8s.io/default/<namespace>/<secret>/<key> (W0-P10 §3.4 / ADR-009).
func CredentialURI(namespace, secretName, secretKey string) (string, error) {
	if err := ValidateNamespaceName("credentialURI.namespace", namespace); err != nil {
		return "", err
	}
	if err := validateK8sSecretName("credentialURI.secret", secretName); err != nil {
		return "", err
	}
	if err := validateK8sSecretKey("credentialURI.key", secretKey); err != nil {
		return "", err
	}
	return CredentialURIPrefix + namespace + "/" + secretName + "/" + secretKey, nil
}

// ParseCredentialURI parses and validates an ate-secret://k8s.io/default/<namespace>/<secret>/<key> URI.
func ParseCredentialURI(uri string) (namespace, secretName, secretKey string, err error) {
	if !strings.HasPrefix(uri, CredentialURIPrefix) {
		return "", "", "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid credentialUri %q: must start with %q", uri, CredentialURIPrefix),
			"use ate-secret://k8s.io/default/<namespace>/<secret>/<key>",
			intent.ErrValidation,
		)
	}
	rest := strings.TrimPrefix(uri, CredentialURIPrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return "", "", "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("malformed credentialUri %q: expected <namespace>/<secret>/<key>", uri),
			"use ate-secret://k8s.io/default/<namespace>/<secret>/<key>",
			intent.ErrValidation,
		)
	}
	ns, name, key := parts[0], parts[1], parts[2]
	if err := ValidateNamespaceName("credentialURI.namespace", ns); err != nil {
		return "", "", "", err
	}
	if err := validateK8sSecretName("credentialURI.secret", name); err != nil {
		return "", "", "", err
	}
	if err := validateK8sSecretKey("credentialURI.key", key); err != nil {
		return "", "", "", err
	}
	return ns, name, key, nil
}

// PlaceholderForCredential produces a deterministic, non-secret placeholder token (`kc-ph-...`)
// for a mediated credential inside an Actor's environment (C-04 / ADR-009).
// It depends solely on public workload/credential identifiers and NEVER touches secret bytes.
func PlaceholderForCredential(ref backend.WorkloadRef, credName string) string {
	sum := sha256.Sum256([]byte("kubeclaw-mediated-placeholder\x00" + CanonicalWorkloadKey(ref) + "\x00" + credName))
	return PlaceholderPrefix + hex.EncodeToString(sum[:8])
}

func compileBinding(plan validatedPlan, cfg Config, opts backend.ApplyOptions) (CompiledBinding, error) {
	egressPolicy, err := compileEgressPolicy(plan)
	if err != nil {
		return CompiledBinding{}, err
	}
	if err := ValidateEgressPolicy(egressPolicy, plan.forbiddenNamespaces,
		plan.gatewayNS, cfg.SubstrateNamespace, cfg.ControllerNamespace); err != nil {
		return CompiledBinding{}, err
	}

	egressYAML, err := yaml.Marshal(egressPolicy)
	if err != nil {
		return CompiledBinding{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to marshal compiled EgressPolicy YAML: %v", err),
			"verify EgressPolicy rule structure",
			err,
		)
	}
	if err := ValidateNoSecretLeaks("EgressPolicy YAML", string(egressYAML)); err != nil {
		return CompiledBinding{}, err
	}

	// Build actor env vars (mediated placeholders ONLY — never gateway creds, never OPENCLAW_GATEWAY_TOKEN).
	actorEnv := make([]ActorEnvVar, 0, len(plan.mediatedCreds))
	mediatedSecretNames := make([]string, 0, len(plan.mediatedCreds))
	for _, cred := range plan.mediatedCreds {
		actorEnv = append(actorEnv, ActorEnvVar{
			Name:        cred.Env,
			Value:       PlaceholderForCredential(plan.ref, cred.Name),
			Placeholder: true,
		})
		mediatedSecretNames = append(mediatedSecretNames, cred.SecretName)
	}
	if err := ValidateActorEnv(actorEnv); err != nil {
		return CompiledBinding{}, err
	}

	// Gateway bindings live exclusively in the isolated Model Gateway namespace (C-05 / ADR-010).
	gatewayBindings := make([]GatewaySecretBinding, 0, len(plan.gatewayCreds))
	gatewaySecretNames := make([]string, 0, len(plan.gatewayCreds))
	for _, cred := range plan.gatewayCreds {
		gatewayBindings = append(gatewayBindings, GatewaySecretBinding{
			CredentialName: cred.Name,
			Namespace:      plan.gatewayNS,
			SecretName:     cred.SecretName,
			SecretKey:      cred.SecretKey,
		})
		gatewaySecretNames = append(gatewaySecretNames, cred.SecretName)
	}

	// Explicitly opted-in unsafe env bindings (C-03) — references only, never values.
	unsafeEnvBindings := make([]UnsafeEnvSecretBinding, 0, len(plan.unsafeEnvCreds))
	for _, cred := range plan.unsafeEnvCreds {
		unsafeEnvBindings = append(unsafeEnvBindings, UnsafeEnvSecretBinding{
			CredentialName: cred.Name,
			Env:            cred.Env,
			Namespace:      plan.tenantSecretNS,
			SecretName:     cred.SecretName,
			SecretKey:      cred.SecretKey,
		})
	}

	// Generate least-privilege namespaced RBAC strictly for mediated secrets.
	rbacBundle, err := BuildCredentialProviderRBAC(RBACOptions{
		Atespace:             plan.atespace,
		SecretNamespace:      plan.tenantSecretNS,
		SecretNames:          mediatedSecretNames,
		SubstrateNamespace:   cfg.SubstrateNamespace,
		CredentialProviderSA: cfg.CredentialProviderServiceAccount,
		OwnershipLabels:      opts.OwnershipLabels,
		ForbiddenNamespaces:  plan.forbiddenNamespaces,
		GatewayNamespace:     plan.gatewayNS,
		ControllerNamespace:  cfg.ControllerNamespace,
		GatewaySecretNames:   gatewaySecretNames,
	})
	if err != nil {
		return CompiledBinding{}, err
	}

	// Build namespace-policy grant ONLY when at least one mediated credential is declared.
	var grant *NamespacePolicyEntry
	if len(plan.mediatedCreds) > 0 {
		grant = &NamespacePolicyEntry{
			Atespace:          plan.atespace,
			AllowedNamespaces: []string{plan.tenantSecretNS},
		}
	}

	return CompiledBinding{
		Ref:                   plan.ref,
		Atespace:              plan.atespace,
		Actor:                 plan.actor,
		TenantSecretNamespace: plan.tenantSecretNS,
		GatewayNamespace:      plan.gatewayNS,
		EgressPolicy:          egressPolicy,
		EgressPolicyYAML:      egressYAML,
		NamespacePolicyGrant:  grant,
		RBAC:                  rbacBundle,
		ActorEnv:              actorEnv,
		GatewayBindings:       gatewayBindings,
		UnsafeEnvBindings:     unsafeEnvBindings,
		UnsafeEnvActive:       plan.unsafeEnv,
	}, nil
}

// compileEgressPolicy compiles network.allow rules and expose: mediated credentials into
// deterministic ateapi/v1 EgressPolicy rules with HttpRuleEffects.replaceHeaders.
//
// Critical NT-08 security property (wildcard narrowing):
// If network.allow allows a wildcard such as `*.slack.com:443` while a mediated credential
// targets only `hooks.slack.com`, this compiler keeps `*.slack.com:443` with Effects=nil
// and emits a dedicated exact-host rule `hooks.slack.com:443` carrying Effects.ReplaceHeaders.
// Because atenet-egress prioritizes rankExact over rankWildcard (W0-P10 §3.2), only
// `hooks.slack.com` receives the real secret; sibling subdomains like `other.slack.com`
// receive only the placeholder (zero cross-host leak).
func compileEgressPolicy(plan validatedPlan) (EgressPolicy, error) {
	// Collect replaceHeaders mapped by exact declared credential host pattern.
	credEffectsByHost := make(map[string][]ReplaceHeader)
	for _, cred := range plan.mediatedCreds {
		uri, err := CredentialURI(plan.tenantSecretNS, cred.SecretName, cred.SecretKey)
		if err != nil {
			return EgressPolicy{}, err
		}
		rh := ReplaceHeader{
			Header:        cred.Inject.Header,
			Prefix:        cred.Inject.Prefix,
			CredentialURI: uri,
		}
		for _, host := range cred.Hosts {
			credEffectsByHost[host] = append(credEffectsByHost[host], rh)
		}
	}

	type ruleKey struct {
		proto string
		host  string
		port  int32
	}

	// Preserve deterministic ordering while deduplicating (proto, host, port).
	ruleOrder := make([]ruleKey, 0, len(plan.allowRules))
	ruleEffects := make(map[ruleKey][]ReplaceHeader)
	seenKey := make(map[ruleKey]bool, len(plan.allowRules))

	addRule := func(k ruleKey, rhs []ReplaceHeader) error {
		if !seenKey[k] {
			seenKey[k] = true
			ruleOrder = append(ruleOrder, k)
		}
		if len(rhs) == 0 {
			return nil
		}
		existing := ruleEffects[k]
		for _, rh := range rhs {
			dup := false
			for _, ex := range existing {
				if strings.EqualFold(ex.Header, rh.Header) {
					if ex.CredentialURI == rh.CredentialURI && ex.Prefix == rh.Prefix {
						dup = true
						break
					}
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodeConflict,
						fmt.Sprintf("conflicting mediated replaceHeaders for header %q on %s://%s:%d", rh.Header, k.proto, k.host, k.port),
						"bind at most one credential per HTTP header on a given destination host and port",
						backend.ErrConflict,
					)
				}
			}
			if !dup {
				existing = append(existing, rh)
			}
		}
		ruleEffects[k] = existing
		return nil
	}

	for _, r := range plan.allowRules {
		baseKey := ruleKey{proto: r.Protocol, host: r.Host, port: r.Port}
		if r.Protocol == "tls" {
			// tlsPassthrough rules NEVER carry HttpRuleEffects (ADR-009).
			if err := addRule(baseKey, nil); err != nil {
				return EgressPolicy{}, err
			}
			continue
		}

		// Attach effects ONLY if a credential explicitly targeted r.Host itself.
		if err := addRule(baseKey, credEffectsByHost[r.Host]); err != nil {
			return EgressPolicy{}, err
		}

		// NT-08 wildcard narrowing: if r.Host is a wildcard (e.g. *.slack.com) and any mediated
		// credential targets a narrower exact host covered by r.Host (e.g. hooks.slack.com),
		// emit a dedicated exact-host rule carrying the replaceHeaders effect while leaving
		// the wildcard rule clean (Effects=nil).
		if strings.HasPrefix(r.Host, "*.") {
			narrowHosts := make([]string, 0)
			for credHost := range credEffectsByHost {
				if credHost != r.Host && ruleHostCovers(r.Host, credHost) {
					narrowHosts = append(narrowHosts, credHost)
				}
			}
			sort.Strings(narrowHosts)
			for _, nh := range narrowHosts {
				narrowKey := ruleKey{proto: r.Protocol, host: nh, port: r.Port}
				if err := addRule(narrowKey, credEffectsByHost[nh]); err != nil {
					return EgressPolicy{}, err
				}
			}
		}
	}

	// NT-08 wildcard propagation: an exact http/https rule covered by a wildcard rule that
	// carries replaceHeaders would otherwise shadow it (rankExact > rankWildcard) and silently
	// drop mediation for that host. Merge the wildcard's effects into the exact rule so
	// conflicting headers across overlapping wildcard and exact credentials are detected.
	// Protocol-mismatched shadowing (e.g. an exact tlsPassthrough rule under a mediated
	// https wildcard) cannot carry effects and is rejected by ValidateEgressPolicy.
	for _, k := range ruleOrder {
		if k.proto == "tls" || strings.HasPrefix(k.host, "*.") {
			continue
		}
		for _, w := range ruleOrder {
			if w.proto != k.proto || w.port != k.port || !strings.HasPrefix(w.host, "*.") || !ruleHostCovers(w.host, k.host) {
				continue
			}
			if err := addRule(k, ruleEffects[w]); err != nil {
				return EgressPolicy{}, err
			}
		}
	}

	rules := make([]EgressRule, 0, len(ruleOrder))
	for _, k := range ruleOrder {
		ports := &Ports{Numbers: []int32{k.port}}
		var effects *HttpRuleEffects
		if rhs := ruleEffects[k]; len(rhs) > 0 {
			sortedRH := slices.Clone(rhs)
			slices.SortFunc(sortedRH, func(a, b ReplaceHeader) int {
				if c := strings.Compare(strings.ToLower(a.Header), strings.ToLower(b.Header)); c != 0 {
					return c
				}
				return strings.Compare(a.CredentialURI, b.CredentialURI)
			})
			effects = &HttpRuleEffects{ReplaceHeaders: sortedRH}
		}
		switch k.proto {
		case "https":
			rules = append(rules, EgressRule{
				HTTPS: &HTTPSRule{
					Hostnames: []string{k.host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case "http":
			rules = append(rules, EgressRule{
				HTTP: &HTTPRule{
					Hostnames: []string{k.host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case "tls":
			rules = append(rules, EgressRule{
				TLSPassthrough: &TLSPassthroughRule{
					Hostnames: []string{k.host},
					Ports:     ports,
				},
			})
		}
	}

	return EgressPolicy{Rules: rules}, nil
}

// ValidateEgressPolicy statically audits a compiled ateapi/v1 EgressPolicy for
// C-01, C-05, NT-08, and ADR-009 invariants before applying it.
//
// forbiddenNamespaces is always merged with DefaultForbiddenNamespaces and any
// protectedNamespaces (configured gateway/substrate/controller namespaces), so a nil or
// partial map can never authorize a system or Model Gateway namespace.
//
// It also rejects (fail-closed) rules that make mediation ambiguous at runtime:
//   - the same hostname with different protocols (e.g. https and tlsPassthrough) on overlapping ports;
//   - the same hostname and protocol on overlapping ports with different effects;
//   - an exact-host rule shadowing a wildcard rule that carries replaceHeaders, unless the exact
//     rule uses the same protocol and carries every replaceHeader of the wildcard.
func ValidateEgressPolicy(policy EgressPolicy, forbiddenNamespaces map[string]bool, protectedNamespaces ...string) error {
	forbiddenNamespaces = mergeForbiddenNamespaces(forbiddenNamespaces, protectedNamespaces...)
	entries := make([]egressRuleEntry, 0, len(policy.Rules))
	for i, rule := range policy.Rules {
		variants := 0
		if rule.HTTP != nil {
			variants++
		}
		if rule.HTTPS != nil {
			variants++
		}
		if rule.TLSPassthrough != nil {
			variants++
		}
		if variants != 1 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("EgressPolicy.rules[%d] must specify exactly one of http, https, or tlsPassthrough", i),
				"emit well-formed ateapi/v1 EgressRule entries",
				intent.ErrValidation,
			)
		}

		var hostnames []string
		var effects *HttpRuleEffects
		switch {
		case rule.HTTP != nil:
			hostnames = rule.HTTP.Hostnames
			effects = rule.HTTP.Effects
		case rule.HTTPS != nil:
			hostnames = rule.HTTPS.Hostnames
			effects = rule.HTTPS.Effects
		case rule.TLSPassthrough != nil:
			hostnames = rule.TLSPassthrough.Hostnames
		}

		var ports []int32
		var proto string
		switch {
		case rule.HTTP != nil:
			proto = "http"
			if rule.HTTP.Ports != nil {
				ports = rule.HTTP.Ports.Numbers
			}
		case rule.HTTPS != nil:
			proto = "https"
			if rule.HTTPS.Ports != nil {
				ports = rule.HTTPS.Ports.Numbers
			}
		case rule.TLSPassthrough != nil:
			proto = "tls"
			if rule.TLSPassthrough.Ports != nil {
				ports = rule.TLSPassthrough.Ports.Numbers
			}
		}

		for hi, h := range hostnames {
			if err := validateHostPattern(fmt.Sprintf("egressPolicy.rules[%d].hostnames[%d]", i, hi), h); err != nil {
				return err
			}
			entries = append(entries, egressRuleEntry{idx: i, proto: proto, host: h, ports: ports, effects: effects})
		}

		if effects != nil {
			for ei, rh := range effects.ReplaceHeaders {
				if !rfc7230HeaderRe.MatchString(rh.Header) || forbiddenInjectHeaders[strings.ToLower(rh.Header)] {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("EgressPolicy.rules[%d].effects.replaceHeaders[%d] has invalid header %q", i, ei, rh.Header),
						"use a valid RFC 7230 authentication header name",
						intent.ErrValidation,
					)
				}
				for pi := 0; pi < len(rh.Prefix); pi++ {
					b := rh.Prefix[pi]
					if b < 0x20 || b > 0x7e {
						return backend.NewError(
							intent.TargetKubernetes,
							backend.ComponentCredentials,
							backend.ErrorCodePolicyViolation,
							fmt.Sprintf("EgressPolicy.rules[%d].effects.replaceHeaders[%d].prefix contains forbidden byte 0x%02x", i, ei, b),
							"use printable ASCII characters only in replaceHeaders.prefix",
							intent.ErrValidation,
						)
					}
				}
				if err := ValidateNoSecretLeaks("EgressPolicy.replaceHeaders", rh.Header+" "+rh.Prefix+" "+rh.CredentialURI); err != nil {
					return err
				}
				ns, _, _, err := ParseCredentialURI(rh.CredentialURI)
				if err != nil {
					return err
				}
				if forbiddenNamespaces[strings.ToLower(ns)] {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("C-05/NT-08 violation: EgressPolicy.rules[%d] references forbidden Secret namespace %q in %q", i, ns, rh.CredentialURI),
						"never reference Secrets in model-gateway, control-plane, or default namespaces from agent EgressPolicy",
						backend.ErrPolicyViolation,
					)
				}
			}
		}
	}
	return validateEgressRuleConflicts(entries)
}

type egressRuleEntry struct {
	idx     int
	proto   string
	host    string
	ports   []int32
	effects *HttpRuleEffects
}

func portsOverlap(a, b []int32) bool {
	if len(a) == 0 || len(b) == 0 {
		return true // unset ports match every port
	}
	for _, p := range a {
		if slices.Contains(b, p) {
			return true
		}
	}
	return false
}

func replaceHeaderKey(rh ReplaceHeader) string {
	return strings.ToLower(rh.Header) + "\x00" + rh.Prefix + "\x00" + rh.CredentialURI
}

func effectsKeySet(e *HttpRuleEffects) map[string]bool {
	set := map[string]bool{}
	if e == nil {
		return set
	}
	for _, rh := range e.ReplaceHeaders {
		set[replaceHeaderKey(rh)] = true
	}
	return set
}

func validateEgressRuleConflicts(entries []egressRuleEntry) error {
	conflict := func(msg string) error {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"NT-08 violation: "+msg,
			"use a single protocol per host and port, and bind mediated credentials consistently across overlapping wildcard and exact hosts",
			backend.ErrPolicyViolation,
		)
	}
	for i := range entries {
		a := entries[i]
		for j := range entries {
			if i == j {
				continue
			}
			b := entries[j]
			if !portsOverlap(a.ports, b.ports) {
				continue
			}
			if a.host == b.host {
				if i > j {
					continue // report each same-host pair once
				}
				if a.proto != b.proto {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s) and rules[%d] (%s) both match host %q on overlapping ports; conflicting protocols make credential mediation ambiguous",
						a.idx, a.proto, b.idx, b.proto, a.host))
				}
				ea, eb := effectsKeySet(a.effects), effectsKeySet(b.effects)
				if !maps.Equal(ea, eb) {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] and rules[%d] match %s://%s on overlapping ports with different replaceHeaders effects",
						a.idx, b.idx, a.proto, a.host))
				}
				continue
			}
			// Wildcard a carrying effects shadowed by exact b (rankExact > rankWildcard).
			if a.effects == nil || len(a.effects.ReplaceHeaders) == 0 ||
				!strings.HasPrefix(a.host, "*.") || strings.HasPrefix(b.host, "*.") ||
				!ruleHostCovers(a.host, b.host) {
				continue
			}
			if a.proto != b.proto {
				return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s %q) shadows mediated wildcard rules[%d] (%s %q) and would silently drop credential mediation",
					b.idx, b.proto, b.host, a.idx, a.proto, a.host))
			}
			eb := effectsKeySet(b.effects)
			for k := range effectsKeySet(a.effects) {
				if !eb[k] {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s %q) shadows mediated wildcard rules[%d] (%q) without carrying its replaceHeaders",
						b.idx, b.proto, b.host, a.idx, a.host))
				}
			}
		}
	}
	return nil
}

// UpsertNamespacePolicyGrant deterministically updates an atespace's allowedNamespaces
// in NamespacePolicyDocument, preserving unrelated atespaces and maintaining sorted order.
// Passing an empty allowedNamespaces slice prunes the atespace entry cleanly.
func UpsertNamespacePolicyGrant(doc NamespacePolicyDocument, atespace string, allowedNamespaces []string) NamespacePolicyDocument {
	byAtespace := make(map[string][]string, len(doc.Policies)+1)
	for _, entry := range doc.Policies {
		if strings.TrimSpace(entry.Atespace) == "" || len(entry.AllowedNamespaces) == 0 {
			continue
		}
		byAtespace[entry.Atespace] = dedupeSorted(entry.AllowedNamespaces)
	}

	cleaned := dedupeSorted(allowedNamespaces)
	if len(cleaned) == 0 {
		delete(byAtespace, atespace)
	} else {
		byAtespace[atespace] = cleaned
	}

	keys := make([]string, 0, len(byAtespace))
	for k := range byAtespace {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	policies := make([]NamespacePolicyEntry, 0, len(keys))
	for _, k := range keys {
		policies = append(policies, NamespacePolicyEntry{
			Atespace:          k,
			AllowedNamespaces: byAtespace[k],
		})
	}
	return NamespacePolicyDocument{Policies: policies}
}

// PruneNamespacePolicy removes atespace from NamespacePolicyDocument deterministically,
// returning `policies: []` when no grants remain (default-deny).
func PruneNamespacePolicy(doc NamespacePolicyDocument, atespace string) NamespacePolicyDocument {
	return UpsertNamespacePolicyGrant(doc, atespace, nil)
}

// ValidateNamespacePolicy audits k8s-credential-provider-namespace-policy fail-closed (C-05 / NT-08).
// forbiddenNamespaces is always merged with DefaultForbiddenNamespaces and protectedNamespaces
// (configured gateway/substrate/controller namespaces).
func ValidateNamespacePolicy(doc NamespacePolicyDocument, forbiddenNamespaces map[string]bool, protectedNamespaces ...string) error {
	forbiddenNamespaces = mergeForbiddenNamespaces(forbiddenNamespaces, protectedNamespaces...)
	seenAtespaces := make(map[string]struct{}, len(doc.Policies))
	for i, entry := range doc.Policies {
		if err := ValidateNamespaceName(fmt.Sprintf("namespacePolicy.policies[%d].atespace", i), entry.Atespace); err != nil {
			return err
		}
		if strings.Contains(entry.Atespace, "*") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05 violation: wildcard atespace %q forbidden in k8s-credential-provider-namespace-policy", entry.Atespace),
				"grant access strictly to explicit workload atespaces",
				backend.ErrPolicyViolation,
			)
		}
		if _, dup := seenAtespaces[entry.Atespace]; dup {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodeConflict,
				fmt.Sprintf("duplicate atespace %q in k8s-credential-provider-namespace-policy", entry.Atespace),
				"deduplicate atespace entries",
				backend.ErrConflict,
			)
		}
		seenAtespaces[entry.Atespace] = struct{}{}

		if len(entry.AllowedNamespaces) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("namespacePolicy.policies[%d] (%q) has empty allowedNamespaces", i, entry.Atespace),
				"prune empty atespace entries so default-deny remains clean",
				intent.ErrValidation,
			)
		}
		for _, ns := range entry.AllowedNamespaces {
			if strings.Contains(ns, "*") {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-05 violation: wildcard namespace %q forbidden in k8s-credential-provider-namespace-policy", ns),
					"enumerate explicit dedicated tenant namespaces only",
					backend.ErrPolicyViolation,
				)
			}
			if err := validateTenantSecretNamespace(ns, forbiddenNamespaces, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// RenderNamespacePolicyYAML renders NamespacePolicyDocument as deterministic YAML.
// An empty policy renders strictly as default-deny (`policies: []\n`).
func RenderNamespacePolicyYAML(doc NamespacePolicyDocument) ([]byte, error) {
	if doc.Policies == nil {
		doc.Policies = []NamespacePolicyEntry{}
	}
	if len(doc.Policies) == 0 {
		return []byte("policies: []\n"), nil
	}
	return yaml.Marshal(doc)
}

// BuildNamespacePolicyConfigMap constructs the ate-system/k8s-credential-provider-namespace-policy
// ConfigMap carrying the audited namespace-policy.yaml document.
//
// The ConfigMap is shared by every tenant, so it carries ONLY cluster-level KubeClaw management
// labels. Per-workload ownership labels (owner-uid/name/namespace, app.kubernetes.io/instance)
// are never stamped on it, so single-workload GC can never select and delete it.
func BuildNamespacePolicyConfigMap(
	substrateNamespace string,
	doc NamespacePolicyDocument,
	forbiddenNamespaces map[string]bool,
	protectedNamespaces ...string,
) (*corev1.ConfigMap, error) {
	subNS := strings.TrimSpace(substrateNamespace)
	if subNS == "" {
		subNS = DefaultSubstrateNamespace
	}
	if err := ValidateNamespacePolicy(doc, forbiddenNamespaces, append([]string{subNS}, protectedNamespaces...)...); err != nil {
		return nil, err
	}
	rawYAML, err := RenderNamespacePolicyYAML(doc)
	if err != nil {
		return nil, err
	}
	if err := ValidateNoSecretLeaks(NamespacePolicyConfigMapName, string(rawYAML)); err != nil {
		return nil, err
	}

	labels := make(map[string]string, 6)
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelComponent] = string(backend.ComponentCredentials)
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[LabelCredentialProviderManaged] = "true"

	return &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "v1",
			Kind:       "ConfigMap",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      NamespacePolicyConfigMapName,
			Namespace: subNS,
			Labels:    maps.Clone(labels),
			Annotations: map[string]string{
				"kubeclaw.ai/policy-granularity": "namespace-granular-dedicated-tenant-ns-required",
			},
		},
		Data: map[string]string{
			NamespacePolicyConfigMapKey: string(rawYAML),
		},
	}, nil
}

// ValidateActorEnv enforces C-04 / NT-09 on Actor environment variables:
// - Zero OPENCLAW_GATEWAY_TOKEN in Actor env or golden snapshots.
// - Mediated env vars must carry non-secret kc-ph-* placeholders only.
// - Non-placeholder env vars must never carry durable secret values.
// - Zero plaintext secret patterns or explicit secret canaries.
func ValidateActorEnv(env []ActorEnvVar, canaries ...string) error {
	for _, ev := range env {
		upper := strings.ToUpper(strings.TrimSpace(ev.Name))
		if forbiddenActorEnvExact[upper] || strings.Contains(upper, "OPENCLAW_GATEWAY_TOKEN") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: forbidden durable gateway token env var %q in Actor environment", ev.Name),
				"never place OPENCLAW_GATEWAY_TOKEN in Actor env or snapshots",
				backend.ErrPolicyViolation,
			)
		}
		if ev.Placeholder {
			if !placeholderValueRe.MatchString(ev.Value) {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-04 violation: mediated Actor env var %q must contain a kc-ph-* placeholder token", ev.Name),
					"use PlaceholderForCredential for mediated Actor env variables",
					backend.ErrPolicyViolation,
				)
			}
		} else if !placeholderValueRe.MatchString(ev.Value) {
			for _, frag := range []string{"API_KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY"} {
				if strings.Contains(upper, frag) && strings.TrimSpace(ev.Value) != "" {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentCredentials,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("C-04/NT-09 violation: non-placeholder durable secret env var %q forbidden in Actor environment/snapshots", ev.Name),
						"use mediated kc-ph-* placeholders in Actor environment",
						backend.ErrPolicyViolation,
					)
				}
			}
		}
		if err := ValidateNoSecretLeaks("ActorEnv."+ev.Name, ev.Value, canaries...); err != nil {
			return err
		}
	}
	return nil
}

// ValidateSnapshotArtifacts scans serialized Actor/snapshot/manifest artifacts for
// OPENCLAW_GATEWAY_TOKEN, plaintext secret patterns, and explicit secret canaries (C-04 / NT-09).
func ValidateSnapshotArtifacts(artifacts map[string][]byte, canaries ...string) error {
	for name, content := range artifacts {
		text := string(content)
		if strings.Contains(strings.ToUpper(text), "OPENCLAW_GATEWAY_TOKEN") {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: OPENCLAW_GATEWAY_TOKEN detected in artifact %q", name),
				"never bake OPENCLAW_GATEWAY_TOKEN into Actor env, templates, or snapshots",
				backend.ErrPolicyViolation,
			)
		}
		if err := ValidateNoSecretLeaks(name, text, canaries...); err != nil {
			return err
		}
	}
	return nil
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func shortHash(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:5])
}

func joinDNSLabelSuffix(base, suffix string, maxLen int) string {
	if suffix == "" {
		return truncateDNSLabel(base, maxLen)
	}
	maxBase := maxLen - 1 - len(suffix)
	if maxBase <= 0 {
		return truncateDNSLabel(suffix, maxLen)
	}
	trimmedBase := truncateDNSLabel(base, maxBase)
	if trimmedBase == "" {
		return truncateDNSLabel(suffix, maxLen)
	}
	return trimmedBase + "-" + suffix
}

func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func truncateDNSLabel(s string, maxLen int) string {
	if len(s) <= maxLen {
		return strings.Trim(s, "-")
	}
	return strings.TrimRight(s[:maxLen], "-")
}
