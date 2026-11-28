package network

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Single-writer model for the per-workload ateapi/v1 EgressPolicy (W4-P10 prerequisite).
//
// The network backend is the ONLY writer of the EgressPolicy object. The credential
// backend never writes it; it publishes a typed CredentialContribution into a shared
// ContributionRegistry after it has reconciled RBAC and the namespace-policy grant.
//
// Field ownership inside the object:
//   - network owns every rule: protocol, hostnames, ports, and which (rule, header,
//     prefix) slots carry a mediated credential (all derived from the intent).
//   - credential owns only the CredentialURI value of each slot.
//
// Merge contract (enforced by mergeCredentialContribution, fail closed):
//   - the contribution generation must equal the intent generation being applied
//     (stale or newer contributions are a transient conflict, never merged);
//   - the contributed slot set must equal the network-derived slot set exactly
//     (an extra slot would widen egress, a missing slot would drop a credential);
//   - every contributed URI must be a valid ate-secret URI in a non-"default" namespace.
//
// The registry is generation-monotonic per workload, so an out-of-order (older)
// publish can never replace a newer one.

// CredentialSlot identifies one replaceHeaders entry on one network-owned rule.
type CredentialSlot struct {
	Protocol string
	Host     string
	Port     int32
	Header   string
	Prefix   string
}

func (s CredentialSlot) key() string {
	return strings.ToLower(s.Protocol) + "\x00" + strings.ToLower(s.Host) + "\x00" +
		fmt.Sprint(s.Port) + "\x00" + strings.ToLower(s.Header) + "\x00" + s.Prefix
}

// ContributedHeader is one credential-owned value for a CredentialSlot.
type ContributedHeader struct {
	Slot          CredentialSlot
	CredentialURI string
}

// CredentialContribution is the credential backend's typed contribution for one workload.
type CredentialContribution struct {
	Ref        backend.WorkloadRef
	Generation int64
	Headers    []ContributedHeader
}

func (c CredentialContribution) clone() CredentialContribution {
	out := c
	out.Headers = slices.Clone(c.Headers)
	return out
}

// ContributionRegistry is the thread-safe hand-off between the credential backend
// (publisher) and the network backend (single EgressPolicy writer).
type ContributionRegistry struct {
	mu      sync.Mutex
	entries map[string]CredentialContribution
	// revoker is the network backend's RevokeCredentials, set by network.New.
	revoker CredentialRevoker
	// withdrawn records the generation at which a workload's contribution was withdrawn,
	// so a late publish of an older generation cannot resurrect it.
	withdrawn map[string]int64
}

// CredentialRevoker strips credential-bearing rules from a workload's live
// EgressPolicy (network.Backend.RevokeCredentials).
type CredentialRevoker func(ctx context.Context, ref backend.WorkloadRef) error

// SetRevoker registers the single EgressPolicy writer's revocation hook. A
// registry accepts exactly one revoker: a second registration is rejected so a
// stale backend can never replace (or be replaced by) another writer.
func (r *ContributionRegistry) SetRevoker(fn CredentialRevoker) error {
	if r == nil || fn == nil {
		return contributionConflict("credential revoker and registry are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revoker != nil {
		return contributionConflict("credential contribution registry already has a revoker; use one registry per network backend")
	}
	r.revoker = fn
	return nil
}

// WithdrawAndRevoke withdraws the workload's contribution and then blocks until
// the network backend has removed credential-bearing rules from the live
// EgressPolicy. It fails closed when no network backend is registered.
func (r *ContributionRegistry) WithdrawAndRevoke(ctx context.Context, ref backend.WorkloadRef, generation int64) error {
	if r == nil {
		return contributionConflict("credential contribution registry is not configured")
	}
	r.Withdraw(ref, generation)
	r.mu.Lock()
	fn := r.revoker
	r.mu.Unlock()
	if fn == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("no network backend is registered to revoke credentials from the EgressPolicy of %q", ref.Key()),
			"construct the network backend with the same ContributionRegistry before unbinding credentials",
			backend.ErrBackendUnavailable,
		)
	}
	return fn(ctx, ref)
}

// NewContributionRegistry constructs an empty registry.
func NewContributionRegistry() *ContributionRegistry {
	return &ContributionRegistry{
		entries:   make(map[string]CredentialContribution),
		withdrawn: make(map[string]int64),
	}
}

func contributionConflict(msg string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeTransient,
		msg,
		"retry reconciliation once credential and network backends observe the same generation",
		backend.ErrTransient,
	)
}

// Publish stores c for its workload. A publish whose generation is older than the
// stored (or withdrawn) generation is rejected, so out-of-order reconciles cannot
// regress the contribution. Equal generations replace (idempotent re-bind).
// Generation must be positive. Generations are only compared, never incremented,
// so math.MaxInt64 is accepted and is terminal: nothing newer can follow it.
func (r *ContributionRegistry) Publish(c CredentialContribution) error {
	if r == nil {
		return contributionConflict("credential contribution registry is not configured")
	}
	if c.Generation <= 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("credential contribution for %q has non-positive generation %d", c.Ref.Key(), c.Generation),
			"publish with the intent metadata.generation (>= 1)",
			intent.ErrValidation,
		)
	}
	if err := ValidateRefIdentity(c.Ref); err != nil {
		return err
	}
	for i, h := range c.Headers {
		if err := validateContributedHeader(fmt.Sprintf("contribution.headers[%d]", i), h); err != nil {
			return err
		}
	}
	key := canonicalRefKey(c.Ref)
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.entries[key]; ok && c.Generation < prev.Generation {
		return contributionConflict(fmt.Sprintf("stale credential contribution for %q: generation %d is older than published generation %d", c.Ref.Key(), c.Generation, prev.Generation))
	}
	if w, ok := r.withdrawn[key]; ok && c.Generation < w {
		return contributionConflict(fmt.Sprintf("stale credential contribution for %q: generation %d is older than withdrawal at generation %d", c.Ref.Key(), c.Generation, w))
	}
	delete(r.withdrawn, key)
	r.entries[key] = c.clone()
	return nil
}

// Withdraw removes the workload's contribution, remembering generation so older
// publishes stay rejected.
func (r *ContributionRegistry) Withdraw(ref backend.WorkloadRef, generation int64) {
	if r == nil {
		return
	}
	key := canonicalRefKey(ref)
	r.mu.Lock()
	defer r.mu.Unlock()
	g := generation
	if prev, ok := r.entries[key]; ok && prev.Generation > g {
		g = prev.Generation
	}
	delete(r.entries, key)
	if w, ok := r.withdrawn[key]; !ok || g > w {
		r.withdrawn[key] = g
	}
}

// Get returns a copy of the workload's contribution.
func (r *ContributionRegistry) Get(ref backend.WorkloadRef) (CredentialContribution, bool) {
	if r == nil {
		return CredentialContribution{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.entries[canonicalRefKey(ref)]
	return c.clone(), ok
}

func validateContributedHeader(field string, h ContributedHeader) error {
	if err := validateReplaceHeader(field, ReplaceHeader{Header: h.Slot.Header, Prefix: h.Slot.Prefix, CredentialURI: h.CredentialURI}); err != nil {
		return err
	}
	ns, err := credentialURINamespace(h.CredentialURI)
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(ns), "default") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: credentialUri secret namespace \"default\" is forbidden (C-05)", field),
			"place mediated Secrets in a dedicated tenant namespace",
			backend.ErrPolicyViolation,
		)
	}
	return nil
}

// credentialURINamespace extracts <namespace> from ate-secret://k8s.io/default/<namespace>/<secret>/<key>.
func credentialURINamespace(uri string) (string, error) {
	rest, ok := strings.CutPrefix(uri, CredentialProviderURIScheme)
	parts := strings.Split(rest, "/")
	if !ok || len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("malformed credentialUri %q", uri),
			"use "+CredentialProviderURIScheme+"<namespace>/<secret>/<key>",
			intent.ErrValidation,
		)
	}
	return parts[0], nil
}

// policySlots flattens the replaceHeaders slots of a compiled network policy.
func policySlots(p EgressPolicy) []ContributedHeader {
	var out []ContributedHeader
	add := func(proto string, hosts []string, ports *Ports, eff *HTTPRuleEffects) {
		if eff == nil || ports == nil {
			return
		}
		for _, h := range hosts {
			for _, port := range ports.Numbers {
				for _, rh := range eff.ReplaceHeaders {
					out = append(out, ContributedHeader{
						Slot:          CredentialSlot{Protocol: proto, Host: h, Port: port, Header: rh.Header, Prefix: rh.Prefix},
						CredentialURI: rh.CredentialURI,
					})
				}
			}
		}
	}
	for _, r := range p.Rules {
		if r.HTTPS != nil {
			add(ProtocolHTTPS, r.HTTPS.Hostnames, r.HTTPS.Ports, r.HTTPS.Effects)
		}
		if r.HTTP != nil {
			add(ProtocolHTTP, r.HTTP.Hostnames, r.HTTP.Ports, r.HTTP.Effects)
		}
	}
	return out
}

// mergeCredentialContribution applies the credential-owned CredentialURI values from
// contrib onto the network-owned slots of compiled, fail closed (see package comment).
// compiled is modified in place only on success; its digest is recomputed.
func mergeCredentialContribution(compiled *CompiledPolicy, contrib *CredentialContribution, generation int64) error {
	want := policySlots(compiled.EgressPolicy)
	if len(want) == 0 {
		// The intent declares no mediated credentials: nothing from any contribution
		// may be attached (a non-empty contribution can never add slots).
		return nil
	}
	ref := compiled.Ref
	refNS, _ := canonicalRefParts(ref)
	if strings.EqualFold(refNS, "default") {
		return contributionMismatch(ref, "mediated credentials are forbidden for workloads in namespace \"default\"")
	}
	if contrib == nil {
		return contributionConflict(fmt.Sprintf("credential contribution for %q is absent; refusing to write an EgressPolicy without credential-backend confirmation", ref.Key()))
	}
	if contrib.Generation != generation {
		return contributionConflict(fmt.Sprintf("credential contribution for %q is at generation %d, network intent is at generation %d", ref.Key(), contrib.Generation, generation))
	}
	got := make(map[string]string, len(contrib.Headers))
	for i, h := range contrib.Headers {
		if err := validateContributedHeader(fmt.Sprintf("contribution.headers[%d]", i), h); err != nil {
			return err
		}
		ns, _ := credentialURINamespace(h.CredentialURI)
		if ns != refNS {
			return contributionMismatch(ref, fmt.Sprintf("contributed slot %s names secret namespace %q, want workload namespace %q", describeSlot(h.Slot), ns, refNS))
		}
		k := h.Slot.key()
		if _, dup := got[k]; dup {
			return contributionMismatch(ref, "duplicate contributed slot "+describeSlot(h.Slot))
		}
		got[k] = h.CredentialURI
	}
	wantKeys := make(map[string]struct{}, len(want))
	for _, w := range want {
		k := w.Slot.key()
		wantKeys[k] = struct{}{}
		if _, ok := got[k]; !ok {
			return contributionMismatch(ref, "missing contributed slot "+describeSlot(w.Slot))
		}
	}
	for _, h := range contrib.Headers {
		if _, ok := wantKeys[h.Slot.key()]; !ok {
			return contributionMismatch(ref, "contributed slot "+describeSlot(h.Slot)+" is not a network-owned credential slot (would widen egress)")
		}
	}

	merged := compiled.EgressPolicy.Clone()
	rewrite := func(proto string, hosts []string, ports *Ports, eff *HTTPRuleEffects) {
		if eff == nil || ports == nil || len(hosts) != 1 || len(ports.Numbers) != 1 {
			return
		}
		for i, rh := range eff.ReplaceHeaders {
			s := CredentialSlot{Protocol: proto, Host: hosts[0], Port: ports.Numbers[0], Header: rh.Header, Prefix: rh.Prefix}
			eff.ReplaceHeaders[i].CredentialURI = got[s.key()]
		}
	}
	for _, r := range merged.Rules {
		if r.HTTPS != nil {
			rewrite(ProtocolHTTPS, r.HTTPS.Hostnames, r.HTTPS.Ports, r.HTTPS.Effects)
		}
		if r.HTTP != nil {
			rewrite(ProtocolHTTP, r.HTTP.Hostnames, r.HTTP.Ports, r.HTTP.Effects)
		}
	}
	// Defense in depth: the merged slot set must equal the network-derived slot set.
	after := policySlots(merged)
	if len(after) != len(want) {
		return contributionMismatch(ref, "merged slot count differs from network-owned slot count")
	}
	for _, a := range after {
		if got[a.Slot.key()] != a.CredentialURI {
			return contributionMismatch(ref, "merge did not apply contributed value to slot "+describeSlot(a.Slot))
		}
	}
	if err := ValidateEgressPolicy(&merged); err != nil {
		return err
	}
	digest, err := computePolicyDigest(merged, compiled.ExternalTCPPorts, compiled.DNSLookupFamily)
	if err != nil {
		return err
	}
	compiled.EgressPolicy = merged
	compiled.Digest = digest
	return nil
}

func describeSlot(s CredentialSlot) string {
	return fmt.Sprintf("%s://%s:%d header %q", s.Protocol, s.Host, s.Port, s.Header)
}

func contributionMismatch(ref backend.WorkloadRef, detail string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("credential contribution for %q conflicts with network-owned EgressPolicy rules: %s", ref.Key(), detail),
		"reconcile credential and network backends from the same intent generation",
		backend.ErrPolicyViolation,
	)
}
