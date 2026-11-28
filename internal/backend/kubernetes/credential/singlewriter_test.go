package credential

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type swCNIProbe struct{}

func (swCNIProbe) ProbeDefaultDenyEgress(context.Context) (bootstrap.CNIProbeResult, error) {
	return bootstrap.CNIProbeResult{NetworkPolicyAPIPresent: true, ActiveProbeExecuted: true, DefaultDenyBlockedEgress: true, CNIName: "test"}, nil
}

type swHarness struct {
	reg    *network.ContributionRegistry
	egress *network.FakeEgressPolicyClient
	net    *network.Backend
	cred   *Backend
	fc     *FakeClient
}

func newSWHarness(t *testing.T) *swHarness {
	t.Helper()
	reg := network.NewContributionRegistry()
	egress := network.NewFakeEgressPolicyClient()
	nb, err := network.New(network.Config{
		EgressClient:                   egress,
		CNIApplier:                     network.NewMemoryNetworkPolicyApplier(),
		CNIProbe:                       swCNIProbe{},
		UnsafeSkipDNSLookupFamilyProbe: true,
		CredentialContributions:        reg,
		DefaultPropagationTimeout:      -1,
	})
	if err != nil {
		t.Fatalf("network.New: %v", err)
	}
	fc := NewFakeClient().
		SeedSecret("tenant-a", "github-token", "token", "gh-canary").
		SeedSecret("tenant-a", "slack-webhook", "bot-token", "slack-canary").
		SeedSecret(DefaultGatewayNamespace, "anthropic-api-key", "api-key", "anth-canary")
	cb, err := New(Config{Client: fc, EgressContributions: reg})
	if err != nil {
		t.Fatalf("credential.New: %v", err)
	}
	return &swHarness{reg: reg, egress: egress, net: nb, cred: cb, fc: fc}
}

func swIntent(gen int64) *intent.OpenClawIntent {
	d := buildTestK8sIntent("tenant-a", "agent")
	d.Generation = gen
	return d
}

func storedSlots(t *testing.T, h *swHarness, ref backend.WorkloadRef) map[string]string {
	t.Helper()
	sp, err := h.egress.GetEgressPolicy(context.Background(), network.AtespaceNameForRef(ref), network.EgressPolicyNameForRef(ref))
	if err != nil {
		t.Fatalf("GetEgressPolicy: %v", err)
	}
	out := map[string]string{}
	for _, r := range sp.Policy.Rules {
		var hosts []string
		var eff *network.HTTPRuleEffects
		switch {
		case r.HTTPS != nil:
			hosts, eff = r.HTTPS.Hostnames, r.HTTPS.Effects
		case r.HTTP != nil:
			hosts, eff = r.HTTP.Hostnames, r.HTTP.Effects
		}
		if eff == nil {
			continue
		}
		for _, rh := range eff.ReplaceHeaders {
			out[strings.Join(hosts, ",")+"|"+strings.ToLower(rh.Header)] = rh.CredentialURI
		}
	}
	return out
}

func storedHosts(t *testing.T, h *swHarness, ref backend.WorkloadRef) []string {
	t.Helper()
	sp, err := h.egress.GetEgressPolicy(context.Background(), network.AtespaceNameForRef(ref), network.EgressPolicyNameForRef(ref))
	if err != nil {
		t.Fatalf("GetEgressPolicy: %v", err)
	}
	var out []string
	for _, r := range sp.Policy.Rules {
		switch {
		case r.HTTPS != nil:
			out = append(out, r.HTTPS.Hostnames...)
		case r.HTTP != nil:
			out = append(out, r.HTTP.Hostnames...)
		case r.TLSPassthrough != nil:
			out = append(out, r.TLSPassthrough.Hostnames...)
		}
	}
	return out
}

// TestSingleWriter_CredentialNeverWritesEgressPolicy: with a registry configured the
// credential backend publishes a contribution and never touches the EgressPolicy.
func TestSingleWriter_CredentialNeverWritesEgressPolicy(t *testing.T) {
	h := newSWHarness(t)
	ctx := context.Background()
	if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials: %v", err)
	}
	if n := h.fc.EgressPolicyCount(); n != 0 {
		t.Fatalf("credential backend wrote %d EgressPolicies; network must be the single writer", n)
	}
	if _, ok := h.reg.Get(swRef); !ok {
		t.Fatal("contribution not published")
	}
	if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	slots := storedSlots(t, h, swRef)
	if len(slots) == 0 {
		t.Fatal("merged EgressPolicy lost credential replaceHeaders")
	}
	for k, uri := range slots {
		if !strings.HasPrefix(uri, CredentialURIPrefix+"tenant-a/") {
			t.Fatalf("slot %s has URI %q outside the workload namespace", k, uri)
		}
	}
}

// TestSingleWriter_NewRequiresRegistry: no silent second writer in production config.
func TestSingleWriter_NewRequiresRegistry(t *testing.T) {
	if _, err := New(Config{Client: NewFakeClient()}); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("New without EgressContributions must fail closed, got %v", err)
	}
	var typedNil *FakeClient
	if _, err := New(Config{Client: typedNil, UnsafeDirectEgressPolicyWrites: true}); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("typed-nil Client must be rejected, got %v", err)
	}
}

// TestSingleWriter_OutOfOrder covers reconcile orderings between the two backends.
func TestSingleWriter_OutOfOrder(t *testing.T) {
	ctx := context.Background()

	t.Run("network before credential fails closed and writes nothing", func(t *testing.T) {
		h := newSWHarness(t)
		_, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("expected transient conflict, got %v", err)
		}
		if h.egress.Count() != 0 {
			t.Fatal("EgressPolicy written without credential contribution (fail-open)")
		}
	})

	t.Run("stale credential generation cannot replace newer", func(t *testing.T) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(6), backend.ApplyOptions{}); err != nil {
			t.Fatalf("bind gen 6: %v", err)
		}
		if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("late gen 5 bind must be rejected, got %v", err)
		}
		c, _ := h.reg.Get(swRef)
		if c.Generation != 6 {
			t.Fatalf("contribution regressed to generation %d", c.Generation)
		}
		if _, err := h.net.ApplyPolicy(ctx, swIntent(6), backend.ApplyOptions{}); err != nil {
			t.Fatalf("ApplyPolicy gen 6: %v", err)
		}
	})

	t.Run("network at older generation than contribution fails closed", func(t *testing.T) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(6), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("expected conflict, got %v", err)
		}
		if h.egress.Count() != 0 {
			t.Fatal("EgressPolicy written on generation mismatch")
		}
	})

	t.Run("network re-apply after credential re-bind keeps credential rules", func(t *testing.T) {
		h := newSWHarness(t)
		for _, gen := range []int64{5, 6} {
			if _, err := h.cred.BindCredentials(ctx, swIntent(gen), backend.ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.net.ApplyPolicy(ctx, swIntent(gen), backend.ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		// A late credential re-bind of the same generation is idempotent.
		if _, err := h.cred.BindCredentials(ctx, swIntent(6), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if len(storedSlots(t, h, swRef)) == 0 {
			t.Fatal("credential rules dropped")
		}
	})

	t.Run("unbind withdraws and network refuses stale credential slots", func(t *testing.T) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := h.cred.UnbindCredentials(ctx, swRef, backend.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{}); !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("expected fail closed after withdrawal, got %v", err)
		}
		if err := h.reg.Publish(network.CredentialContribution{Ref: swRef, Generation: 4}); !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("publish older than withdrawal must be rejected, got %v", err)
		}
	})
}

// TestSingleWriter_ContributionCannotWidenOrDrop: tampered contributions are rejected.
func TestSingleWriter_ContributionCannotWidenOrDrop(t *testing.T) {
	ctx := context.Background()
	mutate := func(t *testing.T, f func(*network.CredentialContribution)) (*swHarness, error) {
		h := newSWHarness(t)
		if _, err := h.cred.BindCredentials(ctx, swIntent(5), backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		c, _ := h.reg.Get(swRef)
		f(&c)
		if err := h.reg.Publish(c); err != nil {
			return h, err
		}
		_, err := h.net.ApplyPolicy(ctx, swIntent(5), backend.ApplyOptions{})
		return h, err
	}
	uri := CredentialURIPrefix + "tenant-a/github-token/token"
	cases := []struct {
		name string
		f    func(*network.CredentialContribution)
	}{
		{"extra host evil.example.com", func(c *network.CredentialContribution) {
			c.Headers = append(c.Headers, network.ContributedHeader{Slot: network.CredentialSlot{Protocol: "https", Host: "evil.example.com", Port: 443, Header: "Authorization", Prefix: "Bearer "}, CredentialURI: uri})
		}},
		{"extra port 8443 on api.github.com", func(c *network.CredentialContribution) {
			c.Headers = append(c.Headers, network.ContributedHeader{Slot: network.CredentialSlot{Protocol: "https", Host: "api.github.com", Port: 8443, Header: "Authorization", Prefix: "Bearer "}, CredentialURI: uri})
		}},
		{"dropped slot", func(c *network.CredentialContribution) { c.Headers = c.Headers[1:] }},
		{"empty contribution", func(c *network.CredentialContribution) { c.Headers = nil }},
		{"header renamed", func(c *network.CredentialContribution) { c.Headers[0].Slot.Header = "X-Other" }},
		{"duplicate slot", func(c *network.CredentialContribution) { c.Headers = append(c.Headers, c.Headers[0]) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := mutate(t, tc.f)
			if !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected policy violation, got %v", err)
			}
			if h.egress.Count() != 0 {
				t.Fatal("EgressPolicy written from tampered contribution")
			}
		})
	}

	t.Run("default namespace URI rejected at publish", func(t *testing.T) {
		h := newSWHarness(t)
		err := h.reg.Publish(network.CredentialContribution{Ref: swRef, Generation: 5, Headers: []network.ContributedHeader{{
			Slot:          network.CredentialSlot{Protocol: "https", Host: "api.github.com", Port: 443, Header: "Authorization", Prefix: "Bearer "},
			CredentialURI: CredentialURIPrefix + "default/github-token/token",
		}}})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected policy violation, got %v", err)
		}
	})
}

// TestSingleWriter_ConcurrentReconcile runs both backends concurrently across
// generations; every successful network write must carry exactly the credential
// slots and never more hosts than the intent allows.
func TestSingleWriter_ConcurrentReconcile(t *testing.T) {
	h := newSWHarness(t)
	ctx := context.Background()
	ref := swRef
	allowed := map[string]bool{}
	for _, r := range swIntent(1).Network.Allow {
		allowed[r.Host] = true
	}
	for _, c := range swIntent(1).Credentials {
		for _, host := range c.Hosts {
			allowed[host] = true
		}
	}
	var wg sync.WaitGroup
	for gen := int64(1); gen <= 20; gen++ {
		wg.Add(2)
		go func(g int64) {
			defer wg.Done()
			_, _ = h.cred.BindCredentials(ctx, swIntent(g), backend.ApplyOptions{})
		}(gen)
		go func(g int64) { defer wg.Done(); _, _ = h.net.ApplyPolicy(ctx, swIntent(g), backend.ApplyOptions{}) }(gen)
	}
	wg.Wait()
	// Converge at the final generation.
	if _, err := h.cred.BindCredentials(ctx, swIntent(20), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.net.ApplyPolicy(ctx, swIntent(20), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if h.fc.EgressPolicyCount() != 0 {
		t.Fatal("credential backend wrote an EgressPolicy")
	}
	want := policySlotCount(swIntent(20))
	if got := len(storedSlots(t, h, ref)); got != want {
		t.Fatalf("stored %d credential slots, want %d", got, want)
	}
	for _, host := range storedHosts(t, h, ref) {
		if !allowed[host] && !strings.HasSuffix(host, ".svc.cluster.local") {
			t.Fatalf("egress widened to %q", host)
		}
	}
}

func policySlotCount(d *intent.OpenClawIntent) int {
	n := 0
	for _, c := range d.Credentials {
		if c.Expose == intent.CredentialExposeMediated {
			n += len(c.Hosts)
		}
	}
	return n
}

var swRef = backend.WorkloadRef{Namespace: "tenant-a", Name: "agent"}
