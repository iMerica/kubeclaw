package network

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

func readV054Fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test", "e2e", "local", "testdata", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

// B2: live sbx v0.54 global listing verifies default-deny and ignores filesystem allow-all.
func TestW3P07B2GlobalV054Fixture(t *testing.T) {
	ok, reason := evaluateDefaultDenyOutput(readV054Fixture(t, "policy_ls_global_v054.json"))
	if !ok {
		t.Fatalf("Locked Down v0.54 listing rejected: %s", reason)
	}
}

// B2: live sbx v0.54 per-sandbox listing parses sandbox_id/resource_type/resources[].
func TestW3P07B2SandboxV054Fixture(t *testing.T) {
	rules, err := parseSandboxNetworkRules(readV054Fixture(t, "policy_ls_sandbox_v054.json"), "kubeclaw-e2e-dry")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Key.Resource != "httpbin.org:443" || rules[0].Key.Decision != "allow" || rules[0].ID != "cf7db6d5-fb4a-4228-b0c3-f356864bc541" {
		t.Fatalf("rules = %+v", rules)
	}
	other, err := parseSandboxNetworkRules(readV054Fixture(t, "policy_ls_sandbox_v054.json"), "other-sb")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("another sandbox's rule leaked: %+v", other)
	}
}

func TestW3P07B2MultiResourceSandboxRule(t *testing.T) {
	js := `{"rules":[{"id":"r1","scope":"sandbox:sb","sandbox_id":"sb","resource_type":"network","decision":"allow","resources":["a.com:443","**"],"status":"active","editable":true}]}`
	rules, err := parseSandboxNetworkRules([]byte(js), "sb")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.Key.Resource)
	}
	if !slices.Equal(got, []string{"**", "a.com:443"}) {
		t.Fatalf("got %v (sandbox catch-all must be observed so it is pruned)", got)
	}
}

// B2 negatives: unknown shapes fail closed.
func TestW3P07B2UnknownShapesFailClosed(t *testing.T) {
	sandbox := map[string]string{
		"resources object":      `{"rules":[{"id":"r","sandbox_id":"sb","resource_type":"network","decision":"allow","resources":{"h":"x"}}]}`,
		"resources number":      `{"rules":[{"id":"r","sandbox_id":"sb","resource_type":"network","decision":"allow","resources":1}]}`,
		"unknown resource_type": `{"rules":[{"id":"r","sandbox_id":"sb","scope":"sandbox:sb","resource_type":"process","decision":"allow","resources":["x"]}]}`,
		"unknown decision":      `{"rules":[{"id":"r","sandbox_id":"sb","scope":"sandbox:sb","resource_type":"network","decision":"ask","resources":["a.com:443"]}]}`,
		"no resources":          `{"rules":[{"id":"r","sandbox_id":"sb","scope":"sandbox:sb","resource_type":"network","decision":"allow","resources":[]}]}`,
		"unknown wrapper":       `{"items":[{"id":"r"}]}`,
		"not json":              `ID NAME`,
	}
	for name, js := range sandbox {
		t.Run("sandbox/"+name, func(t *testing.T) {
			if _, err := parseSandboxNetworkRules([]byte(js), "sb"); err == nil {
				t.Fatalf("accepted %s", js)
			}
		})
	}
	global := map[string]string{
		"network allow-all name":      `{"rules":[{"id":"allow-all","name":"allow-all","scope":"global","resource_type":"network","decision":"allow","resources":["a.com:443"],"status":"active"},{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"active"}]}`,
		"global network catch-all":    `{"rules":[{"id":"x","name":"x","scope":"global","resource_type":"network","decision":"allow","resources":["a.com:443","**"],"status":"active"},{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"active"}]}`,
		"unknown type catch-all":      `{"rules":[{"id":"x","name":"x","scope":"global","resource_type":"mystery","decision":"allow","resources":["**"],"status":"active"},{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"active"}]}`,
		"default-deny inactive":       `{"rules":[{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["**"],"status":"disabled"}]}`,
		"default-deny filesystem":     `{"rules":[{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"filesystem:read","decision":"deny","resources":["**"],"status":"active"}]}`,
		"default-deny narrow":         `{"rules":[{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"deny","resources":["a.com:443"],"status":"active"}]}`,
		"default-deny decision allow": `{"rules":[{"id":"default-deny-all","name":"default-deny-all","scope":"global","resource_type":"network","decision":"allow","resources":["**"],"status":"active"}]}`,
		"resources object":            `{"rules":[{"id":"default-deny-all","name":"default-deny-all","resource_type":"network","decision":"deny","resources":{"a":1}}]}`,
	}
	for name, js := range global {
		t.Run("global/"+name, func(t *testing.T) {
			if ok, _ := evaluateDefaultDenyOutput([]byte(js)); ok {
				t.Fatalf("accepted %s", js)
			}
		})
	}
}

// B10: the internal broker rule is exactly localhost:<port>, never host.docker.internal, and alone.
func TestW3P07B10BrokerRuleIsLocalhost(t *testing.T) {
	runner := newHealthyPolicyRunner()
	b := New(Config{Runner: runner, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) {
		return "http://host.docker.internal:9443", nil
	}})
	if _, err := b.ApplyPolicy(context.Background(), brokerIntent(true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	got := appliedResources(runner)
	if !slices.Equal(got, []string{"api.github.com:443", "localhost:9443"}) {
		t.Fatalf("applied %v", got)
	}
	for _, r := range got {
		if strings.Contains(r, "host.docker.internal") || strings.Contains(r, "*") {
			t.Fatalf("broker rule not exact localhost: %v", got)
		}
	}
	// The endpoint itself must still be host.docker.internal; a localhost endpoint is rejected.
	for _, ep := range []string{"http://localhost:9443", "http://127.0.0.1:9443"} {
		if _, err := ParseBrowserBrokerEndpoint(ep); err == nil {
			t.Fatalf("endpoint %q accepted", ep)
		}
	}
}
