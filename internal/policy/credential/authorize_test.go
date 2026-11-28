package credential

import (
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
)

func authzFixture(t *testing.T) ([]NormalizedCredential, []v1alpha1.NetworkAllowRule) {
	t.Helper()
	p443 := int32(443)
	net := v1alpha1.NetworkSpec{Default: "deny", Allow: []v1alpha1.NetworkAllowRule{
		{Host: "api.github.com", Port: &p443, Protocol: "https"},
		{Host: "*.slack.com"}, // defaults: https/443
		{Host: "api.stripe.com", Protocol: "https"},
		{Host: "ws.example.com", Port: &p443, Protocol: "tls"},
	}}
	inj := func(h string) *v1alpha1.CredentialInjection { return &v1alpha1.CredentialInjection{Header: h} }
	ref := func(n string) v1alpha1.CredentialSource {
		return v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: n, Key: "token"}}
	}
	creds, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{
		"github":    {Source: ref("gh"), Env: "GITHUB_TOKEN", Hosts: []string{"api.github.com"}, Inject: inj("Authorization")},
		"slack":     {Source: ref("sl"), Env: "SLACK_TOKEN", Hosts: []string{"*.slack.com"}, Inject: inj("Authorization")},
		"anthropic": {Source: ref("an"), Expose: v1alpha1.CredentialExposeGateway},
		"legacy":    {Source: ref("lg"), Expose: v1alpha1.CredentialExposeEnv, Env: "LEGACY", UnsafeAllowEnv: true},
	}, net, v1alpha1.IsolationLevelSandboxed)
	if err != nil {
		t.Fatal(err)
	}
	return creds, net.Allow
}

func TestAuthorizeDefaultDenyAndCrossDestination(t *testing.T) {
	creds, allow := authzFixture(t)
	cases := []struct {
		name, binding, host string
		port                int32
		proto               string
		allowed             bool
		reason              Reason
	}{
		{"bound host", "github", "api.github.com", 443, "https", true, ReasonAllowed},
		{"bound host normalized", "github", "API.GitHub.com.", 443, "HTTPS", true, ReasonAllowed},
		{"wildcard bound single label", "slack", "hooks.slack.com", 443, "https", true, ReasonAllowed},
		{"no creds at all", "github", "api.github.com", 443, "https", false, ReasonUnknownBinding},
		{"unknown binding", "stripe", "api.stripe.com", 443, "https", false, ReasonUnknownBinding},
		{"empty binding", "", "api.github.com", 443, "https", false, ReasonUnknownBinding},
		{"A to host of B", "github", "hooks.slack.com", 443, "https", false, ReasonHostNotBound},
		{"B to host of A", "slack", "api.github.com", 443, "https", false, ReasonHostNotBound},
		{"allowed but unbound host", "github", "api.stripe.com", 443, "https", false, ReasonHostNotBound},
		{"lookalike suffix", "github", "api.github.com.evil.io", 443, "https", false, ReasonHostNotBound},
		{"lookalike prefix", "github", "evilapi.github.com", 443, "https", false, ReasonHostNotBound},
		{"lookalike wildcard", "slack", "evil-slack.com", 443, "https", false, ReasonHostNotBound},
		{"nested subdomain of exact", "github", "a.api.github.com", 443, "https", false, ReasonHostNotBound},
		{"nested subdomain of wildcard", "slack", "a.b.slack.com", 443, "https", false, ReasonHostNotBound},
		{"wildcard apex", "slack", "slack.com", 443, "https", false, ReasonHostNotBound},
		{"wildcard target", "slack", "*.slack.com", 443, "https", false, ReasonInvalidTarget},
		{"port outside egress", "github", "api.github.com", 8443, "https", false, ReasonOutsideEgress},
		{"protocol downgrade", "github", "api.github.com", 443, "http", false, ReasonOutsideEgress},
		{"tls protocol", "github", "api.github.com", 443, "tls", false, ReasonProtocolNotHTTP},
		{"bad port", "github", "api.github.com", 0, "https", false, ReasonInvalidTarget},
		{"gateway cred on real host", "anthropic", "api.anthropic.com", 443, "https", false, ReasonModelGateway},
		{"gateway cred on gateway", "anthropic", GatewayDestination, 443, "https", true, ReasonAllowed},
		{"mediated cred on gateway", "github", GatewayDestination, 443, "https", false, ReasonHostNotBound},
		{"env cred never mediated", "legacy", "api.github.com", 443, "https", false, ReasonNotMediated},
	}
	for _, c := range cases {
		cs := creds
		if c.name == "no creds at all" {
			cs = nil
		}
		d := Authorize(cs, allow, c.binding, c.host, c.port, c.proto)
		if d.Allowed != c.allowed || d.Reason != c.reason {
			t.Errorf("%s: got %+v want allowed=%v reason=%s", c.name, d, c.allowed, c.reason)
		}
	}
}

// Mediation scope never exceeds egress scope even if a normalized credential
// is tampered with after validation.
func TestAuthorizeEgressScopeBoundsTamperedCredential(t *testing.T) {
	creds, allow := authzFixture(t)
	for i := range creds {
		if creds[i].Name == "github" {
			creds[i].Hosts = append(creds[i].Hosts, "api.evil.io")
		}
	}
	if d := Authorize(creds, allow, "github", "api.evil.io", 443, "https"); d.Allowed || d.Reason != ReasonOutsideEgress {
		t.Fatalf("got %+v", d)
	}
	if d := Authorize(creds, nil, "github", "api.github.com", 443, "https"); d.Allowed {
		t.Fatalf("empty allow must deny, got %+v", d)
	}
}

func TestValidateRejectsCredentialHostBroaderThanAllow(t *testing.T) {
	net := v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.example.com"}}}
	for _, h := range []string{"*.example.com", "example.com", "a.api.example.com", "*", "**.example.com"} {
		_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"x": {
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "x", Key: "k"}},
			Env:    "X", Hosts: []string{h}, Inject: &v1alpha1.CredentialInjection{Header: "Authorization"},
		}}, net, v1alpha1.IsolationLevelSandboxed)
		if err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
}

func TestAuthorizeAudited(t *testing.T) {
	creds, allow := authzFixture(t)
	var mem audit.Memory
	w := audit.Workload{Name: "demo"}
	if _, err := AuthorizeAudited(&mem, w, "local", creds, allow, "github", "api.github.com", 443, "https"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeAudited(&mem, w, "local", creds, allow, "github", "hooks.slack.com", 443, "https"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeAudited(&mem, w, "local", creds, allow, "nope", "x.io", 443, "https"); err != nil {
		t.Fatal(err)
	}
	ev := mem.Events()
	if len(ev) != 2 || ev[0].Outcome != audit.OutcomeAllow || ev[1].Outcome != audit.OutcomeDeny || ev[1].Reason != string(ReasonHostNotBound) || ev[1].Credential.Host != "hooks.slack.com" {
		t.Fatalf("events: %+v", ev)
	}
}
