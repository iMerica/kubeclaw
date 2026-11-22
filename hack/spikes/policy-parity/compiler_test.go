package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadTestDocs(t *testing.T, name string) []PolicyDocument {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(".", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	docs, err := ParsePolicies(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return docs
}

func TestCompileCanonicalPolicyParity(t *testing.T) {
	docs := loadTestDocs(t, "policy.yaml")
	doc, err := SelectPolicy(docs, "")
	if err != nil {
		t.Fatalf("select policy: %v", err)
	}

	opts := CompileOptions{
		SandboxName: "kubeclaw-w0p11-parity",
		Atespace:    "w0-p11-parity",
		Namespace:   "w0-p11-parity",
	}

	res, err := Compile(doc, TargetPortable, opts)
	if err != nil {
		t.Fatalf("expected canonical policy to compile portably, got error: %v", err)
	}

	if len(res.SBX.NetworkCommands) != 4 {
		t.Fatalf("expected 4 sbx network commands, got %d: %v", len(res.SBX.NetworkCommands), res.SBX.NetworkCommands)
	}
	for _, cmd := range res.SBX.NetworkCommands {
		if !strings.Contains(cmd, ":443'") {
			t.Errorf("sbx command must include explicit :443 port, got: %s", cmd)
		}
	}
	if len(res.SBX.SecretCommands) != 1 {
		t.Fatalf("expected 1 sbx secret command, got %d", len(res.SBX.SecretCommands))
	}
	if !strings.Contains(res.SBX.SecretCommands[0], "--host 'httpbin.org'") ||
		!strings.Contains(res.SBX.SecretCommands[0], "--env 'KUBECLAW_HTTPBIN_TOKEN'") ||
		!strings.Contains(res.SBX.SecretCommands[0], "--value-stdin") {
		t.Errorf("unexpected sbx secret command: %s", res.SBX.SecretCommands[0])
	}

	if len(res.Substrate.EgressPolicy.Rules) != 4 {
		t.Fatalf("expected 4 substrate rules, got %d", len(res.Substrate.EgressPolicy.Rules))
	}
	var foundCred bool
	for _, rule := range res.Substrate.EgressPolicy.Rules {
		if rule.HTTPS == nil {
			t.Fatalf("expected https rule, got %+v", rule)
		}
		if len(rule.HTTPS.Hostnames) == 1 && rule.HTTPS.Hostnames[0] == "httpbin.org" {
			if rule.HTTPS.Effects == nil || len(rule.HTTPS.Effects.ReplaceHeaders) != 1 {
				t.Fatalf("expected replaceHeaders on httpbin.org, got %+v", rule.HTTPS.Effects)
			}
			rh := rule.HTTPS.Effects.ReplaceHeaders[0]
			if rh.CredentialURI != "ate-secret://k8s.io/default/w0-p11-parity/w0p11-api-cred/token" {
				t.Errorf("unexpected credentialUri: %s", rh.CredentialURI)
			}
			foundCred = true
		} else if rule.HTTPS.Effects != nil {
			t.Errorf("unexpected effects on non-credential host %v", rule.HTTPS.Hostnames)
		}
	}
	if !foundCred {
		t.Fatal("missing httpbin.org credential rule in substrate output")
	}
}

func TestUnsupportedPoliciesFailClosed(t *testing.T) {
	docs := loadTestDocs(t, "unsupported-policies.yaml")

	cases := []struct {
		name         string
		wantSBX      bool
		wantSub      bool
		wantPortable bool
		errSubstr    string
	}{
		{name: "neg-double-wildcard", wantSBX: true, wantSub: false, wantPortable: false, errSubstr: "multi-label wildcard"},
		{name: "neg-explicit-deny", wantSBX: true, wantSub: false, wantPortable: false, errSubstr: "allow-only"},
		{name: "neg-http-method-path", wantSBX: true, wantSub: false, wantPortable: false, errSubstr: "method, path, or query"},
		{name: "neg-ip-cidr", wantSBX: true, wantSub: false, wantPortable: false, errSubstr: "IP/CIDR"},
		{name: "neg-udp-protocol", wantSBX: false, wantSub: false, wantPortable: false, errSubstr: "UDP"},
		{name: "neg-websocket-mitm", wantSBX: true, wantSub: false, wantPortable: false, errSubstr: "WebSocket"},
		{name: "neg-query-credential", wantSBX: false, wantSub: false, wantPortable: false, errSubstr: "query"},
		{name: "neg-default-allow", wantSBX: false, wantSub: false, wantPortable: false, errSubstr: "default-deny"},
		{name: "neg-cred-unallowed-host", wantSBX: false, wantSub: false, wantPortable: false, errSubstr: "not permitted"},
	}

	opts := CompileOptions{
		SandboxName: "kubeclaw-w0p11-parity",
		Atespace:    "w0-p11-parity",
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := SelectPolicy(docs, tc.name)
			if err != nil {
				t.Fatalf("select %s: %v", tc.name, err)
			}

			_, sbxErr := Compile(doc, TargetSBX, opts)
			if (sbxErr == nil) != tc.wantSBX {
				t.Errorf("sbx compile ok=%v, want %v (err=%v)", sbxErr == nil, tc.wantSBX, sbxErr)
			}
			if !tc.wantSBX && !errors.Is(sbxErr, ErrCapability) {
				t.Errorf("sbx expected ErrCapability, got %v", sbxErr)
			}

			_, subErr := Compile(doc, TargetSubstrate, opts)
			if (subErr == nil) != tc.wantSub {
				t.Errorf("substrate compile ok=%v, want %v (err=%v)", subErr == nil, tc.wantSub, subErr)
			}
			if !tc.wantSub && !errors.Is(subErr, ErrCapability) {
				t.Errorf("substrate expected ErrCapability, got %v", subErr)
			}

			_, portErr := Compile(doc, TargetPortable, opts)
			if (portErr == nil) != tc.wantPortable {
				t.Errorf("portable compile ok=%v, want %v (err=%v)", portErr == nil, tc.wantPortable, portErr)
			}
			if !tc.wantPortable {
				if !errors.Is(portErr, ErrCapability) {
					t.Errorf("portable expected ErrCapability, got %v", portErr)
				}
				if !strings.Contains(portErr.Error(), tc.errSubstr) {
					t.Errorf("portable error %q missing substring %q", portErr.Error(), tc.errSubstr)
				}
			}
		})
	}
}

func TestStrictYAMLRejectsUnknownFields(t *testing.T) {
	raw := []byte(`
apiVersion: kubeclaw.ai/v1alpha1
kind: EgressPolicyIntent
metadata:
  name: unknown-field-test
spec:
  network:
    default: deny
    allow:
      - host: example.com
        tlsPassthrough: true
`)
	if _, err := ParsePolicies(raw); err == nil {
		t.Fatal("expected strict YAML parser to reject unknown backend field tlsPassthrough")
	}
}
