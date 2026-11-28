package credential

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func baseNetwork() v1alpha1.NetworkSpec {
	p443 := int32(443)
	p80 := int32(80)
	p8443 := int32(8443)
	return v1alpha1.NetworkSpec{
		Default: "deny",
		Allow: []v1alpha1.NetworkAllowRule{
			{Host: "api.github.com", Port: &p443, Protocol: "https"},
			{Host: "*.slack.com", Port: &p443}, // empty protocol defaults to https
			{Host: "internal.example.org", Port: &p80, Protocol: "http"},
			{Host: "ws.example.com", Port: &p8443, Protocol: "tls"},
		},
	}
}

func TestValidateCredentials_Empty(t *testing.T) {
	got, err := ValidateCredentials(nil, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty slice, got %d", len(got))
	}
	if HasUnsafeEnv(got) {
		t.Fatal("expected HasUnsafeEnv=false for empty credentials")
	}
}

func TestValidateCredentials_MediatedSuccessAndNormalization(t *testing.T) {
	creds := map[string]v1alpha1.CredentialSpec{
		"slack": {
			Source: v1alpha1.CredentialSource{
				SecretRef: &v1alpha1.SecretKeyRef{Name: "slack-secret", Key: "bot_token"},
				Provider:  "vault",
			},
			// Expose omitted -> defaults to mediated
			Env:   "SLACK_BOT_TOKEN",
			Hosts: []string{"hooks.slack.com", "*.slack.com", "hooks.slack.com"},
			Inject: &v1alpha1.CredentialInjection{
				// Location omitted -> defaults to header
				Header: "Authorization",
				Prefix: "Bearer ",
			},
		},
		"github": {
			Source: v1alpha1.CredentialSource{
				SecretRef: &v1alpha1.SecretKeyRef{Name: "github-cred", Key: "token"},
				// Provider omitted -> defaults to default
			},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "GITHUB_TOKEN",
			Hosts:  []string{"internal.example.org", "api.github.com"},
			Inject: &v1alpha1.CredentialInjection{
				Location: "header",
				Header:   "X-Api-Key",
			},
		},
	}

	got, err := ValidateCredentials(creds, baseNetwork(), v1alpha1.IsolationLevelStrict)
	if err != nil {
		t.Fatalf("expected valid mediated credentials, got error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 credentials, got %d", len(got))
	}
	if HasUnsafeEnv(got) {
		t.Fatal("expected HasUnsafeEnv=false")
	}

	// Deterministic alphabetical order: github, slack.
	if got[0].Name != "github" || got[1].Name != "slack" {
		t.Fatalf("unexpected ordering: %s, %s", got[0].Name, got[1].Name)
	}

	gh := got[0]
	if gh.Provider != "default" {
		t.Errorf("github provider = %q, want default", gh.Provider)
	}
	if gh.Expose != v1alpha1.CredentialExposeMediated {
		t.Errorf("github expose = %q, want mediated", gh.Expose)
	}
	if gh.IncompatibleWithMemorySnapshot {
		t.Error("mediated credential must not be marked IncompatibleWithMemorySnapshot")
	}
	if len(gh.Hosts) != 2 || gh.Hosts[0] != "api.github.com" || gh.Hosts[1] != "internal.example.org" {
		t.Errorf("unexpected github hosts: %v", gh.Hosts)
	}
	if gh.Inject == nil || gh.Inject.Location != "header" || gh.Inject.Header != "X-Api-Key" || gh.Inject.Prefix != "" {
		t.Errorf("unexpected github inject: %+v", gh.Inject)
	}

	sl := got[1]
	if sl.Provider != "vault" {
		t.Errorf("slack provider = %q, want vault", sl.Provider)
	}
	if sl.Expose != v1alpha1.CredentialExposeMediated {
		t.Errorf("slack expose = %q, want mediated", sl.Expose)
	}
	if len(sl.Hosts) != 2 || sl.Hosts[0] != "*.slack.com" || sl.Hosts[1] != "hooks.slack.com" {
		t.Errorf("expected deduplicated sorted slack hosts, got %v", sl.Hosts)
	}
	if sl.Inject == nil || sl.Inject.Location != "header" || sl.Inject.Header != "Authorization" || sl.Inject.Prefix != "Bearer " {
		t.Errorf("unexpected slack inject: %+v", sl.Inject)
	}
}

func TestValidateCredentials_GatewaySuccessAndProviders(t *testing.T) {
	providers := []string{"", "default", "env", "vault", "aws", "gcp", "1password"}
	for _, p := range providers {
		creds := map[string]v1alpha1.CredentialSpec{
			"anthropic": {
				Source: v1alpha1.CredentialSource{
					SecretRef: &v1alpha1.SecretKeyRef{Name: "anthropic-key", Key: "api-key"},
					Provider:  p,
				},
				Expose: v1alpha1.CredentialExposeGateway,
			},
		}
		got, err := ValidateCredentials(creds, v1alpha1.NetworkSpec{Default: "deny"}, v1alpha1.IsolationLevelStrict)
		if err != nil {
			t.Fatalf("provider %q: unexpected error: %v", p, err)
		}
		if len(got) != 1 {
			t.Fatalf("provider %q: expected 1 credential, got %d", p, len(got))
		}
		wantProvider := p
		if wantProvider == "" {
			wantProvider = "default"
		}
		if got[0].Provider != wantProvider {
			t.Errorf("provider %q: got %q", p, got[0].Provider)
		}
		if got[0].IncompatibleWithMemorySnapshot {
			t.Errorf("provider %q: gateway credential must not be IncompatibleWithMemorySnapshot", p)
		}
	}
}

func TestValidateCredentials_GatewayRejectsSandboxFields(t *testing.T) {
	cases := []struct {
		name string
		spec v1alpha1.CredentialSpec
	}{
		{
			name: "env set",
			spec: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeGateway,
				Env:    "ANTHROPIC_API_KEY",
			},
		},
		{
			name: "hosts set",
			spec: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeGateway,
				Hosts:  []string{"api.github.com"},
			},
		},
		{
			name: "inject set",
			spec: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeGateway,
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
		},
		{
			name: "unsafeAllowEnv set",
			spec: v1alpha1.CredentialSpec{
				Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose:         v1alpha1.CredentialExposeGateway,
				UnsafeAllowEnv: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"llm": tc.spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
}

func TestValidateCredentials_UnsafeEnvPolicyC03(t *testing.T) {
	baseEnvCred := v1alpha1.CredentialSpec{
		Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "legacy-secret", Key: "token"}},
		Expose: v1alpha1.CredentialExposeEnv,
		Env:    "LEGACY_API_TOKEN",
	}

	t.Run("fails closed without UnsafeAllowEnv", func(t *testing.T) {
		_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"legacy": baseEnvCred}, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation, got %v", err)
		}
	})

	t.Run("fails closed under strict isolation even with UnsafeAllowEnv", func(t *testing.T) {
		spec := baseEnvCred
		spec.UnsafeAllowEnv = true
		_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"legacy": spec}, baseNetwork(), v1alpha1.IsolationLevelStrict)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation under strict isolation, got %v", err)
		}
	})

	t.Run("succeeds with UnsafeAllowEnv under sandboxed isolation and marks snapshot incompatible", func(t *testing.T) {
		spec := baseEnvCred
		spec.UnsafeAllowEnv = true
		got, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"legacy": spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("expected 1 credential, got %d", len(got))
		}
		if !got[0].UnsafeAllowEnv {
			t.Error("expected UnsafeAllowEnv=true")
		}
		if !got[0].IncompatibleWithMemorySnapshot {
			t.Error("expected IncompatibleWithMemorySnapshot=true for expose: env")
		}
		if !HasUnsafeEnv(got) {
			t.Error("expected HasUnsafeEnv=true")
		}
	})

	t.Run("rejects hosts or inject on expose env", func(t *testing.T) {
		withHosts := baseEnvCred
		withHosts.UnsafeAllowEnv = true
		withHosts.Hosts = []string{"api.github.com"}
		if _, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"legacy": withHosts}, baseNetwork(), v1alpha1.IsolationLevelSandboxed); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for env with hosts, got %v", err)
		}

		withInject := baseEnvCred
		withInject.UnsafeAllowEnv = true
		withInject.Inject = &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"}
		if _, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"legacy": withInject}, baseNetwork(), v1alpha1.IsolationLevelSandboxed); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for env with inject, got %v", err)
		}
	})

	t.Run("rejects UnsafeAllowEnv on mediated", func(t *testing.T) {
		spec := v1alpha1.CredentialSpec{
			Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
			Expose:         v1alpha1.CredentialExposeMediated,
			Env:            "GITHUB_TOKEN",
			Hosts:          []string{"api.github.com"},
			Inject:         &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			UnsafeAllowEnv: true,
		}
		if _, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"gh": spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation, got %v", err)
		}
	})
}

func TestValidateCredentials_CapabilityRejectionsADR009(t *testing.T) {
	cases := []struct {
		name       string
		cred       v1alpha1.CredentialSpec
		network    v1alpha1.NetworkSpec
		wantSubstr string
	}{
		{
			name: "query injection rejected with ErrCapability",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "API_KEY",
				Hosts:  []string{"api.github.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "query", Header: "api_key"},
			},
			network:    baseNetwork(),
			wantSubstr: `only location "header"`,
		},
		{
			name: "body injection rejected with ErrCapability",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "API_KEY",
				Hosts:  []string{"api.github.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "body", Header: "token"},
			},
			network:    baseNetwork(),
			wantSubstr: `only location "header"`,
		},
		{
			name: "unallowed host rejected with ErrCapability",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "API_KEY",
				Hosts:  []string{"unlisted.example.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network:    baseNetwork(),
			wantSubstr: "refusing implicit egress widening",
		},
		{
			name: "tls-only host rejected with ErrCapability",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "WS_TOKEN",
				Hosts:  []string{"ws.example.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network:    baseNetwork(),
			wantSubstr: `protocol "tls"`,
		},
		{
			name: "wildcard allow does not cover apex host",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "SLACK_TOKEN",
				Hosts:  []string{"slack.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network:    baseNetwork(),
			wantSubstr: "not covered",
		},
		{
			name: "wildcard allow does not cover nested subdomain",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "SLACK_TOKEN",
				Hosts:  []string{"a.b.slack.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network:    baseNetwork(),
			wantSubstr: "not covered",
		},
		{
			name: "exact allow does not cover wildcard credential host",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "GITHUB_TOKEN",
				Hosts:  []string{"*.github.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network:    baseNetwork(),
			wantSubstr: "not covered",
		},
		{
			name: "bare star allow rule never covers credential host",
			cred: v1alpha1.CredentialSpec{
				Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
				Expose: v1alpha1.CredentialExposeMediated,
				Env:    "ANY_TOKEN",
				Hosts:  []string{"evil.example.com"},
				Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
			},
			network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow:   []v1alpha1.NetworkAllowRule{{Host: "*", Protocol: "https"}},
			},
			wantSubstr: "not covered",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateCredentials(
				map[string]v1alpha1.CredentialSpec{"cred": tc.cred},
				tc.network,
				v1alpha1.IsolationLevelSandboxed,
			)
			if !errors.Is(err, ErrCapability) {
				t.Fatalf("expected ErrCapability, got %v", err)
			}
			var capErr *CapabilityError
			if !errors.As(err, &capErr) {
				t.Fatalf("expected *CapabilityError, got %T", err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestValidateCredentials_RFC7230HeadersAndPrefixesC01(t *testing.T) {
	validHeaders := []string{
		"Authorization",
		"X-Api-Key",
		"X-Custom_Header!#$%&'*+-.^_`|~09",
	}
	for _, h := range validHeaders {
		spec := v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "MY_TOKEN",
			Hosts:  []string{"api.github.com"},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: h, Prefix: "Bearer "},
		}
		if _, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"c": spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed); err != nil {
			t.Errorf("valid header %q rejected: %v", h, err)
		}
	}

	invalidHeaders := []string{
		"",
		"Authorization:",
		"X Api Key",
		"X-Header\r\nInjected: yes",
		"X-Header\nEvil",
		"X-Header\x00",
		"Header(1)",
		"Header/Path",
		"Header@Host",
		"Header;Semi",
		"Hëader",
	}
	for _, h := range invalidHeaders {
		spec := v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "MY_TOKEN",
			Hosts:  []string{"api.github.com"},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: h},
		}
		_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"c": spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
		if !errors.Is(err, ErrValidation) {
			t.Errorf("invalid header %q: expected ErrValidation, got %v", h, err)
		}
	}

	invalidPrefixes := []string{
		"Bearer \r\nX-Evil: 1",
		"Bearer\n",
		"Bearer\r",
		"Bearer\x00",
		"Bearer\t",
		"Bearer\x7f",
		"Bearer é",
	}
	for _, p := range invalidPrefixes {
		spec := v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "s", Key: "k"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "MY_TOKEN",
			Hosts:  []string{"api.github.com"},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: p},
		}
		_, err := ValidateCredentials(map[string]v1alpha1.CredentialSpec{"c": spec}, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
		if !errors.Is(err, ErrValidation) {
			t.Errorf("invalid prefix %q: expected ErrValidation, got %v", p, err)
		}
	}
}

func TestValidateCredentials_IdentifierAndSchemaValidationC01(t *testing.T) {
	validMediated := func() v1alpha1.CredentialSpec {
		return v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "gh-secret", Key: "token"}},
			Expose: v1alpha1.CredentialExposeMediated,
			Env:    "GITHUB_TOKEN",
			Hosts:  []string{"api.github.com"},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
		}
	}

	cases := []struct {
		name  string
		creds map[string]v1alpha1.CredentialSpec
	}{
		{
			name:  "invalid credential name uppercase",
			creds: map[string]v1alpha1.CredentialSpec{"GitHub": validMediated()},
		},
		{
			name:  "invalid credential name shell metachar",
			creds: map[string]v1alpha1.CredentialSpec{"gh;rm": validMediated()},
		},
		{
			name:  "invalid credential name leading hyphen",
			creds: map[string]v1alpha1.CredentialSpec{"-gh": validMediated()},
		},
		{
			name: "missing secretRef",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Source.SecretRef = nil
					return c
				}(),
			},
		},
		{
			name: "invalid secret name with slash",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Source.SecretRef.Name = "ns/secret"
					return c
				}(),
			},
		},
		{
			name: "invalid secret name with path traversal",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Source.SecretRef.Name = "a..b"
					return c
				}(),
			},
		},
		{
			name: "invalid secret key with whitespace",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Source.SecretRef.Key = "my key"
					return c
				}(),
			},
		},
		{
			name: "invalid provider",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Source.Provider = "unknown-store"
					return c
				}(),
			},
		},
		{
			name: "invalid expose mode",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Expose = "plaintext"
					return c
				}(),
			},
		},
		{
			name: "invalid env lowercase",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Env = "github_token"
					return c
				}(),
			},
		},
		{
			name: "invalid env leading digit",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Env = "1TOKEN"
					return c
				}(),
			},
		},
		{
			name: "duplicate env var across credentials",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh1": validMediated(),
				"gh2": validMediated(),
			},
		},
		{
			name: "missing inject on mediated",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Inject = nil
					return c
				}(),
			},
		},
		{
			name: "missing hosts on mediated",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = nil
					return c
				}(),
			},
		},
		{
			name: "bare star credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"*"}
					return c
				}(),
			},
		},
		{
			name: "double wildcard credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"**.github.com"}
					return c
				}(),
			},
		},
		{
			name: "TLD-only wildcard credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"*.com"}
					return c
				}(),
			},
		},
		{
			name: "IP literal credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"1.1.1.1"}
					return c
				}(),
			},
		},
		{
			name: "embedded port in credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"api.github.com:443"}
					return c
				}(),
			},
		},
		{
			name: "uppercase credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"Api.GitHub.com"}
					return c
				}(),
			},
		},
		{
			name: "trailing dot credential host",
			creds: map[string]v1alpha1.CredentialSpec{
				"gh": func() v1alpha1.CredentialSpec {
					c := validMediated()
					c.Hosts = []string{"api.github.com."}
					return c
				}(),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateCredentials(tc.creds, baseNetwork(), v1alpha1.IsolationLevelSandboxed)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
			var valErr *ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *ValidationError, got %T", err)
			}
		})
	}
}

func TestCredentialTypesNoBackendTerms(t *testing.T) {
	path := filepath.Join("..", "..", "..", "api", "v1alpha1", "credential_types.go")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	lower := strings.ToLower(string(data))
	forbidden := []string{
		"k8s-credential-provider",
		"ate-secret",
		"replaceheaders",
		"sbx",
		"set-custom",
		"workerpool",
		"actortemplate",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"agentgateway",
		"kagent",
		"durabledir",
		"gvisor",
		"runsc",
		"litellm",
		"blocky",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("api/v1alpha1/credential_types.go leaks forbidden backend term %q", term)
		}
	}
}
