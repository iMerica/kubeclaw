package credential

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// TestW3P07ReservedBrokerTokenEnvRejected: credential intents cannot claim the reserved
// broker token name in any case, as env or as credential name.
func TestW3P07ReservedBrokerTokenEnvRejected(t *testing.T) {
	ctx := context.Background()
	for _, env := range []string{
		"KUBECLAW_BROWSER_BROKER_TOKEN",
		"kubeclaw_browser_broker_token",
		"Kubeclaw_Browser_Broker_Token",
		"KUBECLAW_BROWSER_BROKER_TOKEn",
	} {
		t.Run("env="+env, func(t *testing.T) {
			runner := newFakeSecretRunner()
			b := New(Config{Runner: runner, Resolver: NewMemoryResolver().
				Seed("anthropic-api-key", "api-key", "anth-secret-val").Seed("github-token", "token", "gh-secret-val")})
			desired := buildTestIntent("reserved")
			desired.Credentials[1].Env = env
			if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("BindCredentials(env=%q) = %v, want ErrValidation", env, err)
			}
			if err := b.ValidateSources(ctx, desired); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("ValidateSources(env=%q) = %v, want ErrValidation", env, err)
			}
			for _, c := range runner.calls {
				if len(c.Args) > 1 && c.Args[1] == "set-custom" {
					t.Fatalf("set-custom ran for reserved env: %v", c.Args)
				}
			}
		})
	}
	t.Run("name=reserved", func(t *testing.T) {
		desired := buildTestIntent("reserved")
		desired.Credentials[1].Name = "kubeclaw_browser_broker_token"
		if _, err := validateWorkloadIntent(desired); !errors.Is(err, intent.ErrValidation) {
			t.Fatalf("reserved credential name accepted: %v", err)
		}
	})
}

// TestW3P07PruneKeepsOnlyExactReservedBrokerToken: prune keeps the tools-owned broker token
// (exact env) and removes every other unknown secret, including near-miss env names.
func TestW3P07PruneKeepsOnlyExactReservedBrokerToken(t *testing.T) {
	ctx := context.Background()
	const sb = "kubeclaw-dev-prune-app"
	runner := newFakeSecretRunner()
	runner.secrets[sb] = map[string]storedCustomSecret{
		"kc-ph-broker01": {Sandbox: sb, Placeholder: "kc-ph-broker01", Env: ReservedBrokerTokenEnv, Value: "b"},
		"kc-ph-lower001": {Sandbox: sb, Placeholder: "kc-ph-lower001", Env: "kubeclaw_browser_broker_token", Value: "x"},
		"kc-ph-suffix01": {Sandbox: sb, Placeholder: "kc-ph-suffix01", Env: ReservedBrokerTokenEnv + "_2", Value: "x"},
		"kc-ph-space001": {Sandbox: sb, Placeholder: "kc-ph-space001", Env: " " + ReservedBrokerTokenEnv, Value: "x"},
		"kc-ph-other001": {Sandbox: sb, Placeholder: "kc-ph-other001", Env: "OTHER", Value: "x"},
		"kc-ph-noenv001": {Sandbox: sb, Placeholder: "kc-ph-noenv001", Value: "x"},
	}
	b := New(Config{Runner: runner, Resolver: NewMemoryResolver().
		Seed("anthropic-api-key", "api-key", "anth-secret-val").Seed("github-token", "token", "gh-secret-val")})
	desired := buildTestIntent("prune-app")
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("BindCredentials: %v", err)
	}
	got := runner.secrets[sb]
	if _, ok := got["kc-ph-broker01"]; !ok {
		t.Fatalf("reserved broker token was pruned: %+v", runner.calls)
	}
	for _, ph := range []string{"kc-ph-lower001", "kc-ph-suffix01", "kc-ph-space001", "kc-ph-other001", "kc-ph-noenv001"} {
		if _, ok := got[ph]; ok {
			t.Fatalf("unknown secret %s survived prune: %+v", ph, runner.calls)
		}
	}
	if len(got) != 2 { // broker + GITHUB_TOKEN
		t.Fatalf("want 2 secrets, got %+v", got)
	}

	// Table-text fallback: the reserved env must appear as an exact token.
	if phs, err := parseSandboxPlaceholders([]byte(
		sb+" KUBECLAW_BROWSER_BROKER_TOKEN kc-ph-keep0001\n"+
			sb+" kubeclaw_browser_broker_token kc-ph-drop0001\n"+
			sb+" KUBECLAW_BROWSER_BROKER_TOKEN_X kc-ph-drop0002\n"), sb); err != nil ||
		strings.Join(phs, ",") != "kc-ph-drop0001,kc-ph-drop0002" {
		t.Fatalf("table parse = %v, %v", phs, err)
	}
}

// TestW3P07CredentialStatusAccessor: read-only last-bind accessor, no commands, cleared on unbind.
func TestW3P07CredentialStatusAccessor(t *testing.T) {
	ctx := context.Background()
	runner := newFakeSecretRunner()
	b := New(Config{Runner: runner, Resolver: NewMemoryResolver().
		Seed("anthropic-api-key", "api-key", "anth-secret-val").Seed("github-token", "token", "canary-xyz")})
	desired := buildTestIntent("status-app")
	ref := backend.WorkloadRefFromIntent(desired)
	if _, err := b.CredentialStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("before bind: %v", err)
	}
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.CredentialStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("dry-run must not record: %v", err)
	}
	want, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := len(runner.calls)
	got, err := b.CredentialStatus(ctx, ref)
	if err != nil || got.BoundCount != want.BoundCount || got.Message != want.Message || got.ObservedGeneration != 4 {
		t.Fatalf("status = %+v, %v; want %+v", got, err, want)
	}
	if len(runner.calls) != n {
		t.Fatal("CredentialStatus ran commands")
	}
	if strings.Contains(got.Message, "canary-xyz") {
		t.Fatal("secret in status")
	}
	if err := b.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.CredentialStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("after unbind: %v", err)
	}
}
