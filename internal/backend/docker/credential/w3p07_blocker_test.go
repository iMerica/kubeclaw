package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// liveShapeRunner mimics sbx v0.54: `secret ls --json` emits {"custom_secrets":[...]} with
// scope/targets, and set-custom rejects an env that already exists in scope unless
// --placeholder names the existing placeholder (in-place update, live-confirmed).
type liveShapeRunner struct {
	mu        sync.Mutex
	entries   []secretListEntry
	values    map[string]string
	calls     [][]string
	n         int
	swapOnSet bool
}

func (r *liveShapeRunner) Run(_ context.Context, spec CommandSpec) (CommandResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, slices.Clone(spec.Args))
	switch spec.Args[1] {
	case "ls":
		b, _ := json.Marshal(map[string]any{"secrets": []any{}, "custom_secrets": r.entries, "env_only_count": 0})
		return CommandResult{Stdout: b}, nil
	case "set-custom":
		sb, env, ph := flagValue(spec.Args, "--sandbox"), flagValue(spec.Args, "--env"), flagValue(spec.Args, "--placeholder")
		for i, e := range r.entries {
			if e.Scope == sb && e.Env == env {
				if ph != e.Placeholder {
					return CommandResult{Stderr: []byte(fmt.Sprintf("error: custom secret env %q already exists in scope %q", env, sb)), ExitCode: 1}, errors.New("exit status 1")
				}
				r.entries[i].Targets = allFlagValues(spec.Args, "--host")
				r.values[ph] = string(spec.Stdin)
				if r.swapOnSet {
					return CommandResult{Stdout: []byte("placeholder: kc-ph-swapped0001")}, nil
				}
				return CommandResult{}, nil
			}
		}
		r.n++
		newPh := fmt.Sprintf("kc-ph-live%06d", r.n)
		r.entries = append(r.entries, secretListEntry{Scope: sb, Env: env, Placeholder: newPh, Targets: allFlagValues(spec.Args, "--host")})
		r.values[newPh] = string(spec.Stdin)
		return CommandResult{Stdout: []byte("Custom secret configured (placeholder: " + newPh + ")")}, nil
	case "rm":
		ph := flagValue(spec.Args, "--placeholder")
		for i, e := range r.entries {
			if e.Placeholder == ph {
				r.entries = slices.Delete(r.entries, i, i+1)
				return CommandResult{}, nil
			}
		}
		return CommandResult{Stderr: []byte("secret not found"), ExitCode: 1}, errors.New("exit status 1")
	}
	return CommandResult{ExitCode: 1}, errors.New("unexpected")
}

func (r *liveShapeRunner) envs() []string {
	var out []string
	for _, e := range r.entries {
		out = append(out, e.Env)
	}
	slices.Sort(out)
	return out
}

func TestB6aParsesLiveCustomSecretsFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/secret_ls_v054.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseSandboxPlaceholders(raw, "kubeclaw-e2e-dry")
	if err != nil {
		t.Fatalf("parse live fixture: %v", err)
	}
	if !slices.Equal(got, []string{"kc-ph-AAAAAAAAAAAAAAAA"}) {
		t.Fatalf("got %v, want ECHO_TOKEN placeholder only (broker token preserved)", got)
	}
	if got, _ := parseSandboxPlaceholders(raw, "other-sandbox"); len(got) != 0 {
		t.Fatalf("other sandbox must see nothing: %v", got)
	}
}

func TestB6aUnknownShapesFailClosed(t *testing.T) {
	const sb = "kubeclaw-e2e-dry"
	for name, payload := range map[string]string{
		"unknown top-level key":      `{"customSecretz":[{"scope":"` + sb + `","env":"X","placeholder":"kc-ph-x1"}]}`,
		"empty object":               `{}`,
		"custom_secrets is object":   `{"custom_secrets":{"scope":"` + sb + `","placeholder":"kc-ph-x1"}}`,
		"placeholder wrong type":     `{"custom_secrets":[{"scope":"` + sb + `","placeholder":1}]}`,
		"array with bad entry":       `[{"scope":"` + sb + `","placeholder":["kc-ph-x1"]}]`,
		"invalid placeholder":        `{"custom_secrets":[{"scope":"` + sb + `","env":"X","placeholder":"kc-ph-x;rm -rf"}]}`,
		"broken NDJSON second line":  `{"scope":"` + sb + `","placeholder":"kc-ph-x1"}` + "\n" + `{"scope":`,
		"table-looking JSON garbage": `{"custom_secrets":[` + sb + ` kc-ph-x1]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseSandboxPlaceholders([]byte(payload), sb); err == nil {
				t.Fatalf("must fail closed, got %v", got)
			}
		})
	}
}

func newLiveBackend(r *liveShapeRunner) *Backend {
	return New(Config{Runner: r, Resolver: NewMemoryResolver().
		Seed("anthropic-api-key", "api-key", "anth-secret-val").Seed("github-token", "token", "gh-secret-val")})
}

func TestB6bRebindReusesPlaceholderAndKeepsBrokerToken(t *testing.T) {
	ctx := context.Background()
	const sb = "kubeclaw-dev-rebind"
	r := &liveShapeRunner{values: map[string]string{}, entries: []secretListEntry{
		{Scope: sb, Env: ReservedBrokerTokenEnv, Placeholder: "kc-ph-broker0001", Targets: []string{"host.docker.internal"}},
	}}
	b := newLiveBackend(r)
	desired := buildTestIntent("rebind")
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	first := b.Placeholders(backend.WorkloadRefFromIntent(desired))["GITHUB_TOKEN"]
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("re-bind must be idempotent: %v", err)
	}
	if second := b.Placeholders(backend.WorkloadRefFromIntent(desired))["GITHUB_TOKEN"]; second != first {
		t.Fatalf("placeholder changed on re-bind: %s -> %s", first, second)
	}
	last := r.calls[len(r.calls)-1]
	if last[1] != "set-custom" || flagValue(last, "--placeholder") != first {
		t.Fatalf("re-bind did not reuse placeholder: %v", last)
	}
	if !slices.Equal(r.envs(), []string{"GITHUB_TOKEN", ReservedBrokerTokenEnv}) {
		t.Fatalf("unexpected secrets after re-bind: %v", r.envs())
	}
	if err := b.UnbindCredentials(ctx, backend.WorkloadRefFromIntent(desired), backend.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.envs(), []string{ReservedBrokerTokenEnv}) {
		t.Fatalf("broker token must survive unbind: %v", r.envs())
	}
}

func TestB6bHostChangeRemovesStaleTargets(t *testing.T) {
	ctx := context.Background()
	r := &liveShapeRunner{values: map[string]string{}}
	b := newLiveBackend(r)
	desired := buildTestIntent("rehost")
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	old := b.Placeholders(backend.WorkloadRefFromIntent(desired))["GITHUB_TOKEN"]
	desired.Credentials[1].Hosts = []string{"api.github.com"}
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(r.entries) != 1 || r.entries[0].Placeholder == old || !slices.Equal(r.entries[0].Targets, []string{"api.github.com"}) {
		t.Fatalf("stale target survived host change: %+v", r.entries)
	}
}

func TestB6bInPlaceUpdateMustNotSwapPlaceholder(t *testing.T) {
	ctx := context.Background()
	r := &liveShapeRunner{values: map[string]string{}}
	b := newLiveBackend(r)
	desired := buildTestIntent("swap")
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	r.swapOnSet = true
	if _, err := b.BindCredentials(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("placeholder swap must fail closed, got %v", err)
	}
}

func TestB6bReservedBrokerEntryNeverReused(t *testing.T) {
	ctx := context.Background()
	const sb = "kubeclaw-dev-reuse"
	r := &liveShapeRunner{values: map[string]string{}, entries: []secretListEntry{
		{Scope: sb, Env: ReservedBrokerTokenEnv, Placeholder: "kc-ph-broker0001", Targets: []string{"api.github.com", "hooks.slack.com"}},
	}}
	b := newLiveBackend(r)
	if _, err := b.BindCredentials(ctx, buildTestIntent("reuse"), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.calls {
		if c[1] != "ls" && slices.Contains(c, "kc-ph-broker0001") {
			t.Fatalf("broker placeholder touched: %v", c)
		}
	}
	if r.values["kc-ph-broker0001"] != "" {
		t.Fatal("broker token value overwritten")
	}
}
