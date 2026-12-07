package configfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/model"
	policyschema "github.com/iMerica/kubeclaw/internal/policy/schema"
)

func examplesDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "examples")
}

func TestCanonicalExamplesLoadRoundTripAndSingleLineDiff(t *testing.T) {
	localPath := filepath.Join(examplesDir(t), "kubeclaw.local.yaml")
	prodPath := filepath.Join(examplesDir(t), "kubeclaw.production.yaml")

	localRaw, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("read %s: %v", localPath, err)
	}
	prodRaw, err := os.ReadFile(prodPath)
	if err != nil {
		t.Fatalf("read %s: %v", prodPath, err)
	}

	// Verify zero backend terms in both example files.
	forbidden := []string{
		"actor",
		"workerpool",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"agentgateway",
		"kagent",
		"sbx",
		"durabledir",
		"gvisor",
		"runsc",
	}
	for name, content := range map[string]string{
		"kubeclaw.local.yaml":      string(localRaw),
		"kubeclaw.production.yaml": string(prodRaw),
	} {
		lower := strings.ToLower(content)
		for _, term := range forbidden {
			if strings.Contains(lower, term) {
				t.Errorf("%s leaks forbidden backend term %q", name, term)
			}
		}
	}

	// Verify local and production files differ ONLY in spec.runtime.target (1-line diff).
	localLines := strings.Split(strings.TrimSuffix(string(localRaw), "\n"), "\n")
	prodLines := strings.Split(strings.TrimSuffix(string(prodRaw), "\n"), "\n")
	if len(localLines) != len(prodLines) {
		t.Fatalf("line count mismatch: local=%d prod=%d", len(localLines), len(prodLines))
	}
	var diffLines []int
	for i := range localLines {
		if localLines[i] != prodLines[i] {
			diffLines = append(diffLines, i)
		}
	}
	if len(diffLines) != 1 {
		t.Fatalf("expected exactly 1 differing line between local and production examples, got %d (%v)", len(diffLines), diffLines)
	}
	idx := diffLines[0]
	if strings.TrimSpace(localLines[idx]) != "target: local" || strings.TrimSpace(prodLines[idx]) != "target: kubernetes" {
		t.Fatalf("unexpected differing line %d: local=%q prod=%q", idx+1, localLines[idx], prodLines[idx])
	}

	// Load and validate both files.
	localOC, err := LoadFile(localPath)
	if err != nil {
		t.Fatalf("LoadFile(%s) failed: %v", localPath, err)
	}
	if localOC.Spec.Runtime.Target != v1alpha1.RuntimeTargetLocal {
		t.Fatalf("expected target local, got %q", localOC.Spec.Runtime.Target)
	}

	prodOC, err := LoadFile(prodPath)
	if err != nil {
		t.Fatalf("LoadFile(%s) failed: %v", prodPath, err)
	}
	if prodOC.Spec.Runtime.Target != v1alpha1.RuntimeTargetKubernetes {
		t.Fatalf("expected target kubernetes, got %q", prodOC.Spec.Runtime.Target)
	}

	// Canonical round-trip: Encode output matches disk bytes and decodes to identical struct.
	localEncoded, err := Encode(localOC)
	if err != nil {
		t.Fatalf("Encode(localOC) failed: %v", err)
	}
	if !bytes.Equal(localEncoded, localRaw) {
		t.Fatalf("local Encode mismatch:\ngot:\n%s\nwant:\n%s", localEncoded, localRaw)
	}
	localRoundTrip, err := LoadBytes(localEncoded)
	if err != nil {
		t.Fatalf("LoadBytes(localEncoded) failed: %v", err)
	}
	if !reflect.DeepEqual(localOC, localRoundTrip) {
		t.Fatalf("local struct round-trip mismatch:\ngot:  %+v\nwant: %+v", localRoundTrip, localOC)
	}

	prodEncoded, err := Encode(prodOC)
	if err != nil {
		t.Fatalf("Encode(prodOC) failed: %v", err)
	}
	if !bytes.Equal(prodEncoded, prodRaw) {
		t.Fatalf("production Encode mismatch:\ngot:\n%s\nwant:\n%s", prodEncoded, prodRaw)
	}
	prodRoundTrip, err := LoadBytes(prodEncoded)
	if err != nil {
		t.Fatalf("LoadBytes(prodEncoded) failed: %v", err)
	}
	if !reflect.DeepEqual(prodOC, prodRoundTrip) {
		t.Fatalf("production struct round-trip mismatch:\ngot:  %+v\nwant: %+v", prodRoundTrip, prodOC)
	}
}

func TestWithTargetPromotionWithoutPolicyRewrite(t *testing.T) {
	localPath := filepath.Join(examplesDir(t), "kubeclaw.local.yaml")
	prodPath := filepath.Join(examplesDir(t), "kubeclaw.production.yaml")

	localOC, err := LoadFile(localPath)
	if err != nil {
		t.Fatalf("LoadFile(%s): %v", localPath, err)
	}
	prodRaw, err := os.ReadFile(prodPath)
	if err != nil {
		t.Fatalf("read %s: %v", prodPath, err)
	}

	promoted, err := WithTarget(localOC, v1alpha1.RuntimeTargetKubernetes)
	if err != nil {
		t.Fatalf("WithTarget(local -> kubernetes) failed: %v", err)
	}
	if localOC.Spec.Runtime.Target != v1alpha1.RuntimeTargetLocal {
		t.Fatalf("WithTarget mutated original object target to %q", localOC.Spec.Runtime.Target)
	}
	if promoted.Spec.Runtime.Target != v1alpha1.RuntimeTargetKubernetes {
		t.Fatalf("expected promoted target kubernetes, got %q", promoted.Spec.Runtime.Target)
	}

	promotedBytes, err := Encode(promoted)
	if err != nil {
		t.Fatalf("Encode(promoted): %v", err)
	}
	if !bytes.Equal(promotedBytes, prodRaw) {
		t.Fatalf("promoted config does not match %s:\ngot:\n%s\nwant:\n%s", prodPath, promotedBytes, prodRaw)
	}

	// Demote back to local and verify round-trip equivalence.
	demoted, err := WithTarget(promoted, v1alpha1.RuntimeTargetLocal)
	if err != nil {
		t.Fatalf("WithTarget(kubernetes -> local) failed: %v", err)
	}
	if !reflect.DeepEqual(demoted, localOC) {
		t.Fatalf("demoted config does not match original local config")
	}
}

func TestWithTargetExtensionsFailClosedOnKubernetes(t *testing.T) {
	localWithExtensions := `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: local-ext
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  isolation:
    level: sandboxed
  network:
    default: deny
    allow:
      - host: api.github.com
    extensions:
      deny:
        - host: gist.github.com
`
	oc, err := LoadBytes([]byte(localWithExtensions))
	if err != nil {
		t.Fatalf("expected local config with network extensions to load cleanly, got: %v", err)
	}

	if _, err := WithTarget(oc, v1alpha1.RuntimeTargetKubernetes); !errors.Is(err, policyschema.ErrCapability) {
		t.Fatalf("expected ErrCapability when promoting extensions from local to kubernetes, got: %v", err)
	}
	if oc.Spec.Runtime.Target != v1alpha1.RuntimeTargetLocal {
		t.Fatalf("original object mutated on failed WithTarget: %q", oc.Spec.Runtime.Target)
	}
}

func TestInvalidFixturesRejected(t *testing.T) {
	tests := []struct {
		name      string
		yaml      string
		wantErrIs error
		wantSub   string
	}{
		{
			name:    "empty input",
			yaml:    "   \n# just a comment\n",
			wantSub: "empty YAML configuration",
		},
		{
			name: "unknown legacy Helm top-level field replicaCount",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad
replicaCount: 1
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "replicaCount",
		},
		{
			name: "unknown nested spec field runtimeClassName",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad
spec:
  runtime:
    target: kubernetes
    runtimeClassName: gvisor
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "runtimeClassName",
		},
		{
			name: "unknown metadata field",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad
  bogusField: nope
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "bogusField",
		},
		{
			name: "wrong apiVersion",
			yaml: `
apiVersion: kubeclaw.ai/v1beta1
kind: OpenClaw
metadata:
  name: bad
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "invalid apiVersion",
		},
		{
			name: "wrong kind",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: Deployment
metadata:
  name: bad
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "invalid kind",
		},
		{
			name: "multi-document YAML ambiguity",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: first
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
---
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: second
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet
`,
			wantSub: "multiple YAML documents",
		},
		{
			name: "duplicate YAML keys",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: dup
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
    model: claude-opus
`,
			wantSub: "already defined",
		},
		{
			name: "network.default allow rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-net
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: allow
`,
			wantErrIs: policyschema.ErrValidation,
			wantSub:   "default-deny",
		},
		{
			name: "C-01 bare wildcard host rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-wildcard
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: deny
    allow:
      - host: "*"
`,
			wantErrIs: policyschema.ErrValidation,
			wantSub:   "C-01",
		},
		{
			name: "C-02 direct provider host allow rejected with gateway model",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-direct-model
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: deny
    allow:
      - host: api.anthropic.com
`,
			wantErrIs: model.ErrDirectEgressBypass,
			wantSub:   "api.anthropic.com",
		},
		{
			name: "C-03 expose env without explicit opt-in rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-env-no-optin
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  credentials:
    github:
      source:
        secretRef:
          name: github-token
          key: token
      expose: env
      env: GITHUB_TOKEN
`,
			wantErrIs: credential.ErrValidation,
			wantSub:   "unsafeAllowEnv",
		},
		{
			name: "C-03 expose env forbidden under strict isolation",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-env-strict
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet
  isolation:
    level: strict
  credentials:
    github:
      source:
        secretRef:
          name: github-token
          key: token
      expose: env
      env: GITHUB_TOKEN
      unsafeAllowEnv: true
`,
			wantErrIs: credential.ErrValidation,
			wantSub:   "strict",
		},
		{
			name: "mediated credential host uncovered by network allow rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cred-host
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: deny
    allow:
      - host: api.github.com
  credentials:
    slack:
      source:
        secretRef:
          name: slack-token
          key: token
      expose: mediated
      env: SLACK_TOKEN
      hosts:
        - slack.com
      inject:
        location: header
        header: Authorization
        prefix: "Bearer "
`,
			wantErrIs: credential.ErrCapability,
			wantSub:   "slack.com",
		},
		{
			name: "invalid persistence size rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-storage
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  persistence:
    enabled: true
    size: 0Gi
`,
			wantSub: "persistence.size",
		},
		{
			name: "incompatible scale idleSuspend with minReady >= 1 rejected",
			yaml: `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-scale
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet
  scale:
    minReady: 1
    maxSessions: 10
    idleSuspend: true
`,
			wantSub: "idleSuspend",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("expected errors.Is(err, %v), got: %v", tc.wantErrIs, err)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}
}

func TestHelpersEdgeCases(t *testing.T) {
	if _, err := LoadFile(""); err == nil {
		t.Fatal("expected error for empty LoadFile path")
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := Encode(nil); err == nil {
		t.Fatal("expected error for Encode(nil)")
	}
	if err := Validate(nil); err == nil {
		t.Fatal("expected error for Validate(nil)")
	}
	if _, err := WithTarget(nil, v1alpha1.RuntimeTargetLocal); err == nil {
		t.Fatal("expected error for WithTarget(nil, ...)")
	}

	localOC, err := LoadFile(filepath.Join(examplesDir(t), "kubeclaw.local.yaml"))
	if err != nil {
		t.Fatalf("load local example: %v", err)
	}
	if _, err := WithTarget(localOC, ""); err == nil {
		t.Fatal("expected error for WithTarget(oc, \"\")")
	}
	if _, err := WithTarget(localOC, v1alpha1.RuntimeTarget("ecs")); err == nil {
		t.Fatal("expected error for WithTarget(oc, \"ecs\")")
	}
}

func TestStatusFieldsRoundTrip(t *testing.T) {
	statusYAML := `
apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: personal
spec:
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: deny
    allow:
      - host: api.github.com
status:
  observedGeneration: 3
  phase: Degraded
  target: kubernetes
  durabilityTier: SyncCheckpoint
  endpoint: https://openclaw.example.com
  conditions:
    - type: Ready
      status: "False"
      observedGeneration: 3
      lastTransitionTime: 2026-11-22T02:00:00Z
      reason: UnsafeEnvCredentialsActive
      message: Direct env credential exposure is active
  diagnostics:
    lastCapabilityError: unsupported extension
    warnings:
      - Direct env credentials incompatible with memory snapshots
`
	oc, err := LoadBytes([]byte(statusYAML))
	if err != nil {
		t.Fatalf("LoadBytes with status fields failed: %v", err)
	}
	if oc.Status.ObservedGeneration != 3 ||
		oc.Status.Phase != v1alpha1.OpenClawPhaseDegraded ||
		oc.Status.Target != v1alpha1.RuntimeTargetKubernetes ||
		oc.Status.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint ||
		oc.Status.Endpoint != "https://openclaw.example.com" ||
		oc.Status.Diagnostics == nil ||
		oc.Status.Diagnostics.LastCapabilityError != "unsupported extension" ||
		len(oc.Status.Diagnostics.Warnings) != 1 ||
		len(oc.Status.Conditions) != 1 {
		t.Fatalf("unexpected decoded status: %+v", oc.Status)
	}

	encoded, err := Encode(oc)
	if err != nil {
		t.Fatalf("Encode with status fields failed: %v", err)
	}
	roundTripped, err := LoadBytes(encoded)
	if err != nil {
		t.Fatalf("LoadBytes(encoded) with status fields failed: %v", err)
	}
	if !reflect.DeepEqual(oc, roundTripped) {
		t.Fatalf("status round-trip mismatch:\ngot:  %+v\nwant: %+v", roundTripped.Status, oc.Status)
	}
}
