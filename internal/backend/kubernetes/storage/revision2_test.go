package storage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 2 negative tests for Board #74 (rev-w4-p04) findings.

func scanRaw(t *testing.T, opts ScanOptions, arts ...SnapshotArtifact) (SnapshotScanReport, error) {
	t.Helper()
	return NewSnapshotScanner(nil).ScanBundle(context.Background(), SnapshotBundle{SnapshotID: "rev2", Artifacts: arts}, opts)
}

func requireFinding(t *testing.T, report SnapshotScanReport, err error, rule string) SecretFinding {
	t.Helper()
	if !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for %s, got %v", rule, err)
	}
	for _, f := range report.Findings {
		if f.RuleName == rule {
			return f
		}
	}
	t.Fatalf("expected finding %s, got %+v", rule, report.Findings)
	return SecretFinding{}
}

func mustZstd(t *testing.T, plain []byte) []byte {
	t.Helper()
	out, err := CompressZstd(context.Background(), plain)
	if err != nil {
		t.Fatalf("CompressZstd: %v", err)
	}
	return out
}

// Finding 1: a placeholder match must not mask a later real secret.
func TestRev2Finding1PlaceholderDoesNotBlindRule(t *testing.T) {
	cases := []struct {
		name   string
		golden bool
		data   string
		rule   string
	}{
		{"bearer placeholder then real bearer", false,
			"Authorization: Bearer kc-ph-0oEGz8zu1qahYyS3\nAuthorization: Bearer realsecretvalue123456", "bearer-token"},
		{"gateway env placeholder then real", true,
			"OPENCLAW_GATEWAY_TOKEN=kc-ph-0000\nOPENCLAW_GATEWAY_TOKEN=ocgw-real-secret-9911", "shared-openclaw-gateway-token-env"},
		{"gateway json placeholder then real", true,
			`{"gatewayToken":"kc-ph-0000"} {"gatewayToken":"ocgw-real-secret-9911"}`, "shared-openclaw-gateway-token-json"},
		{"device key placeholder then real", true,
			`{"devicePrivateKey":"kc-ph-0000","x":1} {"devicePrivateKey":"ed25519-shared-seed-9911"}`, "shared-device-private-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: tc.golden}, SnapshotArtifact{Path: "pages.img", Data: []byte(tc.data)})
			requireFinding(t, report, err, tc.rule)
		})
	}
	t.Run("placeholder only stays clean", func(t *testing.T) {
		if _, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: true}, SnapshotArtifact{
			Path: "pages.img",
			Data: []byte("Authorization: Bearer kc-ph-0oEGz8zu1qahYyS3\nOPENCLAW_GATEWAY_TOKEN=kc-ph-0000"),
		}); err != nil {
			t.Fatalf("placeholder-only artifact must scan clean, got %v", err)
		}
	})
	t.Run("containsSecretValue sees later real bearer", func(t *testing.T) {
		if !containsSecretValue("Bearer kc-ph-0oEGz8zu1qahYyS3 Bearer realsecretvalue123456") {
			t.Fatal("containsSecretValue missed real bearer after placeholder")
		}
	})
}

// Finding 2: quoted tokens, encoded canaries, cross-chunk, raw zstd, size caps.
func TestRev2Finding2ScannerFalseNegatives(t *testing.T) {
	const rule = "shared-openclaw-gateway-token-env"
	t.Run("quoted gateway token", func(t *testing.T) {
		for _, payload := range []string{
			`OPENCLAW_GATEWAY_TOKEN="secret-gw-9911"`,
			`OPENCLAW_GATEWAY_TOKEN='secret-gw-9911'`,
			`OPENCLAW_GATEWAY_TOKEN=\"secret-gw-9911\"`,
			"OPENCLAW_GATEWAY_TOKEN=`secret-gw-9911`",
		} {
			report, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: true}, SnapshotArtifact{Path: "checkpoint.img", Data: []byte(payload)})
			requireFinding(t, report, err, rule)
		}
		if _, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: true}, SnapshotArtifact{
			Path: "checkpoint.img", Data: []byte(`OPENCLAW_GATEWAY_TOKEN="kc-ph-0000"`),
		}); err != nil {
			t.Fatalf("quoted placeholder must scan clean, got %v", err)
		}
	})

	const canary = "KUBECLAW_CANARY~~?>>SECRET_9911"
	t.Run("encoded canaries", func(t *testing.T) {
		raw := []byte(canary)
		variants := map[string]string{
			"base64":           base64.StdEncoding.EncodeToString(raw),
			"base64url":        base64.URLEncoding.EncodeToString(raw),
			"base64-offset1":   base64.StdEncoding.EncodeToString(append([]byte("x"), raw...)),
			"base64-offset2":   base64.StdEncoding.EncodeToString(append([]byte("xy"), raw...)),
			"base64url-offset": base64.RawURLEncoding.EncodeToString(append([]byte("xy"), raw...)),
			"hex":              hex.EncodeToString(raw),
			"HEX":              strings.ToUpper(hex.EncodeToString(raw)),
		}
		for name, enc := range variants {
			t.Run(name, func(t *testing.T) {
				data := []byte("prefix " + enc + " suffix")
				if bytes.Contains(data, raw) {
					t.Fatalf("test payload must not contain raw canary")
				}
				report, err := scanRaw(t, ScanOptions{Canaries: map[string]string{"ENC": canary}}, SnapshotArtifact{Path: "pages.img", Data: data})
				f := requireFinding(t, report, err, "canary:ENC")
				if f.Encoding == "raw" || f.Encoding == "" {
					t.Fatalf("expected encoded variant, got %q", f.Encoding)
				}
				if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), enc) {
					t.Fatal("error leaked canary material")
				}
			})
		}
	})

	t.Run("canary split across chunks", func(t *testing.T) {
		half := len(canary) / 2
		report, err := scanRaw(t, ScanOptions{Canaries: map[string]string{"SPLIT": canary}},
			SnapshotArtifact{Path: "pages.img.0", Data: []byte("aaaa" + canary[:half])},
			SnapshotArtifact{Path: "pages.img.1", Data: []byte(canary[half:] + "bbbb")},
		)
		f := requireFinding(t, report, err, "canary:SPLIT")
		if f.ArtifactPath != "pages.img (chunks)" {
			t.Fatalf("expected stitched chunk finding, got %+v", f)
		}
	})
	t.Run("provider secret split across compressed chunks", func(t *testing.T) {
		report, err := scanRaw(t, ScanOptions{},
			SnapshotArtifact{Path: "pages.img.0.zstd", Data: mustZstd(t, []byte("xx sk-ant-api03-"))},
			SnapshotArtifact{Path: "pages.img.1.zstd", Data: mustZstd(t, []byte("ABCDEFGH12345678 yy"))},
		)
		requireFinding(t, report, err, "anthropic-api-key")
	})

	t.Run("raw zstd magic without extension", func(t *testing.T) {
		report, err := scanRaw(t, ScanOptions{Canaries: map[string]string{"Z": canary}},
			SnapshotArtifact{Path: "pages.img", Data: mustZstd(t, []byte("heap "+canary))})
		f := requireFinding(t, report, err, "canary:Z")
		if f.Format != "zstd" {
			t.Fatalf("expected zstd format, got %q", f.Format)
		}
	})
	t.Run(".zst extension", func(t *testing.T) {
		report, err := scanRaw(t, ScanOptions{Canaries: map[string]string{"Z": canary}},
			SnapshotArtifact{Path: "fs/pages.img.zst", Data: mustZstd(t, []byte(canary))})
		requireFinding(t, report, err, "canary:Z")
	})
	t.Run(".zst extension with non-zstd payload fails closed", func(t *testing.T) {
		if _, err := scanRaw(t, ScanOptions{}, SnapshotArtifact{Path: "fs/pages.img.zst", Data: []byte("not zstd")}); err == nil {
			t.Fatal("expected failure for invalid .zst payload")
		}
	})
	t.Run("nested zstd", func(t *testing.T) {
		inner := mustZstd(t, []byte(canary))
		report, err := scanRaw(t, ScanOptions{Canaries: map[string]string{"N": canary}},
			SnapshotArtifact{Path: "pages.img.zstd", Data: mustZstd(t, inner)})
		requireFinding(t, report, err, "canary:N")
	})

	t.Run("raw artifact size cap", func(t *testing.T) {
		_, err := scanRaw(t, ScanOptions{MaxRawArtifactBytes: 1024}, SnapshotArtifact{Path: "pages.img", Data: make([]byte, 2048)})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected raw size cap violation, got %v", err)
		}
	})
	t.Run("raw uncompressed artifacts count toward bundle cap", func(t *testing.T) {
		report, err := scanRaw(t, ScanOptions{MaxTotalDecompressedBytes: 3000},
			SnapshotArtifact{Path: "a.img", Data: make([]byte, 2000)},
			SnapshotArtifact{Path: "b.img", Data: make([]byte, 2000)})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected bundle cap violation, got %v", err)
		}
		if report.Clean {
			t.Fatal("an incomplete scan must not report a clean bundle")
		}
	})
	t.Run("zstd bomb exceeds MaxDecompressedBytes", func(t *testing.T) {
		bomb := mustZstd(t, make([]byte, 4<<20))
		if len(bomb) > 4096 {
			t.Fatalf("bomb fixture unexpectedly large: %d", len(bomb))
		}
		_, err := scanRaw(t, ScanOptions{MaxDecompressedBytes: 1 << 20}, SnapshotArtifact{Path: "pages.img.zstd", Data: bomb})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected zstd bomb rejection, got %v", err)
		}
	})
	t.Run("bundle-level bomb exceeds MaxTotalDecompressedBytes", func(t *testing.T) {
		part := mustZstd(t, make([]byte, 600<<10))
		arts := []SnapshotArtifact{
			{Path: "pages.img.zstd", Data: part},
			{Path: "fs/pages.img.zstd", Data: part},
			{Path: "rootfs/pages.img.zstd", Data: part},
		}
		if _, err := scanRaw(t, ScanOptions{MaxDecompressedBytes: 1 << 20, MaxTotalDecompressedBytes: 1 << 20}, arts...); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected bundle bomb rejection, got %v", err)
		}
		if _, err := scanRaw(t, ScanOptions{MaxDecompressedBytes: 1 << 20, MaxTotalDecompressedBytes: 4 << 20}, arts...); err != nil {
			t.Fatalf("same bundle under a larger total cap must pass, got %v", err)
		}
	})
	t.Run("decompressor ignoring limit is still capped", func(t *testing.T) {
		s := NewSnapshotScanner(overflowDecompressor{})
		_, err := s.ScanBundle(context.Background(), SnapshotBundle{Artifacts: []SnapshotArtifact{{Path: "pages.img.zstd", Data: mustZstd(t, []byte("x"))}}},
			ScanOptions{MaxDecompressedBytes: 1024})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected cap enforcement on misbehaving decompressor, got %v", err)
		}
	})
}

type overflowDecompressor struct{}

func (overflowDecompressor) Decompress(_ context.Context, _ []byte, maxBytes int64) ([]byte, error) {
	return make([]byte, maxBytes+10), nil
}

// Finding 3: checkpoint interval is capped at the 30m hard max and fails closed on <=0.
func TestRev2Finding3CheckpointIntervalHardCap(t *testing.T) {
	base := CheckpointPolicy{
		DurabilityMode:         substrate.DurabilityModeSynchronous,
		SuspendOnEviction:      true,
		EvictionShutdownBudget: 30 * time.Minute,
	}
	bad := []struct {
		name          string
		max, interval time.Duration
	}{
		{"365d max with 30d interval", 365 * 24 * time.Hour, 30 * 24 * time.Hour},
		{"31m max with 31m interval", 31 * time.Minute, 31 * time.Minute},
		{"zero max", 0, 5 * time.Minute},
		{"negative max", -time.Minute, 5 * time.Minute},
		{"negative interval", 30 * time.Minute, -time.Minute},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.MaxCheckpointInterval, p.CheckpointInterval = tc.max, tc.interval
			if err := ValidateCheckpointPolicy(p); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("New rejects 365d config", func(t *testing.T) {
		_, err := New(Config{
			Client: NewFakeStorageClient(), CapabilityProbe: syncCheckpointOnlyProbe(), ObjectStore: hardenedObjectStoreConfig(),
			MaxCheckpointInterval: 365 * 24 * time.Hour, CheckpointInterval: 30 * 24 * time.Hour,
		})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected New to reject unbounded checkpoint interval, got %v", err)
		}
	})
	t.Run("30m boundary accepted", func(t *testing.T) {
		p := base
		p.MaxCheckpointInterval, p.CheckpointInterval = MaxCheckpointInterval, MaxCheckpointInterval
		if err := ValidateCheckpointPolicy(p); err != nil {
			t.Fatalf("expected 30m to validate, got %v", err)
		}
	})
}

// Finding 4: prefixed manifest parsing and DataSnapshotFiles verification.
func TestRev2Finding4ManifestCompleteness(t *testing.T) {
	opts := ScanOptions{RequireCompleteManifest: true}
	cases := []struct {
		name     string
		manifest string
		arts     []SnapshotArtifact
	}{
		{"prefixed manifest declares missing artifact", `{"snapshotFiles":["pages.img"]}`, nil},
		{"root artifact cannot satisfy a nested declaration", `{"snapshotFiles":["pages.img"]}`,
			[]SnapshotArtifact{{Path: "pages.img", Data: []byte("ok")}}},
		{"an explicit compressed path requires an exact match", `{"snapshotFiles":["pages.img.zst"]}`,
			[]SnapshotArtifact{{Path: "snap-1/pages.img.zst.zstd", Data: mustZstd(t, []byte("ok"))}}},
		{"dataSnapshotFiles declares missing artifact", `{"snapshotFiles":["pages.img"],"dataSnapshotFiles":["fs/pages.img"]}`,
			[]SnapshotArtifact{{Path: "snap-1/pages.img.zstd", Data: mustZstd(t, []byte("ok"))}}},
		{"empty declarations with artifacts present", `{"snapshotFiles":[],"fidelity":"memory"}`,
			[]SnapshotArtifact{{Path: "snap-1/pages.img", Data: []byte("ok")}}},
		{"traversal in declaration", `{"snapshotFiles":["../other/pages.img"]}`,
			[]SnapshotArtifact{{Path: "snap-1/pages.img", Data: []byte("ok")}}},
		{"invalid prefixed manifest json", `{not json`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arts := append([]SnapshotArtifact{{Path: "snap-1/manifest.json", Data: []byte(tc.manifest)}}, tc.arts...)
			if _, err := scanRaw(t, opts, arts...); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("bundle.Manifest DataSnapshotFiles verified", func(t *testing.T) {
		_, err := NewSnapshotScanner(nil).ScanBundle(context.Background(), SnapshotBundle{
			Manifest:  &SnapshotManifest{SnapshotFiles: []string{"pages.img"}, DataSnapshotFiles: []string{"fs/pages.img"}},
			Artifacts: []SnapshotArtifact{{Path: "pages.img", Data: []byte("ok")}},
		}, opts)
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected missing dataSnapshotFiles violation, got %v", err)
		}
	})
	t.Run("complete prefixed manifest passes", func(t *testing.T) {
		if _, err := scanRaw(t, opts,
			SnapshotArtifact{Path: "snap-1/manifest.json", Data: []byte(`{"snapshotFiles":["pages.img","fs/pages.img"],"dataSnapshotFiles":["fs/pages.img"]}`)},
			SnapshotArtifact{Path: "snap-1/pages.img.zstd", Data: mustZstd(t, []byte("ok"))},
			SnapshotArtifact{Path: "snap-1/fs/pages.img.zst", Data: mustZstd(t, []byte("ok"))},
		); err != nil {
			t.Fatalf("expected complete manifest to pass, got %v", err)
		}
	})
}

func envCredentialIntent(t *testing.T, name string) *intent.OpenClawIntent {
	t.Helper()
	oc := conformance.CanonicalPortableOpenClaw(name, intent.TargetKubernetes)
	oc.Spec.Credentials["legacy"] = v1alpha1.CredentialSpec{
		Source:         v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "legacy-sec", Key: "token"}},
		Expose:         v1alpha1.CredentialExposeEnv,
		Env:            "LEGACY_TOKEN",
		UnsafeAllowEnv: true,
	}
	desired, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return desired
}

// Finding 5a: empty / UNSPECIFIED fidelity is treated as MEMORY (C-03) or rejected.
func TestRev2Finding5aEmptyFidelityC03(t *testing.T) {
	ctx := context.Background()
	for _, fid := range []substrate.SnapshotFidelity{"", substrate.SnapshotFidelityUnspecified} {
		label := string(fid)
		if label == "" {
			label = "empty"
		}
		t.Run(label, func(t *testing.T) {
			if !(SnapshotPolicy{PreferredFidelity: fid}).Enabled() {
				t.Fatal("empty/unspecified fidelity must report Enabled()=true (MEMORY semantics)")
			}
			if got := EffectiveSnapshotFidelity(fid); got != substrate.SnapshotFidelityMemory {
				t.Fatalf("EffectiveSnapshotFidelity = %q, want MEMORY", got)
			}

			// Config default resolves to MEMORY + golden.
			b, _ := newTestBackend(t, syncCheckpointOnlyProbe(), func(c *Config) {
				c.PreferredSnapshotFidelity = fid
				c.GoldenSnapshots = nil
			})
			_, desired := conformance.CanonicalPortableIntent(t, "fid-"+strings.ToLower(label), intent.TargetKubernetes)
			spec, err := b.CompiledSpec(ctx, desired, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("CompiledSpec: %v", err)
			}
			if spec.SnapshotPolicy.PreferredFidelity != substrate.SnapshotFidelityMemory || !spec.SnapshotPolicy.GoldenSnapshot {
				t.Fatalf("expected MEMORY+golden, got %+v", spec.SnapshotPolicy)
			}

			// Hand-built compiled spec with empty fidelity and no ObjectStore is rejected.
			bad := spec.Clone()
			bad.SnapshotPolicy = SnapshotPolicy{PreferredFidelity: fid, ActivationOnly: true, ZeroSecretsRequired: true}
			bad.DurabilityTier = v1alpha1.DurabilityTierEphemeral
			bad.ObjectStore = nil
			if err := ValidateCompiledStorageSpec(bad, desired); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected rejection of %q fidelity in compiled spec, got %v", label, err)
			}
			bad.ObjectStore = hardenedObjectStoreConfig()
			if err := ValidateCompiledStorageSpec(bad, desired); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected rejection of %q fidelity even with ObjectStore, got %v", label, err)
			}

			// expose: env + empty fidelity is treated as MEMORY and rejected by C-03.
			envDesired := envCredentialIntent(t, "c03-"+strings.ToLower(label))
			if err := ValidateEnvCredentialSnapshotPolicy(envDesired, SnapshotPolicy{PreferredFidelity: fid}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected C-03 rejection for env creds with %q fidelity, got %v", label, err)
			}
			// GoldenSnapshots unset: config resolves to MEMORY, env creds rejected.
			bEnv, _ := newTestBackend(t, healthyExternalProbe(), func(c *Config) {
				c.PreferredSnapshotFidelity = fid
				c.GoldenSnapshots = nil
			})
			if _, err := bEnv.EnsureStorage(ctx, envDesired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected EnsureStorage C-03 rejection, got %v", err)
			}
			// ADR-016.1: GoldenSnapshots=false still resolves to MEMORY (runtime
			// snapshots stay on) and env creds stay refused.
			bNoGold, _ := newTestBackend(t, healthyExternalProbe(), func(c *Config) {
				c.PreferredSnapshotFidelity = fid
				c.GoldenSnapshots = boolPtr(false)
			})
			if _, err := bNoGold.CompiledSpec(ctx, envDesired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected env refusal with golden=false, got %v", err)
			}
			spec2, err := bNoGold.CompiledSpec(ctx, desired, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("CompiledSpec golden=false: %v", err)
			}
			if spec2.SnapshotPolicy.PreferredFidelity != substrate.SnapshotFidelityMemory || spec2.SnapshotPolicy.GoldenSnapshot {
				t.Fatalf("expected MEMORY without golden, got %+v", spec2.SnapshotPolicy)
			}
		})
	}

	none := SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityNone}
	t.Run("IsolationStrict forbids env creds", func(t *testing.T) {
		d := envCredentialIntent(t, "c03-strict")
		d.Isolation.Level = intent.IsolationStrict
		if err := ValidateEnvCredentialSnapshotPolicy(d, none); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected strict isolation rejection, got %v", err)
		}
	})
	t.Run("UnsafeAllowEnv=false forbids env creds", func(t *testing.T) {
		d := envCredentialIntent(t, "c03-noopt")
		for i := range d.Credentials {
			d.Credentials[i].UnsafeAllowEnv = false
		}
		if err := ValidateEnvCredentialSnapshotPolicy(d, none); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected missing opt-in rejection, got %v", err)
		}
	})
	t.Run("fake client UNSPECIFIED builds MEMORY bundle", func(t *testing.T) {
		c := NewFakeStorageClient()
		b, err := c.buildSnapshotBundleLocked(ctx, StorageRecord{SnapshotPolicy: SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityUnspecified}}, newWorkloadRuntimeSim(), "s")
		if err != nil {
			t.Fatal(err)
		}
		if b.Fidelity != substrate.SnapshotFidelityMemory {
			t.Fatalf("fake client fidelity = %q, want MEMORY", b.Fidelity)
		}
	})
}

// Finding 5b: ObjectStore hardening.
func TestRev2Finding5bObjectStoreHardening(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ObjectStoreConfig)
	}{
		{"endpoint userinfo", func(c *ObjectStoreConfig) { c.Endpoint = "https://AKIAEXAMPLE:secret@s3.us-west-2.amazonaws.com" }},
		{"endpoint user only", func(c *ObjectStoreConfig) { c.Endpoint = "https://admin@s3.us-west-2.amazonaws.com" }},
		{"endpoint query", func(c *ObjectStoreConfig) { c.Endpoint = "https://s3.us-west-2.amazonaws.com/?X-Amz-Credential=x" }},
		{"endpoint fragment", func(c *ObjectStoreConfig) { c.Endpoint = "https://s3.us-west-2.amazonaws.com/#x" }},
		{"iam prefix ? wildcard", func(c *ObjectStoreConfig) {
			c.IAM.AllowedPrefix = "kubeclaw/snap?hots/"
			c.Prefix = "kubeclaw/snap?hots/"
		}},
		{"iam prefix ./", func(c *ObjectStoreConfig) { c.IAM.AllowedPrefix = "./kubeclaw/"; c.Prefix = "./kubeclaw/" }},
		{"iam prefix //", func(c *ObjectStoreConfig) {
			c.IAM.AllowedPrefix = "kubeclaw//snapshots/"
			c.Prefix = "kubeclaw//snapshots/"
		}},
		{"iam prefix dot", func(c *ObjectStoreConfig) { c.IAM.AllowedPrefix = "."; c.Prefix = "." }},
		{"iam prefix dot segment", func(c *ObjectStoreConfig) {
			c.IAM.AllowedPrefix = "kubeclaw/./snapshots/"
			c.Prefix = "kubeclaw/./snapshots/"
		}},
		{"iam prefix leading slash", func(c *ObjectStoreConfig) { c.IAM.AllowedPrefix = "/kubeclaw/"; c.Prefix = "/kubeclaw/" }},
		{"prefix escapes allowed", func(c *ObjectStoreConfig) { c.Prefix = "other-tenant/snapshots/" }},
		{"prefix empty (bucket root)", func(c *ObjectStoreConfig) { c.Prefix = "" }},
		{"prefix sibling escape", func(c *ObjectStoreConfig) {
			c.IAM.AllowedPrefix = "kubeclaw/snapshots"
			c.Prefix = "kubeclaw/snapshots-evil/"
		}},
		{"prefix traversal", func(c *ObjectStoreConfig) { c.Prefix = "kubeclaw/snapshots/../../other/" }},
		{"action s3:PutBucketPolicy", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = append(c.IAM.AllowedActions, "s3:PutBucketPolicy") }},
		{"action s3:DeleteBucket", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = append(c.IAM.AllowedActions, "s3:DeleteBucket") }},
		{"action s3:PutBucketPublicAccessBlock", func(c *ObjectStoreConfig) {
			c.IAM.AllowedActions = append(c.IAM.AllowedActions, "s3:PutBucketPublicAccessBlock")
		}},
		{"action ? wildcard", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = []string{"s3:GetObjec?"} }},
		{"action non-s3", func(c *ObjectStoreConfig) { c.IAM.AllowedActions = []string{"iam:PassRole"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardenedObjectStoreConfig()
			tc.mutate(cfg)
			if err := ValidateObjectStoreConfig(*cfg); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("nested prefix and case-insensitive allowlisted action accepted", func(t *testing.T) {
		cfg := hardenedObjectStoreConfig()
		cfg.Prefix = "kubeclaw/snapshots/tenant-a/"
		cfg.IAM.AllowedActions = append(cfg.IAM.AllowedActions, "S3:AbortMultipartUpload")
		if err := ValidateObjectStoreConfig(*cfg); err != nil {
			t.Fatalf("expected valid config, got %v", err)
		}
	})
}

// Non-blocking items: Capabilities honesty, no coercion of external config,
// ObjectStoreAvailable enforced.
func TestRev2NonBlocking(t *testing.T) {
	ctx := context.Background()
	t.Run("Capabilities with RequireExternalStorage and no ExternalVolumes", func(t *testing.T) {
		b, _ := newTestBackend(t, syncCheckpointOnlyProbe(), func(c *Config) { c.RequireExternalStorage = true })
		caps, err := b.Capabilities(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if caps.SupportsPersistence || caps.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint {
			t.Fatalf("Capabilities over-promise persistence: %+v", caps)
		}
	})
	t.Run("ObjectStoreAvailable=false", func(t *testing.T) {
		probe := syncCheckpointOnlyProbe()
		probe.Caps.ObjectStoreAvailable = false
		b, _ := newTestBackend(t, probe, nil)
		caps, err := b.Capabilities(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if caps.SupportsPersistence || caps.SupportsSnapshots {
			t.Fatalf("Capabilities must not claim persistence/snapshots without object store: %+v", caps)
		}
		_, desired := conformance.CanonicalPortableIntent(t, "no-objstore", intent.TargetKubernetes)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported without object store, got %v", err)
		}
		extProbe := healthyExternalProbe()
		extProbe.Caps.ObjectStoreAvailable = false
		bExt, _ := newTestBackend(t, extProbe, nil)
		if _, err := bExt.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported for ExternalStorage without object store, got %v", err)
		}
	})
	t.Run("configured ExternalStorage is not coerced", func(t *testing.T) {
		valid := ExternalStorageConfig{
			CSIDriverConfigName: DefaultCSIDriverConfigName, StorageClassName: DefaultCSIStorageClassName,
			UsePodIdentity: true, ControllerEndpoint: DefaultCSIControllerEndpoint, NodeSocketPath: DefaultCSINodeSocketPath,
			ExcludedFromSnapshots: true,
		}
		_, desired := conformance.CanonicalPortableIntent(t, "ext-cfg", intent.TargetKubernetes)
		for name, mutate := range map[string]func(*ExternalStorageConfig){
			"RewoundOnRevert=true":        func(e *ExternalStorageConfig) { e.RewoundOnRevert = true },
			"ExcludedFromSnapshots=false": func(e *ExternalStorageConfig) { e.ExcludedFromSnapshots = false },
		} {
			t.Run(name, func(t *testing.T) {
				e := valid
				mutate(&e)
				b, _ := newTestBackend(t, healthyExternalProbe(), func(c *Config) {
					c.ExternalStorage = e
					c.ExternalStorageConfigured = true
				})
				if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
					t.Fatalf("expected fail-closed ErrPolicyViolation, got %v", err)
				}
			})
		}
		b, _ := newTestBackend(t, healthyExternalProbe(), func(c *Config) {
			c.ExternalStorage = valid
			c.ExternalStorageConfigured = true
		})
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("valid configured ExternalStorage failed: %v", err)
		}
	})
}
