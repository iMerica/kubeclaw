package storage

import (
	"encoding/binary"
	"errors"
	"os/exec"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

// Revision 3 negative tests for the W4-P04 re-review (B1, N1-N4).

func requireZstdBinary(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd binary not available")
	}
}

func skippableFrame(payload []byte) []byte {
	out := []byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(out[4:], uint32(len(payload)))
	return append(out, payload...)
}

const rev3Secret = "ANTHROPIC_API_KEY=sk-ant-api03-REALSECRETVALUE0123456789 CANARY-ENV-KUBECLAW_CANARY_ENV_SECRET_9911"

func TestRev3B1SkippableFramesFailClosed(t *testing.T) {
	requireZstdBinary(t)
	secret := []byte(rev3Secret)
	opts := ScanOptions{Canaries: map[string]string{"ENV": "KUBECLAW_CANARY_ENV_SECRET_9911"}}
	cases := []struct {
		name string
		art  func(t *testing.T) SnapshotArtifact
	}{
		{"a raw skippable frame", func(t *testing.T) SnapshotArtifact {
			return SnapshotArtifact{Path: "fs/pages.img", Data: skippableFrame(secret)}
		}},
		{"b zstd(skippable) nested layer", func(t *testing.T) SnapshotArtifact {
			return SnapshotArtifact{Path: "pages.img.zstd", Data: mustZstd(t, skippableFrame(secret))}
		}},
		{"c zstd(zstd(benign)||skippable)", func(t *testing.T) SnapshotArtifact {
			inner := append(mustZstd(t, []byte("benign")), skippableFrame(secret)...)
			return SnapshotArtifact{Path: "pages.img.zstd", Data: mustZstd(t, inner)}
		}},
		{"d raw zstd(benign)||skippable", func(t *testing.T) SnapshotArtifact {
			return SnapshotArtifact{Path: "fs/pages.img", Data: append(mustZstd(t, []byte("benign")), skippableFrame(secret)...)}
		}},
		{"e ATESPRSE zstd(benign)||skippable", func(t *testing.T) SnapshotArtifact {
			framed, err := EncodeATESPRSE(ATESPRSEVersion2, append(mustZstd(t, []byte("benign")), skippableFrame(secret)...))
			if err != nil {
				t.Fatal(err)
			}
			return SnapshotArtifact{Path: "checkpoint.img.zstd", Data: framed}
		}},
		{"f trailing non-frame data after zstd", func(t *testing.T) SnapshotArtifact {
			return SnapshotArtifact{Path: "pages.img.zstd", Data: append(mustZstd(t, []byte("benign")), secret...)}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := scanRaw(t, opts, tc.art(t))
			if err == nil {
				t.Fatalf("expected fail closed, got nil error with %d findings", len(report.Findings))
			}
			if !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}

	t.Run("multi-frame zstd stream accepted and second frame scanned", func(t *testing.T) {
		data := append(mustZstd(t, []byte("benign ")), mustZstd(t, secret)...)
		report, err := scanRaw(t, opts, SnapshotArtifact{Path: "pages.img", Data: data})
		requireFinding(t, report, err, "anthropic-api-key")
		requireFinding(t, report, err, "canary:ENV")
	})
	t.Run("validateZstdFrames accepts real zstd output", func(t *testing.T) {
		for _, n := range []int{0, 1, 100, 200 << 10} {
			buf := make([]byte, n)
			for i := range buf {
				buf[i] = byte(i * 7)
			}
			if err := validateZstdFrames(mustZstd(t, buf)); err != nil {
				t.Fatalf("valid zstd (%d bytes plain) rejected: %v", n, err)
			}
		}
	})
}

func TestRev3N1GatewayTokenConfigForms(t *testing.T) {
	cases := map[string]struct {
		data, rule string
	}{
		"openclaw.json gateway.auth.token": {`{"gateway":{"mode":"local","auth":{"mode":"token","token":"ocgw-shared-9911"}}}`, "shared-openclaw-gateway-auth-token-json"},
		"pretty openclaw.json":             {"{\n  \"gateway\": {\n    \"auth\": {\n      \"mode\": \"token\",\n      \"token\": \"ocgw-shared-9911\"\n    }\n  }\n}", "shared-openclaw-gateway-auth-token-json"},
		"escaped json string":              {`"{\"gateway\":{\"auth\":{\"mode\":\"token\",\"token\":\"ocgw-shared-9911\"}}}"`, "shared-openclaw-gateway-auth-token-json"},
		"yaml":                             {"env:\n  OPENCLAW_GATEWAY_TOKEN: ocgw-shared-9911\n", "shared-openclaw-gateway-token-yaml"},
		"yaml quoted":                      {"OPENCLAW_GATEWAY_TOKEN: \"ocgw-shared-9911\"\n", "shared-openclaw-gateway-token-yaml"},
		"k8s env list":                     {"- name: OPENCLAW_GATEWAY_TOKEN\n  value: ocgw-shared-9911\n", "shared-openclaw-gateway-token-k8s-env"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			report, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: true}, SnapshotArtifact{Path: "fs/pages.img", Data: []byte(tc.data)})
			requireFinding(t, report, err, tc.rule)
		})
	}
	t.Run("placeholder auth token clean", func(t *testing.T) {
		if _, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: true}, SnapshotArtifact{
			Path: "fs/pages.img",
			Data: []byte(`{"gateway":{"auth":{"mode":"token","token":"kc-ph-0oEGz8zu1qahYyS3"}}}` + "\nOPENCLAW_GATEWAY_TOKEN: kc-ph-0000\n"),
		}); err != nil {
			t.Fatalf("placeholder config must scan clean, got %v", err)
		}
	})
}

func TestRev3N2PrefixedKeysWithoutWordBoundary(t *testing.T) {
	cases := map[string]string{
		"anthropic-api-key":  "\x00\x00Psk-ant-api03-ABCDEFGH12345678",
		"openai-proj-key":    "xsk-proj-ABCDEFGH12345678",
		"github-pat-classic": "Zghp_ABCDEFGHIJKLMNOPQRST",
		"aws-access-key":     "xAKIAABCDEFGHIJKLMNOPQ",
		"tailscale-auth-key": "9tskey-auth-ABCDEFGH1234",
		"slack-token":        "axoxb-1234567890-abc",
		"google-api-key":     "_AIzaSyABCDEFGHIJKLMNOPQRSTUV",
	}
	for rule, data := range cases {
		t.Run(rule, func(t *testing.T) {
			report, err := scanRaw(t, ScanOptions{}, SnapshotArtifact{Path: "pages.img", Data: []byte(data)})
			requireFinding(t, report, err, rule)
		})
	}
}

func TestRev3N3PlaceholderFormatValidated(t *testing.T) {
	bad := map[string]struct {
		data   string
		golden bool
		rule   string
	}{
		"bearer kc-ph-realsecretvalue123456": {"Authorization: Bearer kc-ph-realsecretvalue123456", false, "bearer-token"},
		"gateway env kc-ph- long":            {"OPENCLAW_GATEWAY_TOKEN=kc-ph-realsecretvalue123456", true, "shared-openclaw-gateway-token-env"},
		"gateway json kc-ph- short":          {`{"gatewayToken":"kc-ph-abc"}`, true, "shared-openclaw-gateway-token-json"},
		"device key kc-ph- with suffix":      {`{"devicePrivateKey":"kc-ph-0000-ed25519seed"}`, true, "shared-device-private-key"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			report, err := scanRaw(t, ScanOptions{IsGoldenSnapshot: tc.golden}, SnapshotArtifact{Path: "pages.img", Data: []byte(tc.data)})
			requireFinding(t, report, err, tc.rule)
		})
	}
	for _, ok := range []string{"kc-ph-0000", "kc-ph-0oEGz8zu1qahYyS3", "kc-ph-substrate-placeholder-000"} {
		if !isPlaceholder(ok, []string{"kc-ph-"}) {
			t.Fatalf("valid placeholder %q rejected", ok)
		}
	}
	if containsSecretValue("Bearer kc-ph-0oEGz8zu1qahYyS3") {
		t.Fatal("valid placeholder bearer flagged")
	}
	if !containsSecretValue("Bearer kc-ph-realsecretvalue123456") {
		t.Fatal("containsSecretValue accepted invalid placeholder")
	}
}

func TestRev3N4ManifestStrictDecode(t *testing.T) {
	opts := ScanOptions{RequireCompleteManifest: true}
	page := SnapshotArtifact{Path: "pages.img", Data: []byte("ok")}
	for name, m := range map[string]string{
		"case-insensitive override": `{"snapshotFiles":["pages.img","fs/pages.img"],"SNAPSHOTFILES":[]}`,
		"case-variant only":         `{"SnapshotFiles":[]}`,
		"exact duplicate":           `{"snapshotFiles":["fs/pages.img"],"snapshotFiles":[]}`,
		"unknown key":               `{"snapshotFiles":["pages.img"],"extra":1}`,
		"trailing data":             `{"snapshotFiles":["pages.img"]}{"snapshotFiles":[]}`,
		"not an object":             `["pages.img"]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := scanRaw(t, opts, SnapshotArtifact{Path: "manifest.json", Data: []byte(m)}, page); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected ErrPolicyViolation, got %v", err)
			}
		})
	}
	t.Run("W0-P07 observed manifest shape accepted", func(t *testing.T) {
		m := `{"sandboxClass":"gvisor","assets":{"gvisor":{"url":"gs://x","sha256":"ab"}},"atespace":"a","actorName":"n","actorUid":"u",` +
			`"actorTemplateAtespace":"a","actorTemplateName":"t","snapshotFiles":["pages.img"],"dataSnapshotFiles":[],"fidelity":"memory"}`
		if _, err := DecodeSnapshotManifestStrict([]byte(m)); err != nil {
			t.Fatalf("observed manifest rejected: %v", err)
		}
		if _, err := scanRaw(t, opts, SnapshotArtifact{Path: "manifest.json", Data: []byte(m)}, page); err != nil {
			t.Fatalf("complete observed manifest bundle failed: %v", err)
		}
	})
}
