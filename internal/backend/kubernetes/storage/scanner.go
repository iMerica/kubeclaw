package storage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ZstdDecompressor decompresses raw Zstandard streams after any ATESPRSE framing is stripped.
type ZstdDecompressor interface {
	Decompress(ctx context.Context, compressed []byte, maxBytes int64) ([]byte, error)
}

// ExecZstdDecompressor invokes the system `zstd` binary strictly via exec.CommandContext
// argv arrays (never shell interpolation, C-01) with bounded output protection.
type ExecZstdDecompressor struct {
	Binary string
}

// Decompress decompresses compressed using `zstd -dc`, enforcing maxBytes ceiling.
func (d ExecZstdDecompressor) Decompress(ctx context.Context, compressed []byte, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(compressed) == 0 {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"empty zstd payload cannot be decompressed",
			"verify snapshot artifact integrity in object storage",
			intent.ErrValidation,
		)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedArtifactBytes
	}
	bin := strings.TrimSpace(d.Binary)
	if bin == "" {
		bin = "zstd"
	}

	cmd := exec.CommandContext(ctx, bin, "-dc")
	cmd.Stdin = bytes.NewReader(compressed)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("create zstd stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to execute zstd binary %q for snapshot inspection", bin),
			"install zstd on the scanning host or supply a custom ZstdDecompressor",
			err,
		)
	}

	limited := io.LimitReader(stdoutPipe, maxBytes+1)
	out, readErr := io.ReadAll(limited)
	if int64(len(out)) > maxBytes {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("decompressed snapshot artifact exceeded maximum permitted scan size (%d bytes)", maxBytes),
			"inspect artifact size or increase ScanOptions.MaxDecompressedBytes",
			intent.ErrValidation,
		)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("read zstd decompressed stream: %w", readErr)
	}
	if waitErr != nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("zstd decompression failed: %s", strings.TrimSpace(stderr.String())),
			"verify ATESPRSE framing and zstd stream integrity",
			waitErr,
		)
	}
	return out, nil
}

// CompressZstd compresses plain bytes into a raw Zstandard stream via `zstd -q -c`
// using strict argv invocation (zero shell interpolation).
func CompressZstd(ctx context.Context, plain []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "zstd", "-q", "-c")
	cmd.Stdin = bytes.NewReader(plain)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("zstd compress failed (%s): %w", strings.TrimSpace(stderr.String()), err)
	}
	return stdout.Bytes(), nil
}

// EncodeATESPRSE wraps a Zstandard payload with the exact 12-byte Agent Substrate
// ATESPRSE header (`magic[8] = "ATESPRSE" | version:u32_le`).
func EncodeATESPRSE(version uint32, zstdPayload []byte) ([]byte, error) {
	if version == 0 || version > ATESPRSEVersion2 {
		return nil, fmt.Errorf("unsupported ATESPRSE version %d (must be 1..%d)", version, ATESPRSEVersion2)
	}
	if len(zstdPayload) == 0 {
		return nil, errors.New("ATESPRSE zstd payload must not be empty")
	}
	out := make([]byte, ATESPRSEHeaderLen+len(zstdPayload))
	copy(out[:8], ATESPRSEMagic)
	binary.LittleEndian.PutUint32(out[8:12], version)
	copy(out[12:], zstdPayload)
	return out, nil
}

// ParseATESPRSEHeader inspects raw snapshot bytes and strips the 12-byte ATESPRSE
// header when present. Truncated or unsupported-version headers fail closed.
func ParseATESPRSEHeader(raw []byte) (version uint32, payload []byte, hasHeader bool, err error) {
	if !bytes.HasPrefix(raw, []byte(ATESPRSEMagic)) {
		return 0, raw, false, nil
	}
	if len(raw) < ATESPRSEHeaderLen {
		return 0, nil, true, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("truncated ATESPRSE header: got %d bytes, require %d", len(raw), ATESPRSEHeaderLen),
			"re-upload or discard corrupted snapshot artifact",
			intent.ErrValidation,
		)
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver == 0 || ver > ATESPRSEVersion2 {
		return 0, nil, true, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported ATESPRSE header version %d", ver),
			"align scanner with supported Agent Substrate ATESPRSE sparse-zstd format version",
			intent.ErrValidation,
		)
	}
	if len(raw) == ATESPRSEHeaderLen {
		return 0, nil, true, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"ATESPRSE artifact has empty zstd payload after 12-byte header",
			"verify snapshot artifact upload completed cleanly",
			intent.ErrValidation,
		)
	}
	return ver, raw[ATESPRSEHeaderLen:], true, nil
}

// SnapshotManifest models Agent Substrate v1.0.1 snapshot manifest.json observed in W0-P07 §4.
type SnapshotManifest struct {
	SandboxClass          string          `json:"sandboxClass"`
	Assets                json.RawMessage `json:"assets,omitempty"`
	Atespace              string          `json:"atespace"`
	ActorName             string          `json:"actorName"`
	ActorUID              string          `json:"actorUid"`
	ActorTemplateAtespace string          `json:"actorTemplateAtespace,omitempty"`
	ActorTemplateName     string          `json:"actorTemplateName"`
	SnapshotFiles         []string        `json:"snapshotFiles"`
	DataSnapshotFiles     []string        `json:"dataSnapshotFiles"`
	Fidelity              string          `json:"fidelity"`
}

// manifestKeys is the exact (case-sensitive) top-level key set of manifest.json.
var manifestKeys = map[string]struct{}{
	"sandboxClass": {}, "assets": {}, "atespace": {}, "actorName": {}, "actorUid": {},
	"actorTemplateAtespace": {}, "actorTemplateName": {}, "snapshotFiles": {},
	"dataSnapshotFiles": {}, "fidelity": {},
}

// DecodeSnapshotManifestStrict parses manifest.json rejecting unknown keys, keys that
// differ only in case (encoding/json matches case-insensitively, so "SNAPSHOTFILES"
// could otherwise overwrite "snapshotFiles"), duplicate keys, and trailing data.
func DecodeSnapshotManifestStrict(b []byte) (SnapshotManifest, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return SnapshotManifest{}, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return SnapshotManifest{}, errors.New("manifest must be a JSON object")
	}
	seen := map[string]struct{}{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return SnapshotManifest{}, err
		}
		key, _ := kt.(string)
		if _, ok := manifestKeys[key]; !ok {
			return SnapshotManifest{}, fmt.Errorf("unknown manifest key %q", key)
		}
		if _, dup := seen[key]; dup {
			return SnapshotManifest{}, fmt.Errorf("duplicate manifest key %q", key)
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return SnapshotManifest{}, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return SnapshotManifest{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return SnapshotManifest{}, errors.New("trailing data after manifest object")
	}
	var m SnapshotManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return SnapshotManifest{}, err
	}
	return m, nil
}

// SnapshotArtifact represents a single object in a snapshot bundle (e.g., checkpoint.img.zstd,
// pages.img.zstd, fs/pages.img.zstd, rootfs/pages.img.zstd, manifest.json).
type SnapshotArtifact struct {
	Path string
	Data []byte
}

// SnapshotBundle groups all S3/object-store artifacts belonging to one snapshot.
type SnapshotBundle struct {
	SnapshotID       string
	Fidelity         substrate.SnapshotFidelity
	IsGoldenSnapshot bool
	Manifest         *SnapshotManifest
	Artifacts        []SnapshotArtifact
}

// ScanOptions configures C-04 / NT-09 snapshot secret scanning.
type ScanOptions struct {
	// Canaries maps logical canary names (e.g. "ENV", "HEAP", "TMP", "STATE", "GATEWAY_TOKEN")
	// to raw canary secret values. Canary values are NEVER emitted in findings or errors.
	Canaries map[string]string

	// AllowedPlaceholderPrefixes lists non-secret placeholder prefixes (default: ["kc-ph-"])
	// that are permitted inside snapshots and recorded in PlaceholderHits.
	AllowedPlaceholderPrefixes []string

	// IsGoldenSnapshot enforces golden-snapshot-specific prohibitions against shared
	// OPENCLAW_GATEWAY_TOKEN and shared Ed25519/device private keys (C-04).
	IsGoldenSnapshot bool

	// RequireCompleteManifest fails closed if any manifest (bundle.Manifest, manifest.json,
	// or a prefixed .../manifest.json) lists snapshotFiles or dataSnapshotFiles that are
	// absent from SnapshotBundle.Artifacts, or declares zero files for a non-empty snapshot.
	RequireCompleteManifest bool

	// MaxDecompressedBytes overrides DefaultMaxDecompressedArtifactBytes per artifact.
	MaxDecompressedBytes int64

	// MaxRawArtifactBytes overrides DefaultMaxRawArtifactBytes (raw object size cap).
	MaxRawArtifactBytes int64

	// MaxTotalDecompressedBytes overrides DefaultMaxTotalDecompressedBundleBytes
	// (cumulative plain bytes across the whole bundle).
	MaxTotalDecompressedBytes int64
}

// SecretFinding describes one detected secret or forbidden auth artifact without ever
// exposing the raw secret material.
type SecretFinding struct {
	ArtifactPath      string
	ArtifactSection   string
	Category          string
	RuleName          string
	Encoding          string
	Format            string
	DecompressedBytes int
	Offset            int
}

// ArtifactScanResult records decompression and scan telemetry for one snapshot object.
type ArtifactScanResult struct {
	Path               string
	Section            string
	Format             string
	RawBytes           int
	DecompressedBytes  int
	ATESPRSEVersion    uint32
	FindingCount       int
	PlaceholderMatches int
}

// SnapshotScanReport aggregates the results of a C-04 / NT-09 snapshot secret scan.
type SnapshotScanReport struct {
	SnapshotID       string
	IsGoldenSnapshot bool
	Clean            bool
	ArtifactsScanned int
	Artifacts        []ArtifactScanResult
	Findings         []SecretFinding
	PlaceholderHits  map[string][]string
}

type secretPatternRule struct {
	name     string
	category string
	regex    *regexp.Regexp
}

var (
	providerSecretRules = []secretPatternRule{
		{name: "anthropic-api-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)sk-ant-[a-z0-9_-]{8,}`)},
		{name: "openai-proj-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)sk-proj-[a-z0-9_-]{8,}`)},
		{name: "openai-live-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)sk-live-[a-z0-9_-]{8,}`)},
		{name: "openai-sk-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)sk-[a-z0-9]{16,}`)},
		{name: "github-pat-classic", category: "provider-secret", regex: regexp.MustCompile(`ghp_[A-Za-z0-9]{16,}`)},
		{name: "github-oauth-token", category: "provider-secret", regex: regexp.MustCompile(`gho_[A-Za-z0-9]{16,}`)},
		{name: "github-pat-fine", category: "provider-secret", regex: regexp.MustCompile(`github_pat_[A-Za-z0-9_]{16,}`)},
		{name: "slack-token", category: "provider-secret", regex: regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
		{name: "google-api-key", category: "provider-secret", regex: regexp.MustCompile(`AIza[0-9A-Za-z_-]{20,}`)},
		{name: "aws-access-key", category: "provider-secret", regex: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{name: "tailscale-auth-key", category: "provider-secret", regex: regexp.MustCompile(`tskey-auth-[A-Za-z0-9_-]{8,}`)},
		{name: "pem-private-key", category: "private-key", regex: regexp.MustCompile(`(?i)BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY`)},
		{name: "bearer-token", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bbearer\s+([a-z0-9._-]{12,})`)},
	}

	goldenSnapshotForbiddenRules = []secretPatternRule{
		{
			name:     "shared-openclaw-gateway-token-env",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?i)OPENCLAW_GATEWAY_TOKEN\s*=\s*\\?["'` + "`" + `]?([^\s"'\\` + "`" + `\x00]+)`),
		},
		{
			name:     "shared-openclaw-gateway-token-json",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?i)\\?"(?:OPENCLAW_GATEWAY_TOKEN|gatewayToken|gateway_token)\\?"\s*:\s*\\?"([^"\\]+)\\?"`),
		},
		{
			// OpenClaw on-disk config: {"gateway":{"auth":{"mode":"token","token":"..."}}}
			name:     "shared-openclaw-gateway-auth-token-json",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?is)\\?"auth\\?"\s*:\s*\{[^{}]*?\\?"token\\?"\s*:\s*\\?"([^"\\]+)\\?"`),
		},
		{
			name:     "shared-openclaw-gateway-token-yaml",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?im)^[ \t-]*["']?(?:OPENCLAW_GATEWAY_TOKEN|gatewayToken|gateway_token)["']?[ \t]*:[ \t]*["']?([^\s"'#,}]+)`),
		},
		{
			name:     "shared-openclaw-gateway-token-k8s-env",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?i)name:[ \t]*["']?OPENCLAW_GATEWAY_TOKEN["']?[ \t]*\r?\n[ \t]*value:[ \t]*["']?([^\s"'#]+)`),
		},
		{
			name:     "shared-device-private-key",
			category: "golden-device-key",
			regex:    regexp.MustCompile(`(?i)\\?"?(?:OPENCLAW_DEVICE_PRIVATE_KEY|devicePrivateKey|ed25519_private_key)\\?"?\s*[:=]\s*\\?["']?([^\s"'\\` + "`" + `\x00]+)`),
		},
	}

	placeholderTokenRegex = regexp.MustCompile(`\bkc-ph-[a-zA-Z0-9_-]+\b`)

	// placeholderSuffixRegex is the exact non-secret placeholder body accepted after an
	// allowed prefix: kc-ph-0000 (W0-P07), sbx kc-ph-{rand} 16 alnum (W0-P03/W0-P11),
	// and kc-ph-substrate-placeholder-NNN (W0-P11). Anything else is not a placeholder.
	placeholderSuffixRegex = regexp.MustCompile(`^(?:[0-9]{4}|[A-Za-z0-9]{16}|substrate-placeholder-[0-9]{3})$`)
)

// isPlaceholder reports whether val is exactly an allowed prefix followed by a
// recognized placeholder body (format and length validated, not prefix-only).
func isPlaceholder(val string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(val, p) && placeholderSuffixRegex.MatchString(val[len(p):]) {
			return true
		}
	}
	return false
}

// SnapshotScanner executes C-04 / NT-09 secret scans over ATESPRSE+zstd snapshot bundles.
type SnapshotScanner struct {
	Decompressor ZstdDecompressor
}

// NewSnapshotScanner constructs a SnapshotScanner defaulting to ExecZstdDecompressor.
func NewSnapshotScanner(decompressor ZstdDecompressor) *SnapshotScanner {
	if decompressor == nil {
		decompressor = ExecZstdDecompressor{}
	}
	return &SnapshotScanner{Decompressor: decompressor}
}

// maxNestedZstdLayers bounds recursive decompression of zstd-in-zstd payloads.
const maxNestedZstdLayers = 3

// minEncodedCanaryNeedleLen is the shortest alignment-independent base64 fragment
// used as an encoded canary needle (shorter fragments are too collision-prone).
const minEncodedCanaryNeedleLen = 8

var chunkSuffixRegex = regexp.MustCompile(`^(.+)\.(?:part)?(\d{1,6})$`)

type canaryNeedle struct {
	name     string
	encoding string
	needle   []byte
}

type rawHit struct {
	category string
	rule     string
	encoding string
	offset   int
}

type chunkPart struct {
	index int
	path  string
	plain []byte
}

type parsedManifestRef struct {
	dir      string
	source   string
	manifest SnapshotManifest
}

func policyViolation(msg, hint string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentStorage,
		backend.ErrorCodePolicyViolation,
		msg,
		hint,
		intent.ErrValidation,
	)
}

// ScanBundle decompresses and scans all snapshot artifacts (checkpoint.img*, pages.img*,
// fs/*, rootfs/* and manifest.json) fail-closed. Returns backend.ErrPolicyViolation when
// any secret canary (raw, base64, base64url or hex encoded, including canaries split
// across chunked artifacts), provider credential or golden-snapshot gateway
// token/device key is found, or when size caps are exceeded.
func (s *SnapshotScanner) ScanBundle(ctx context.Context, bundle SnapshotBundle, opts ScanOptions) (SnapshotScanReport, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotScanReport{}, err
	}
	if len(bundle.Artifacts) == 0 {
		return SnapshotScanReport{}, policyViolation(
			"NT-09 violation: snapshot bundle contains zero artifacts to scan",
			"provide snapshot artifacts (checkpoint, pages, fs, rootfs, manifest.json) for scanning",
		)
	}

	isGolden := bundle.IsGoldenSnapshot || opts.IsGoldenSnapshot
	maxBytes := opts.MaxDecompressedBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedArtifactBytes
	}
	maxRaw := opts.MaxRawArtifactBytes
	if maxRaw <= 0 {
		maxRaw = DefaultMaxRawArtifactBytes
	}
	maxTotal := opts.MaxTotalDecompressedBytes
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalDecompressedBundleBytes
	}
	placeholderPrefixes := opts.AllowedPlaceholderPrefixes
	if len(placeholderPrefixes) == 0 {
		placeholderPrefixes = []string{"kc-ph-"}
	}

	decompressor := s.Decompressor
	if decompressor == nil {
		decompressor = ExecZstdDecompressor{}
	}

	report := SnapshotScanReport{
		SnapshotID:       bundle.SnapshotID,
		IsGoldenSnapshot: isGolden,
		PlaceholderHits:  make(map[string][]string),
	}

	// Deterministic artifact scan order.
	sortedArtifacts := slices.Clone(bundle.Artifacts)
	slices.SortFunc(sortedArtifacts, func(a, b SnapshotArtifact) int {
		return strings.Compare(a.Path, b.Path)
	})

	needles := buildCanaryNeedles(opts.Canaries)

	scannedPaths := make(map[string]struct{}, len(sortedArtifacts))
	var manifests []parsedManifestRef
	if bundle.Manifest != nil {
		manifests = append(manifests, parsedManifestRef{source: "bundle.Manifest", manifest: *bundle.Manifest})
	}
	chunkGroups := make(map[string][]chunkPart)
	nonManifestArtifacts := 0
	var totalPlain int64

	for _, art := range sortedArtifacts {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		normPath := normalizeArtifactPath(art.Path)
		section := classifyArtifactSection(normPath)
		if section != "manifest" {
			nonManifestArtifacts++
		}

		if int64(len(art.Data)) > maxRaw {
			return report, policyViolation(
				fmt.Sprintf("NT-09 violation: snapshot artifact %q raw size %d exceeds maximum permitted scan size (%d bytes)", normPath, len(art.Data), maxRaw),
				"inspect artifact size or increase ScanOptions.MaxRawArtifactBytes",
			)
		}

		remaining := maxTotal - totalPlain
		limit := min(maxBytes, remaining)
		if limit <= 0 {
			return report, policyViolation(
				fmt.Sprintf("NT-09 violation: snapshot bundle exceeded maximum total decompressed scan size (%d bytes)", maxTotal),
				"inspect bundle size or increase ScanOptions.MaxTotalDecompressedBytes",
			)
		}

		plain, layers, format, ateVersion, err := decodeArtifact(ctx, decompressor, normPath, art.Data, limit)
		if err != nil {
			return report, err
		}
		if int64(len(plain)) > limit {
			return report, policyViolation(
				fmt.Sprintf("NT-09 violation: snapshot artifact %q plain size %d exceeds remaining scan budget (%d bytes; per-artifact cap %d, bundle cap %d)",
					normPath, len(plain), limit, maxBytes, maxTotal),
				"inspect artifact size or increase ScanOptions.MaxDecompressedBytes / MaxTotalDecompressedBytes",
			)
		}
		totalPlain += int64(len(plain))

		if section == "manifest" && len(plain) > 0 {
			m, jerr := DecodeSnapshotManifestStrict(plain)
			if jerr != nil {
				return report, policyViolation(
					fmt.Sprintf("invalid snapshot manifest %q: %v", normPath, jerr),
					"verify snapshot manifest integrity",
				)
			}
			dir := path.Dir(normPath)
			if dir == "." {
				dir = ""
			}
			manifests = append(manifests, parsedManifestRef{dir: dir, source: normPath, manifest: m})
		}

		artResult := ArtifactScanResult{
			Path:              normPath,
			Section:           section,
			Format:            format,
			RawBytes:          len(art.Data),
			DecompressedBytes: len(plain),
			ATESPRSEVersion:   ateVersion,
		}

		// Record allowed placeholders (never treated as secret leaks).
		for _, match := range placeholderTokenRegex.FindAll(plain, -1) {
			tok := string(match)
			if isPlaceholder(tok, placeholderPrefixes) {
				artResult.PlaceholderMatches++
				if !slices.Contains(report.PlaceholderHits[tok], normPath) {
					report.PlaceholderHits[tok] = append(report.PlaceholderHits[tok], normPath)
				}
			}
		}

		seenRules := map[string]bool{}
		for _, h := range scanPlain(plain, needles, placeholderPrefixes, isGolden, nil) {
			seenRules[h.rule] = true
			report.Findings = append(report.Findings, SecretFinding{
				ArtifactPath:      normPath,
				ArtifactSection:   section,
				Category:          h.category,
				RuleName:          h.rule,
				Encoding:          h.encoding,
				Format:            format,
				DecompressedBytes: len(plain),
				Offset:            h.offset,
			})
			artResult.FindingCount++
		}
		// Defense in depth: also scan the raw bytes of every encoded layer (the stored
		// payload and each intermediate decompression), so content the decompressor
		// drops or never emits is still inspected.
		for li, layer := range layers {
			for _, h := range scanPlain(layer, needles, placeholderPrefixes, isGolden, nil) {
				if seenRules[h.rule] {
					continue
				}
				seenRules[h.rule] = true
				report.Findings = append(report.Findings, SecretFinding{
					ArtifactPath:      normPath,
					ArtifactSection:   section,
					Category:          h.category,
					RuleName:          h.rule,
					Encoding:          h.encoding,
					Format:            fmt.Sprintf("%s/encoded-layer-%d", format, li),
					DecompressedBytes: len(layer),
					Offset:            h.offset,
				})
				artResult.FindingCount++
			}
		}

		if base, idx, ok := chunkBase(normPath); ok {
			chunkGroups[base] = append(chunkGroups[base], chunkPart{index: idx, path: normPath, plain: plain})
		}

		report.Artifacts = append(report.Artifacts, artResult)
		report.ArtifactsScanned++
		scannedPaths[normPath] = struct{}{}
	}

	// Cross-chunk scan: stitch chunked artifacts (e.g. pages.img.0, pages.img.1) in index
	// order and report only matches that span a chunk boundary (in-chunk matches were
	// already reported above).
	groupNames := slices.Sorted(func(yield func(string) bool) {
		for k := range chunkGroups {
			if !yield(k) {
				return
			}
		}
	})
	for _, base := range groupNames {
		parts := chunkGroups[base]
		if len(parts) < 2 {
			continue
		}
		slices.SortFunc(parts, func(a, b chunkPart) int { return a.index - b.index })
		var stitched []byte
		boundaries := make([]int, 0, len(parts)-1)
		for i, p := range parts {
			if i > 0 {
				boundaries = append(boundaries, len(stitched))
			}
			stitched = append(stitched, p.plain...)
		}
		spans := func(start, end int) bool {
			for _, b := range boundaries {
				if start < b && end > b {
					return true
				}
			}
			return false
		}
		for _, h := range scanPlain(stitched, needles, placeholderPrefixes, isGolden, spans) {
			report.Findings = append(report.Findings, SecretFinding{
				ArtifactPath:      base + " (chunks)",
				ArtifactSection:   classifyArtifactSection(base),
				Category:          h.category,
				RuleName:          h.rule,
				Encoding:          h.encoding,
				Format:            "chunked",
				DecompressedBytes: len(stitched),
				Offset:            h.offset,
			})
		}
	}

	if opts.RequireCompleteManifest {
		if err := verifyManifests(manifests, scannedPaths, nonManifestArtifacts, bundle.Fidelity); err != nil {
			return report, err
		}
	}

	if len(report.Findings) > 0 {
		var parts []string
		for _, f := range report.Findings {
			parts = append(parts, fmt.Sprintf("%s[%s:%s]", f.ArtifactPath, f.Category, f.RuleName))
		}
		return report, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04/NT-09 violation: detected %d secret finding(s) in snapshot %q: %s",
				len(report.Findings), bundle.SnapshotID, strings.Join(parts, ", ")),
			"mediate provider credentials outside the sandbox and deliver per-actor gateway auth outside golden snapshots",
			intent.ErrValidation,
		)
	}

	report.Clean = true
	return report, nil
}

// decodeArtifact strips ATESPRSE framing and decompresses zstd payloads detected by
// ATESPRSE header, zstd frame magic bytes, or .zstd/.zst extension (fail closed when
// an extension claims zstd but the payload is not a valid stream). Every encoded layer
// is walked frame by frame first and rejected if it contains a skippable frame (which
// `zstd -dc` silently drops) or anything other than well-formed zstd frames. The
// encoded layers are returned so callers can scan their raw bytes too.
func decodeArtifact(ctx context.Context, d ZstdDecompressor, normPath string, raw []byte, limit int64) ([]byte, [][]byte, string, uint32, error) {
	ver, payload, hasHeader, err := ParseATESPRSEHeader(raw)
	if err != nil {
		return nil, nil, "", 0, err
	}
	if !hasHeader && !isZstdFrame(payload) && !hasZstdExt(normPath) {
		return raw, nil, "raw", 0, nil
	}
	var layers [][]byte
	cur := payload
	for layer := 0; ; layer++ {
		if layer >= maxNestedZstdLayers {
			return nil, nil, "", 0, policyViolation(
				fmt.Sprintf("NT-09 violation: snapshot artifact %q exceeds %d nested zstd layers", normPath, maxNestedZstdLayers),
				"verify snapshot artifact integrity",
			)
		}
		if werr := validateZstdFrames(cur); werr != nil {
			return nil, nil, "", 0, policyViolation(
				fmt.Sprintf("NT-09 violation: snapshot artifact %q layer %d is not a clean zstd stream: %v", normPath, layer, werr),
				"snapshot artifacts must contain only standard zstd frames (no skippable frames or trailing data)",
			)
		}
		layers = append(layers, cur)
		out, derr := d.Decompress(ctx, cur, limit)
		if derr != nil {
			return nil, nil, "", 0, fmt.Errorf("decompress snapshot artifact %q: %w", normPath, derr)
		}
		if int64(len(out)) > limit {
			return nil, nil, "", 0, policyViolation(
				fmt.Sprintf("NT-09 violation: decompressed snapshot artifact %q exceeded maximum permitted scan size (%d bytes)", normPath, limit),
				"inspect artifact size or increase ScanOptions.MaxDecompressedBytes",
			)
		}
		cur = out
		if !isZstdFrame(cur) {
			break
		}
	}
	format := "zstd"
	if hasHeader {
		format = "ATESPRSE+zstd"
	}
	return cur, layers, format, ver, nil
}

// validateZstdFrames walks b as a sequence of zstd frames (RFC 8878) and fails on
// skippable frames, reserved block types, truncation, or non-frame trailing data.
func validateZstdFrames(b []byte) error {
	if len(b) == 0 {
		return errors.New("empty zstd stream")
	}
	off := 0
	for off < len(b) {
		if len(b)-off < 4 {
			return errors.New("truncated frame magic")
		}
		m := b[off : off+4]
		if m[0]&0xF0 == 0x50 && m[1] == 0x2a && m[2] == 0x4d && m[3] == 0x18 {
			return fmt.Errorf("skippable frame at offset %d is forbidden", off)
		}
		if !(m[0] == 0x28 && m[1] == 0xb5 && m[2] == 0x2f && m[3] == 0xfd) {
			return fmt.Errorf("non-zstd data at offset %d", off)
		}
		off += 4
		if off >= len(b) {
			return errors.New("truncated frame header")
		}
		fhd := b[off]
		off++
		if fhd&0x08 != 0 {
			return errors.New("reserved frame header bit set")
		}
		single := fhd&0x20 != 0
		if !single {
			off++ // window descriptor
		}
		off += [4]int{0, 1, 2, 4}[fhd&0x03]
		fcs := [4]int{0, 2, 4, 8}[fhd>>6]
		if fhd>>6 == 0 && single {
			fcs = 1
		}
		off += fcs
		for {
			if off+3 > len(b) {
				return errors.New("truncated block header")
			}
			h := int(b[off]) | int(b[off+1])<<8 | int(b[off+2])<<16
			off += 3
			size := h >> 3
			switch (h >> 1) & 0x3 {
			case 0, 2:
				off += size
			case 1:
				off++
			default:
				return errors.New("reserved block type")
			}
			if off > len(b) {
				return errors.New("truncated block")
			}
			if h&1 == 1 {
				break
			}
		}
		if fhd&0x04 != 0 {
			off += 4
		}
		if off > len(b) {
			return errors.New("truncated content checksum")
		}
	}
	return nil
}

// isZstdFrame reports whether b starts with a Zstandard frame or skippable frame magic.
func isZstdFrame(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd {
		return true
	}
	return b[0]&0xF0 == 0x50 && b[1] == 0x2a && b[2] == 0x4d && b[3] == 0x18
}

func hasZstdExt(p string) bool {
	lower := strings.ToLower(p)
	if strings.HasSuffix(lower, ".zstd") || strings.HasSuffix(lower, ".zst") {
		return true
	}
	if m := chunkSuffixRegex.FindStringSubmatch(lower); m != nil {
		return strings.HasSuffix(m[1], ".zstd") || strings.HasSuffix(m[1], ".zst")
	}
	return false
}

func stripCompressionExt(p string) string {
	lower := strings.ToLower(p)
	switch {
	case strings.HasSuffix(lower, ".zstd"):
		return p[:len(p)-len(".zstd")]
	case strings.HasSuffix(lower, ".zst"):
		return p[:len(p)-len(".zst")]
	}
	return p
}

// chunkBase returns the logical artifact name for chunked artifacts such as
// pages.img.0, pages.img.1.zstd or pages.img.zst.part2.
func chunkBase(normPath string) (string, int, bool) {
	p := stripCompressionExt(normPath)
	m := chunkSuffixRegex.FindStringSubmatch(p)
	if m == nil {
		return "", 0, false
	}
	idx := 0
	for _, c := range m[2] {
		idx = idx*10 + int(c-'0')
	}
	return stripCompressionExt(m[1]), idx, true
}

// buildCanaryNeedles expands every canary into raw, base64 (std/url, all three byte
// alignments so canaries embedded mid-stream are still found) and hex variants.
func buildCanaryNeedles(canaries map[string]string) []canaryNeedle {
	names := make([]string, 0, len(canaries))
	for k := range canaries {
		names = append(names, k)
	}
	slices.Sort(names)

	var out []canaryNeedle
	for _, name := range names {
		val := canaries[name]
		if val == "" {
			continue
		}
		seen := map[string]struct{}{}
		add := func(enc string, n []byte) {
			if len(n) == 0 {
				return
			}
			if _, dup := seen[string(n)]; dup {
				return
			}
			seen[string(n)] = struct{}{}
			out = append(out, canaryNeedle{name: name, encoding: enc, needle: n})
		}
		add("raw", []byte(val))
		for _, e := range []struct {
			name string
			enc  *base64.Encoding
		}{{"base64", base64.RawStdEncoding}, {"base64url", base64.RawURLEncoding}} {
			for _, frag := range alignedBase64Fragments(e.enc, []byte(val)) {
				add(e.name, frag)
			}
		}
		add("hex", []byte(hex.EncodeToString([]byte(val))))
		add("hex", []byte(strings.ToUpper(hex.EncodeToString([]byte(val)))))
	}
	return out
}

// alignedBase64Fragments returns, for each of the 3 possible byte alignments of val
// inside a larger base64 stream, the encoded substring that depends only on val's bytes.
func alignedBase64Fragments(enc *base64.Encoding, val []byte) [][]byte {
	var frags [][]byte
	for k := 0; k < 3; k++ {
		buf := make([]byte, k+len(val))
		copy(buf[k:], val)
		encoded := enc.EncodeToString(buf)
		full := ((k + len(val)) / 3) * 4
		skip := []int{0, 2, 3}[k]
		if full > len(encoded) {
			full = len(encoded)
		}
		if full-skip < minEncodedCanaryNeedleLen {
			continue
		}
		frags = append(frags, []byte(encoded[skip:full]))
	}
	return frags
}

// scanPlain runs canary and regex rules over plain. When accept is non-nil, only
// matches for which accept(start, end) is true are reported. At most one hit per
// canary name and per rule is returned. Placeholder captures are skipped individually
// so a placeholder earlier in the stream never masks a later real secret.
func scanPlain(plain []byte, needles []canaryNeedle, placeholderPrefixes []string, isGolden bool, accept func(start, end int) bool) []rawHit {
	ok := func(s, e int) bool { return accept == nil || accept(s, e) }
	var hits []rawHit

	reported := map[string]bool{}
	for _, n := range needles {
		if reported[n.name] {
			continue
		}
		for from := 0; from <= len(plain)-len(n.needle); {
			i := bytes.Index(plain[from:], n.needle)
			if i < 0 {
				break
			}
			start := from + i
			if ok(start, start+len(n.needle)) {
				hits = append(hits, rawHit{category: "canary", rule: "canary:" + n.name, encoding: n.encoding, offset: start})
				reported[n.name] = true
				break
			}
			from = start + 1
		}
	}

	rules := providerSecretRules
	if isGolden {
		rules = append(slices.Clone(providerSecretRules), goldenSnapshotForbiddenRules...)
	}
	for _, rule := range rules {
		if off, found := firstNonPlaceholderMatch(rule.regex, plain, placeholderPrefixes, ok); found {
			hits = append(hits, rawHit{category: rule.category, rule: rule.name, offset: off})
		}
	}
	return hits
}

func firstNonPlaceholderMatch(re *regexp.Regexp, plain []byte, placeholderPrefixes []string, accept func(start, end int) bool) (int, bool) {
	for _, loc := range re.FindAllSubmatchIndex(plain, -1) {
		if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] &&
			isPlaceholder(string(plain[loc[2]:loc[3]]), placeholderPrefixes) {
			continue
		}
		if accept != nil && !accept(loc[0], loc[1]) {
			continue
		}
		return loc[0], true
	}
	return 0, false
}

func verifyManifests(manifests []parsedManifestRef, scanned map[string]struct{}, nonManifestArtifacts int, bundleFidelity substrate.SnapshotFidelity) error {
	if len(manifests) == 0 {
		return policyViolation(
			"NT-09 violation: RequireCompleteManifest=true but manifest.json is missing from snapshot bundle",
			"include manifest.json and all declared snapshotFiles in the scan bundle",
		)
	}
	fidelityNeedsFiles := bundleFidelity != "" && bundleFidelity != substrate.SnapshotFidelityNone
	for _, ref := range manifests {
		m := ref.manifest
		declared := append(slices.Clone(m.SnapshotFiles), m.DataSnapshotFiles...)
		mfid := strings.ToLower(strings.TrimSpace(m.Fidelity))
		if len(declared) == 0 && (nonManifestArtifacts > 0 || fidelityNeedsFiles || (mfid != "" && mfid != "none")) {
			return policyViolation(
				fmt.Sprintf("NT-09 violation: manifest %q declares zero snapshotFiles/dataSnapshotFiles for a non-empty snapshot", ref.source),
				"regenerate manifest.json so every uploaded snapshot artifact is declared",
			)
		}
		for _, decl := range declared {
			nd := normalizeArtifactPath(decl)
			if nd == "" || strings.HasPrefix(strings.TrimSpace(decl), "/") || slices.Contains(strings.Split(nd, "/"), "..") {
				return policyViolation(
					fmt.Sprintf("NT-09 violation: manifest %q declares invalid artifact path %q", ref.source, decl),
					"manifest artifact paths must be relative without traversal",
				)
			}
			artifactPath := nd
			if ref.dir != "" {
				artifactPath = ref.dir + "/" + nd
			}
			_, found := scanned[artifactPath]
			// A logical name may refer to a zstd encoding of that artifact. An
			// explicit compression extension identifies the exact stored path.
			if !found && !hasZstdExt(artifactPath) {
				_, zstd := scanned[artifactPath+".zstd"]
				_, zst := scanned[artifactPath+".zst"]
				found = zstd || zst
			}
			if !found {
				return policyViolation(
					fmt.Sprintf("NT-09 violation: manifest %q declares artifact %q which was not scanned", ref.source, nd),
					"download and scan every artifact listed in manifest.json snapshotFiles and dataSnapshotFiles",
				)
			}
		}
	}
	return nil
}

func normalizeArtifactPath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return p
}

func classifyArtifactSection(normPath string) string {
	lower := strings.ToLower(normPath)
	switch {
	case lower == "manifest.json" || strings.HasSuffix(lower, "/manifest.json"):
		return "manifest"
	case strings.HasPrefix(lower, "fs/"):
		return "fs"
	case strings.HasPrefix(lower, "rootfs/"):
		return "rootfs"
	case strings.HasPrefix(lower, "checkpoint.") || strings.Contains(lower, "/checkpoint."):
		return "checkpoint"
	case strings.HasPrefix(lower, "pages") || strings.Contains(lower, "/pages"):
		return "pages"
	default:
		return "other"
	}
}

func hasAnyPrefix(val string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(val, p) {
			return true
		}
	}
	return false
}

func containsSecretValue(val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	b := []byte(val)
	for _, rule := range providerSecretRules {
		if _, found := firstNonPlaceholderMatch(rule.regex, b, []string{"kc-ph-"}, nil); found {
			return true
		}
	}
	return false
}
