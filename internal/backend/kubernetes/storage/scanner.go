package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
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
	SandboxClass      string   `json:"sandboxClass"`
	Atespace          string   `json:"atespace"`
	ActorName         string   `json:"actorName"`
	ActorUID          string   `json:"actorUid"`
	ActorTemplateName string   `json:"actorTemplateName"`
	SnapshotFiles     []string `json:"snapshotFiles"`
	DataSnapshotFiles []string `json:"dataSnapshotFiles"`
	Fidelity          string   `json:"fidelity"`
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

	// RequireCompleteManifest fails closed if manifest.json lists snapshotFiles that
	// are absent from SnapshotBundle.Artifacts.
	RequireCompleteManifest bool

	// MaxDecompressedBytes overrides DefaultMaxDecompressedArtifactBytes per artifact.
	MaxDecompressedBytes int64
}

// SecretFinding describes one detected secret or forbidden auth artifact without ever
// exposing the raw secret material.
type SecretFinding struct {
	ArtifactPath      string
	ArtifactSection   string
	Category          string
	RuleName          string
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
		{name: "anthropic-api-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`)},
		{name: "openai-proj-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bsk-proj-[a-z0-9_-]{8,}`)},
		{name: "openai-live-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bsk-live-[a-z0-9_-]{8,}`)},
		{name: "openai-sk-key", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`)},
		{name: "github-pat-classic", category: "provider-secret", regex: regexp.MustCompile(`\bghp_[A-Za-z0-9]{16,}`)},
		{name: "github-oauth-token", category: "provider-secret", regex: regexp.MustCompile(`\bgho_[A-Za-z0-9]{16,}`)},
		{name: "github-pat-fine", category: "provider-secret", regex: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`)},
		{name: "slack-token", category: "provider-secret", regex: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`)},
		{name: "google-api-key", category: "provider-secret", regex: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`)},
		{name: "aws-access-key", category: "provider-secret", regex: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{name: "tailscale-auth-key", category: "provider-secret", regex: regexp.MustCompile(`\btskey-auth-[A-Za-z0-9_-]{8,}`)},
		{name: "pem-private-key", category: "private-key", regex: regexp.MustCompile(`(?i)BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY`)},
		{name: "bearer-token", category: "provider-secret", regex: regexp.MustCompile(`(?i)\bbearer\s+([a-z0-9._-]{12,})`)},
	}

	goldenSnapshotForbiddenRules = []secretPatternRule{
		{
			name:     "shared-openclaw-gateway-token-env",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?i)OPENCLAW_GATEWAY_TOKEN\s*=\s*([^\s"'\\` + "`" + `\x00]+)`),
		},
		{
			name:     "shared-openclaw-gateway-token-json",
			category: "golden-gateway-token",
			regex:    regexp.MustCompile(`(?i)\\?"(?:OPENCLAW_GATEWAY_TOKEN|gatewayToken|gateway_token)\\?"\s*:\s*\\?"([^"\\]+)\\?"`),
		},
		{
			name:     "shared-device-private-key",
			category: "golden-device-key",
			regex:    regexp.MustCompile(`(?i)\\?"?(?:OPENCLAW_DEVICE_PRIVATE_KEY|devicePrivateKey|ed25519_private_key)\\?"?\s*[:=]\s*\\?["']?([^\s"'\\` + "`" + `\x00]+)`),
		},
	}

	placeholderTokenRegex = regexp.MustCompile(`\bkc-ph-[a-zA-Z0-9_-]+\b`)
)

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

// ScanBundle decompresses and scans all snapshot artifacts (checkpoint.img*, pages.img*,
// fs/*, rootfs/*, manifest.json) fail-closed. Returns backend.ErrPolicyViolation when
// any secret canary, provider credential, or golden-snapshot gateway token/device key is found.
func (s *SnapshotScanner) ScanBundle(ctx context.Context, bundle SnapshotBundle, opts ScanOptions) (SnapshotScanReport, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotScanReport{}, err
	}
	if len(bundle.Artifacts) == 0 {
		return SnapshotScanReport{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"NT-09 violation: snapshot bundle contains zero artifacts to scan",
			"provide snapshot artifacts (checkpoint, pages, fs, rootfs, manifest.json) for scanning",
			intent.ErrValidation,
		)
	}

	isGolden := bundle.IsGoldenSnapshot || opts.IsGoldenSnapshot
	maxBytes := opts.MaxDecompressedBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedArtifactBytes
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
		Clean:            true,
		PlaceholderHits:  make(map[string][]string),
	}

	// Deterministic artifact scan order.
	sortedArtifacts := slices.Clone(bundle.Artifacts)
	slices.SortFunc(sortedArtifacts, func(a, b SnapshotArtifact) int {
		return strings.Compare(a.Path, b.Path)
	})

	// Sort canary names for deterministic finding order.
	canaryNames := make([]string, 0, len(opts.Canaries))
	for k := range opts.Canaries {
		canaryNames = append(canaryNames, k)
	}
	slices.Sort(canaryNames)

	scannedPaths := make(map[string]struct{}, len(sortedArtifacts))
	var parsedManifest *SnapshotManifest
	if bundle.Manifest != nil {
		mCopy := *bundle.Manifest
		parsedManifest = &mCopy
	}

	for _, art := range sortedArtifacts {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		normPath := normalizeArtifactPath(art.Path)
		section := classifyArtifactSection(normPath)
		scannedPaths[normPath] = struct{}{}
		scannedPaths[strings.TrimSuffix(normPath, ".zstd")] = struct{}{}

		plain := art.Data
		format := "raw"
		var ateVersion uint32

		ver, payload, hasHeader, err := ParseATESPRSEHeader(art.Data)
		if err != nil {
			return report, err
		}
		if hasHeader || strings.HasSuffix(strings.ToLower(normPath), ".zstd") {
			ateVersion = ver
			decompressed, derr := decompressor.Decompress(ctx, payload, maxBytes)
			if derr != nil {
				return report, fmt.Errorf("decompress snapshot artifact %q: %w", normPath, derr)
			}
			plain = decompressed
			if hasHeader {
				format = "ATESPRSE+zstd"
			} else {
				format = "zstd"
			}
		}

		if normPath == "manifest.json" && len(plain) > 0 {
			var m SnapshotManifest
			if jerr := json.Unmarshal(plain, &m); jerr != nil {
				return report, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentStorage,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("invalid snapshot manifest.json: %v", jerr),
					"verify snapshot manifest integrity",
					intent.ErrValidation,
				)
			}
			parsedManifest = &m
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
			if hasAnyPrefix(tok, placeholderPrefixes) {
				artResult.PlaceholderMatches++
				if !slices.Contains(report.PlaceholderHits[tok], normPath) {
					report.PlaceholderHits[tok] = append(report.PlaceholderHits[tok], normPath)
				}
			}
		}

		// 1. Canary scan (exact byte match; raw value never exposed).
		for _, cname := range canaryNames {
			needle := opts.Canaries[cname]
			if needle == "" {
				continue
			}
			if idx := bytes.Index(plain, []byte(needle)); idx >= 0 {
				report.Findings = append(report.Findings, SecretFinding{
					ArtifactPath:      normPath,
					ArtifactSection:   section,
					Category:          "canary",
					RuleName:          "canary:" + cname,
					Format:            format,
					DecompressedBytes: len(plain),
					Offset:            idx,
				})
				artResult.FindingCount++
			}
		}

		// 2. Provider secret & private-key pattern scan.
		for _, rule := range providerSecretRules {
			loc := rule.regex.FindSubmatchIndex(plain)
			if loc == nil {
				continue
			}
			// For bearer-token, ignore non-secret placeholder values (e.g. "Bearer kc-ph-0000").
			if rule.name == "bearer-token" && len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
				captured := string(plain[loc[2]:loc[3]])
				if hasAnyPrefix(captured, placeholderPrefixes) {
					continue
				}
			}
			report.Findings = append(report.Findings, SecretFinding{
				ArtifactPath:      normPath,
				ArtifactSection:   section,
				Category:          rule.category,
				RuleName:          rule.name,
				Format:            format,
				DecompressedBytes: len(plain),
				Offset:            loc[0],
			})
			artResult.FindingCount++
		}

		// 3. Golden-snapshot-specific shared gateway token / device private key scan (C-04).
		if isGolden {
			for _, rule := range goldenSnapshotForbiddenRules {
				loc := rule.regex.FindSubmatchIndex(plain)
				if loc == nil {
					continue
				}
				if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
					captured := string(plain[loc[2]:loc[3]])
					if hasAnyPrefix(captured, placeholderPrefixes) {
						continue
					}
				}
				report.Findings = append(report.Findings, SecretFinding{
					ArtifactPath:      normPath,
					ArtifactSection:   section,
					Category:          rule.category,
					RuleName:          rule.name,
					Format:            format,
					DecompressedBytes: len(plain),
					Offset:            loc[0],
				})
				artResult.FindingCount++
			}
		}

		report.Artifacts = append(report.Artifacts, artResult)
		report.ArtifactsScanned++
	}

	if opts.RequireCompleteManifest {
		if parsedManifest == nil {
			return report, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				"NT-09 violation: RequireCompleteManifest=true but manifest.json is missing from snapshot bundle",
				"include manifest.json and all declared snapshotFiles in the scan bundle",
				intent.ErrValidation,
			)
		}
		for _, decl := range parsedManifest.SnapshotFiles {
			normDecl := normalizeArtifactPath(decl)
			if _, ok := scannedPaths[normDecl]; !ok {
				if _, okZ := scannedPaths[normDecl+".zstd"]; !okZ {
					return report, backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentStorage,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("NT-09 violation: manifest.json declares artifact %q which was not scanned", normDecl),
						"download and scan every artifact listed in manifest.json snapshotFiles",
						intent.ErrValidation,
					)
				}
			}
		}
	}

	if len(report.Findings) > 0 {
		report.Clean = false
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

	return report, nil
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
		loc := rule.regex.FindSubmatchIndex(b)
		if loc == nil {
			continue
		}
		if rule.name == "bearer-token" && len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
			if strings.HasPrefix(string(b[loc[2]:loc[3]]), "kc-ph-") {
				continue
			}
		}
		return true
	}
	return false
}
