package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const maxSecretScanFileBytes = 10 << 20 // 10 MiB cap for local metadata scanning.

type secretPatternRule struct {
	name    string
	pattern *regexp.Regexp
}

var secretPatternRules = []secretPatternRule{
	{
		name:    "anthropic-api-key",
		pattern: regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`),
	},
	{
		name:    "openai-api-key",
		pattern: regexp.MustCompile(`sk-(?:proj|svcacct)-[A-Za-z0-9_-]{12,}|\bsk-[A-Za-z0-9]{20,}\b`),
	},
	{
		name:    "github-token",
		pattern: regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`),
	},
	{
		name:    "aws-access-key",
		pattern: regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
	},
	{
		name:    "slack-token",
		pattern: regexp.MustCompile(`xox[bporas]-[A-Za-z0-9-]{10,}`),
	},
	{
		name:    "google-api-key",
		pattern: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
	},
	{
		name:    "tailscale-key",
		pattern: regexp.MustCompile(`tskey-(?:auth|api)-[A-Za-z0-9_-]{10,}`),
	},
	{
		name:    "private-key-pem",
		pattern: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		name:    "bearer-token",
		pattern: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{12,})`),
	},
	{
		name:    "secret-json-field",
		pattern: regexp.MustCompile(`(?i)"(?:api_?key|secret_?key|access_?token|auth_?token|private_?key|password|client_?secret|gateway_?token)"\s*:\s*"([^"]{6,})"`),
	},
}

// AtomicWriteFile writes data to path using the tear-free write -> fsync -> close -> rename
// pattern proven on virtiofs in W0-P07. The temporary file is created in the same directory
// as path so os.Rename is atomic within the same filesystem.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"atomic write target path must not be empty",
			"provide a valid destination file path",
			intent.ErrValidation,
		)
	}
	if strings.ContainsAny(path, "\x00\n\r") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"atomic write target path contains control characters",
			"provide a clean file path",
			intent.ErrValidation,
		)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("atomic write path %q must not contain '..' segments", path),
				"use a canonical file path",
				intent.ErrValidation,
			)
		}
	}
	if perm == 0 {
		perm = 0o600
	}

	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".kubeclaw-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
	}

	written := 0
	for written < len(data) {
		n, werr := tmpFile.Write(data[written:])
		written += n
		if werr != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("write temp file %q: %w", tmpPath, werr)
		}
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("fsync temp file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file %q to %q: %w", tmpPath, path, err)
	}
	cleanupTmp = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("fsync parent directory %q: %w", dir, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()

	if err := d.Sync(); err != nil {
		// Some filesystems (e.g. virtual mounts) reject directory fsync with EINVAL/ENOTSUP.
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EBADF) {
			return nil
		}
		return err
	}
	return nil
}

// ScanZeroSecrets inspects data for plaintext credential or key patterns while
// permitting non-secret mediated placeholders (kc-ph-*). Errors never include the
// matched secret value.
func ScanZeroSecrets(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	text := string(data)
	for _, rule := range secretPatternRules {
		matches := rule.pattern.FindAllStringSubmatch(text, -1)
		for _, m := range matches {
			val := m[0]
			if len(m) > 1 && m[1] != "" {
				val = m[1]
			}
			if isAllowedPlaceholderValue(val) {
				continue
			}
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentStorage,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("persisted local storage metadata matched secret hygiene rule %q (C-04)", rule.name),
				"remove plaintext credentials from persisted metadata and use mediated placeholders (kc-ph-*)",
				backend.ErrPolicyViolation,
			)
		}
	}
	return nil
}

func isAllowedPlaceholderValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "kc-ph-") {
		return true
	}
	lower := strings.ToLower(trimmed)
	return lower == "redacted" || lower == "<redacted>" || lower == "placeholder"
}

// ScanFileZeroSecrets reads path (up to 10 MiB) and verifies it contains no plaintext secrets.
func ScanFileZeroSecrets(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %q for secret scan: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("refusing to scan symlink %q during zero-secrets check", path),
			"remove unexpected symlink from managed storage metadata",
			backend.ErrPolicyViolation,
		)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > maxSecretScanFileBytes {
		return fmt.Errorf("file %q exceeds %d byte secret scan limit", path, maxSecretScanFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %q for secret scan: %w", path, err)
	}
	return ScanZeroSecrets(data)
}

// ScanDirectoryZeroSecrets walks regular files under root and verifies zero plaintext secrets.
func ScanDirectoryZeroSecrets(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		return ScanFileZeroSecrets(path)
	})
}
