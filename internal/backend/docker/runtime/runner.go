package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	identifierRegex  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	sandboxNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`)
	sha256RefRegex   = regexp.MustCompile(`^[a-zA-Z0-9][^\s\x00-\x1f\x7f@]*@sha256:[0-9a-f]{64}$`)
)

// CommandSpec describes an explicit argv-slice process invocation.
// Shell interpreters and shell command strings are strictly prohibited (C-01).
type CommandSpec struct {
	Bin   string
	Args  []string
	Stdin []byte
	Env   []string
	Dir   string
}

// CommandResult captures stdout, stderr, and exit code from a CommandRunner execution.
type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// CommandRunner executes external binaries via argv slices without shell interpolation.
type CommandRunner interface {
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
}

// ExecCommandRunner implements CommandRunner using os/exec.CommandContext directly.
type ExecCommandRunner struct{}

// Run executes spec.Bin with spec.Args directly via exec.CommandContext.
// It rejects shell binaries and shell -c wrappers fail-closed (C-01).
func (r *ExecCommandRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	bin, err := validateCommandSpec(spec)
	if err != nil {
		return CommandResult{}, err
	}

	cmd := exec.CommandContext(ctx, bin, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	if len(spec.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	res := CommandResult{
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		ExitCode: 0,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}
	return res, nil
}

func validateCommandSpec(spec CommandSpec) (string, error) {
	bin := strings.TrimSpace(spec.Bin)
	if bin == "" {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"command binary must not be empty",
			"specify an explicit executable binary",
			intent.ErrValidation,
		)
	}
	if strings.ContainsAny(bin, "\x00\n\r") {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"command binary contains control characters",
			"provide a clean executable path",
			intent.ErrValidation,
		)
	}
	base := strings.ToLower(filepath.Base(bin))
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh":
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("shell execution (%q) is forbidden (C-01)", base),
			"invoke binaries directly with argv slices",
			intent.ErrValidation,
		)
	}
	for _, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				"command argument contains NUL byte",
				"sanitize command arguments",
				intent.ErrValidation,
			)
		}
	}
	return bin, nil
}

// HostProber abstracts host OS, binary lookup, and hardware virtualization inspection.
type HostProber interface {
	OS() string
	Arch() string
	LookPath(bin string) (string, error)
	CheckVirtualization(ctx context.Context) (supported bool, detail string, err error)
}

// DefaultHostProber inspects the live local host using OS-native mechanisms.
type DefaultHostProber struct {
	Runner CommandRunner
}

// OS returns runtime.GOOS.
func (p DefaultHostProber) OS() string { return runtime.GOOS }

// Arch returns runtime.GOARCH.
func (p DefaultHostProber) Arch() string { return runtime.GOARCH }

// LookPath resolves bin in PATH.
func (p DefaultHostProber) LookPath(bin string) (string, error) {
	return exec.LookPath(bin)
}

// CheckVirtualization verifies hardware virtualization support:
//   - darwin: sysctl -n kern.hv_support == "1" (Apple Silicon Apple Virtualization)
//   - linux:  /dev/kvm character device exists and is accessible
func (p DefaultHostProber) CheckVirtualization(ctx context.Context) (bool, string, error) {
	switch p.OS() {
	case "darwin":
		runner := p.Runner
		if runner == nil {
			runner = &ExecCommandRunner{}
		}
		res, err := runner.Run(ctx, CommandSpec{
			Bin:  "sysctl",
			Args: []string{"-n", "kern.hv_support"},
		})
		val := strings.TrimSpace(string(res.Stdout))
		if err != nil {
			return false, strings.TrimSpace(string(res.Stderr)), err
		}
		if val != "1" {
			return false, fmt.Sprintf("kern.hv_support=%q (want 1)", val), nil
		}
		return true, "kern.hv_support=1", nil
	case "linux":
		info, err := os.Stat("/dev/kvm")
		if err != nil {
			return false, "/dev/kvm unavailable", err
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			return false, "/dev/kvm is not a character device", nil
		}
		f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
		if err != nil {
			return false, "/dev/kvm not accessible (check kvm group permissions)", err
		}
		_ = f.Close()
		return true, "/dev/kvm accessible", nil
	default:
		return false, fmt.Sprintf("unsupported host OS %q", p.OS()), nil
	}
}

// ValidateIdentifier validates a workload identifier segment against a strict
// alphanumeric/hyphen regex with no shell metacharacters or path traversal tokens.
func ValidateIdentifier(label, value string) error {
	if !identifierRegex.MatchString(value) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match %s", label, value, identifierRegex.String()),
			fmt.Sprintf("use a valid RFC 1123 identifier for %s", label),
			intent.ErrValidation,
		)
	}
	return nil
}

// ValidateSandboxName validates an sbx sandbox name against strict CLI rules and C-01.
func ValidateSandboxName(name string) error {
	if name == "default" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"sandbox name \"default\" is reserved by sbx",
			"choose a non-reserved workload name",
			intent.ErrValidation,
		)
	}
	if len(name) < 2 || len(name) > 63 || !sandboxNameRegex.MatchString(name) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid sandbox name %q: must be 2..63 lowercase alphanumeric/hyphen characters", name),
			"use lowercase letters, digits, and hyphens for workload names",
			intent.ErrValidation,
		)
	}
	return nil
}

// SandboxNameForRef derives a deterministic, strictly validated sbx sandbox name
// from a WorkloadRef.
func SandboxNameForRef(ref backend.WorkloadRef) (string, error) {
	if err := ref.Validate(); err != nil {
		return "", err
	}
	if err := ValidateIdentifier("workload.name", ref.Name); err != nil {
		return "", err
	}
	raw := "kubeclaw-" + strings.ToLower(ref.Name)
	if ref.Namespace != "" {
		if err := ValidateIdentifier("workload.namespace", ref.Namespace); err != nil {
			return "", err
		}
		raw = "kubeclaw-" + strings.ToLower(ref.Namespace) + "-" + strings.ToLower(ref.Name)
	}
	if len(raw) > 63 {
		sum := sha256.Sum256([]byte(raw))
		suffix := hex.EncodeToString(sum[:4])
		prefix := strings.TrimRight(raw[:63-1-len(suffix)], "-")
		raw = prefix + "-" + suffix
	}
	if err := ValidateSandboxName(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ValidateHostDir ensures a host mount directory is an explicit, clean, non-root
// absolute path without mount delimiter (':') or control characters.
func ValidateHostDir(label, dir string) error {
	if strings.TrimSpace(dir) == "" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not be empty", label),
			fmt.Sprintf("configure an explicit absolute host directory for %s", label),
			intent.ErrValidation,
		)
	}
	if strings.ContainsAny(dir, ":\x00\n\r") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q contains forbidden characters (':' or control chars)", label, dir),
			"use a clean directory path without colons or control characters",
			intent.ErrValidation,
		)
	}
	if !filepath.IsAbs(dir) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q must be an absolute path", label, dir),
			"provide an absolute host directory path",
			intent.ErrValidation,
		)
	}
	cleaned := filepath.Clean(dir)
	if cleaned == "/" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not mount host root '/'", label),
			"provide a dedicated workload subdirectory",
			intent.ErrValidation,
		)
	}
	for _, seg := range strings.Split(dir, string(filepath.Separator)) {
		if seg == ".." {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s %q must not contain parent traversal segments", label, dir),
				"use a canonical absolute path",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// ValidateDigestPinnedRef enforces immutable @sha256: pinning and forbids :latest (C-10).
func ValidateDigestPinnedRef(label, ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not be empty", label),
			"configure a digest-pinned image or kit reference",
			intent.ErrValidation,
		)
	}
	namePart := trimmed
	if idx := strings.Index(trimmed, "@"); idx >= 0 {
		namePart = trimmed[:idx]
	}
	if strings.HasSuffix(strings.ToLower(namePart), ":latest") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q uses forbidden :latest tag (C-10)", label, trimmed),
			"pin the artifact by version and immutable @sha256: digest",
			intent.ErrValidation,
		)
	}
	if !sha256RefRegex.MatchString(trimmed) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q must be pinned by immutable @sha256:<64-hex> digest (C-10)", label, trimmed),
			"append @sha256:... digest from docs/roadmap/COMPATIBILITY.md",
			intent.ErrValidation,
		)
	}
	return nil
}

// ValidateCustomKitPath validates and cleans a local v3 kit directory or .zip path,
// rejecting flag injection (leading '-'), remote scheme/OCI refs (':'), '..' traversal,
// and control characters (C-01, C-10).
func ValidateCustomKitPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"customKitPath must not be empty",
			"provide an absolute or ./ relative local v3 kit directory or .zip path",
			intent.ErrValidation,
		)
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b < 0x20 || b == 0x7f {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				"customKitPath contains control characters",
				"provide a clean local filesystem path",
				intent.ErrValidation,
			)
		}
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("customKitPath %q must not start with '-' (C-01)", trimmed),
			"provide an absolute or ./ relative local v3 kit path",
			intent.ErrValidation,
		)
	}
	if strings.ContainsRune(trimmed, ':') {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("customKitPath %q must not contain ':' (remote kit/OCI refs must use digest-pinned KitRef)", trimmed),
			"use KitRef with @sha256: for remote kits or a clean local path for CustomKitPath",
			intent.ErrValidation,
		)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("customKitPath %q must not contain '..' parent traversal segments", trimmed),
				"use a canonical local kit path",
				intent.ErrValidation,
			)
		}
	}
	if filepath.IsAbs(trimmed) {
		cleaned := filepath.Clean(trimmed)
		if cleaned == "/" {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				"customKitPath must not be host root '/'",
				"provide a specific local v3 kit directory or .zip file",
				intent.ErrValidation,
			)
		}
		return cleaned, nil
	}
	if strings.HasPrefix(trimmed, "./") {
		rest := filepath.Clean(strings.TrimPrefix(trimmed, "./"))
		if rest == "." || rest == ".." || strings.HasPrefix(rest, "../") || strings.HasPrefix(rest, "-") {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("customKitPath %q must reference a valid local kit path", trimmed),
				"provide a local v3 kit directory or .zip path such as ./my-kit",
				intent.ErrValidation,
			)
		}
		return "./" + rest, nil
	}
	return "", backend.NewError(
		intent.TargetLocal,
		backend.ComponentRuntime,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("customKitPath %q must be an absolute path or explicit './' local path", trimmed),
		"prefix relative local kit paths with './' or use an absolute path",
		intent.ErrValidation,
	)
}
