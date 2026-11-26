package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// PathValidationOptions configures host path over-mount and symlink-escape validation.
type PathValidationOptions struct {
	// BaseRoot optionally requires the symlink-resolved path to remain strictly inside
	// the symlink-resolved BaseRoot directory.
	BaseRoot string

	// HomeDir optionally overrides the resolved user home directory for $HOME / ~/.ssh
	// protection checks (defaults to os.UserHomeDir() and $HOME).
	HomeDir string
}

// exactForbiddenDirs are host directories that must never be bind-mounted directly into a sandbox.
var exactForbiddenDirs = []string{
	"/",
	"/Users",
	"/home",
	"/etc",
	"/private/etc",
	"/var",
	"/private/var",
	"/System",
	"/Library",
	"/usr",
	"/bin",
	"/sbin",
	"/opt",
	"/private",
	"/dev",
	"/proc",
	"/sys",
	"/tmp",
	"/private/tmp",
	"/var/tmp",
	"/private/var/tmp",
	"/var/folders",
	"/private/var/folders",
	"/Volumes",
	"/Applications",
}

// prefixForbiddenDirs are system directories whose entire subtrees must never be mounted.
var prefixForbiddenDirs = []string{
	"/etc",
	"/private/etc",
	"/System",
	"/Library",
	"/usr",
	"/bin",
	"/sbin",
	"/dev",
	"/proc",
	"/sys",
}

// sensitiveHomeSubdirs are user credential/config directories under $HOME that must never
// be exposed to a sandbox directly or via symlinks.
var sensitiveHomeSubdirs = []string{
	".ssh",
	".aws",
	".kube",
	".gnupg",
	".gpg",
	".docker",
	".azure",
	".npmrc",
	".netrc",
	".git-credentials",
	filepath.Join(".config", "gcloud"),
}

// ValidateBaseRoot validates that baseRoot is safe to use as KubeClaw's managed sandbox
// storage root (rejecting /, $HOME, /Users, /etc, /var, /System, /Library, ~/.ssh, etc.).
func ValidateBaseRoot(baseRoot, homeDir string) (string, error) {
	return ValidateHostPath("baseDir", baseRoot, PathValidationOptions{
		HomeDir: homeDir,
	})
}

// ValidateHostPath enforces minimal, explicit host-path scoping for Docker Sandbox
// virtiofs mounts. It rejects empty/relative paths, colons, control chars, leading '-',
// '..' traversal, forbidden system/home roots (/, $HOME, /Users, /etc, /var, /System,
// /Library, ~/.ssh, ~/.aws, ~/.kube), and symlink escapes outside BaseRoot.
func ValidateHostPath(label, rawPath string, opts PathValidationOptions) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", policyPathError(label, "must not be empty", "configure an explicit absolute host directory path")
	}
	for i := 0; i < len(rawPath); i++ {
		b := rawPath[i]
		if b < 0x20 || b == 0x7f {
			return "", policyPathError(label, fmt.Sprintf("%q contains control characters", rawPath), "provide a clean local filesystem path")
		}
	}
	if strings.HasPrefix(strings.TrimSpace(rawPath), "-") {
		return "", policyPathError(label, fmt.Sprintf("%q must not start with '-' (C-01)", rawPath), "provide an absolute path starting with '/'")
	}
	if strings.ContainsRune(rawPath, ':') {
		return "", policyPathError(label, fmt.Sprintf("%q must not contain ':'", rawPath), "remove ':' characters from the host mount path")
	}
	if hasParentTraversalSegment(rawPath) {
		return "", policyPathError(label, fmt.Sprintf("%q must not contain '..' traversal segments", rawPath), "provide a canonical absolute path without '..'")
	}
	if !filepath.IsAbs(rawPath) {
		return "", policyPathError(label, fmt.Sprintf("%q must be an absolute path", rawPath), "provide an absolute host directory path")
	}

	cleaned := filepath.Clean(rawPath)
	resolved, err := resolveSymlinkSafe(cleaned)
	if err != nil {
		return "", policyPathError(label, fmt.Sprintf("%q could not be resolved safely: %v", rawPath, err), "ensure path contains no broken symlink loops")
	}

	homes := collectHomeDirs(opts.HomeDir)
	for _, candidate := range uniquePaths(cleaned, resolved) {
		if err := checkForbiddenPath(label, candidate, homes); err != nil {
			return "", err
		}
	}

	if strings.TrimSpace(opts.BaseRoot) != "" {
		resolvedBase, err := resolveAndValidateBaseRoot(opts.BaseRoot, opts.HomeDir)
		if err != nil {
			return "", err
		}
		if !isStrictSubpath(resolvedBase, resolved) {
			return "", policyPathError(
				label,
				fmt.Sprintf("path %q (resolved %q) escapes managed base root %q", cleaned, resolved, resolvedBase),
				"keep managed storage paths inside the configured BaseDir without symlink escapes",
			)
		}
	}

	return cleaned, nil
}

func resolveAndValidateBaseRoot(baseRoot, homeDir string) (string, error) {
	cleanedBase, err := ValidateHostPath("baseDir", baseRoot, PathValidationOptions{HomeDir: homeDir})
	if err != nil {
		return "", err
	}
	resolvedBase, err := resolveSymlinkSafe(cleanedBase)
	if err != nil {
		return "", policyPathError("baseDir", fmt.Sprintf("%q could not be resolved: %v", baseRoot, err), "ensure BaseDir is valid")
	}
	return resolvedBase, nil
}

func hasParentTraversalSegment(raw string) bool {
	normalized := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

const maxSymlinkResolveDepth = 40

// resolveSymlinkSafe resolves symlinks for target, including dangling symlinks via
// recursive os.Readlink traversal with a loop guard, and appends non-existent tail
// segments cleanly.
func resolveSymlinkSafe(target string) (string, error) {
	return resolveSymlinkSafeDepth(target, 0)
}

func resolveSymlinkSafeDepth(target string, depth int) (string, error) {
	if depth > maxSymlinkResolveDepth {
		return "", syscall.ELOOP
	}
	cleaned := filepath.Clean(target)
	var tail []string
	cur := cleaned

	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		// If cur itself is a dangling symlink, EvalSymlinks returns ErrNotExist for its target;
		// inspect with Lstat and follow Readlink recursively so dangling escapes are caught.
		if info, lerr := os.Lstat(cur); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			linkTarget, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
			}
			resolvedTarget, rerr := resolveSymlinkSafeDepth(linkTarget, depth+1)
			if rerr != nil {
				return "", rerr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolvedTarget = filepath.Join(resolvedTarget, tail[i])
			}
			return filepath.Clean(resolvedTarget), nil
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func collectHomeDirs(override string) []string {
	var raw []string
	if strings.TrimSpace(override) != "" {
		raw = append(raw, override)
	} else {
		if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
			raw = append(raw, h)
		}
		if h := os.Getenv("HOME"); strings.TrimSpace(h) != "" {
			raw = append(raw, h)
		}
	}

	var out []string
	seen := make(map[string]struct{})
	for _, h := range raw {
		if !filepath.IsAbs(h) {
			continue
		}
		clean := filepath.Clean(h)
		if clean == "/" {
			continue
		}
		for _, cand := range []string{clean} {
			if _, ok := seen[cand]; !ok {
				seen[cand] = struct{}{}
				out = append(out, cand)
			}
		}
		if res, err := resolveSymlinkSafe(clean); err == nil && res != "/" {
			if _, ok := seen[res]; !ok {
				seen[res] = struct{}{}
				out = append(out, res)
			}
		}
	}
	return out
}

func canonicalCase(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "darwin" {
		return strings.ToLower(clean)
	}
	return clean
}

func pathsEqual(a, b string) bool {
	return canonicalCase(a) == canonicalCase(b)
}

func checkForbiddenPath(label, candidate string, homes []string) error {
	cand := filepath.Clean(candidate)

	for _, exact := range exactForbiddenDirs {
		if pathsEqual(cand, exact) {
			return policyPathError(
				label,
				fmt.Sprintf("path %q is a forbidden host root/system directory", cand),
				"use a dedicated workload subdirectory instead of a broad host root",
			)
		}
	}

	for _, prefix := range prefixForbiddenDirs {
		if pathsEqual(cand, prefix) || isStrictSubpath(prefix, cand) {
			return policyPathError(
				label,
				fmt.Sprintf("path %q lies inside forbidden system directory %q", cand, prefix),
				"choose a user or kubeclaw-managed workspace/state directory",
			)
		}
	}

	// Reject /var/* and /private/var/* except temp subdirectories (/var/folders/..., /var/tmp/...).
	for _, varRoot := range []string{"/var", "/private/var"} {
		if isStrictSubpath(varRoot, cand) {
			allowedTemp := isStrictSubpath(varRoot+"/folders", cand) || isStrictSubpath(varRoot+"/tmp", cand)
			if !allowedTemp {
				return policyPathError(
					label,
					fmt.Sprintf("path %q lies inside forbidden system directory %q", cand, varRoot),
					"use a dedicated workload directory rather than /var system paths",
				)
			}
		}
	}

	for _, home := range homes {
		if pathsEqual(cand, home) {
			return policyPathError(
				label,
				fmt.Sprintf("path %q must not mount the user $HOME directory wholesale", cand),
				"mount only a dedicated project subdirectory inside $HOME",
			)
		}
		for _, rel := range sensitiveHomeSubdirs {
			sensitive := filepath.Join(home, rel)
			if pathsEqual(cand, sensitive) || isStrictSubpath(sensitive, cand) {
				return policyPathError(
					label,
					fmt.Sprintf("path %q targets sensitive credential/config directory %q", cand, sensitive),
					"never mount ~/.ssh, ~/.aws, ~/.kube, or other secret directories into a sandbox",
				)
			}
		}
	}

	return nil
}

func isStrictSubpath(root, target string) bool {
	rel, err := filepath.Rel(canonicalCase(root), canonicalCase(target))
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func uniquePaths(paths ...string) []string {
	var out []string
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func policyPathError(label, detail, remediation string) *backend.BackendError {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentStorage,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("%s %s", label, detail),
		remediation,
		intent.ErrValidation,
	)
}
