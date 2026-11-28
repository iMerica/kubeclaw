package openclaw

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

// W3-P07 B5: sbx v0.54 does not export custom-secret placeholder env to running sandboxes or
// `sbx exec` sessions, and nothing provisioned OPENCLAW_GATEWAY_TOKEN. The launcher therefore:
//   - passes each bound credential placeholder and the broker token placeholder as
//     `-e NAME=<placeholder>` on the gateway `sbx exec`. Only values matching
//     PlaceholderValuePattern are accepted. Placeholders are non-secret by design (the sbx proxy
//     substitutes the real value on the wire), so host-visible argv carries no secret.
//   - provisions OPENCLAW_GATEWAY_TOKEN through `--env-file` pointing at a host-only 0600 file
//     (<BaseDir>/<sandbox>/gateway-secrets/gateway.env, never mounted into the sandbox), so the
//     real token never appears in argv.

// GatewayTokenEnv is the env var OpenClaw reads for gateway token auth.
const GatewayTokenEnv = "OPENCLAW_GATEWAY_TOKEN"

// GatewaySecretsDirName is the host-only per-sandbox directory holding gateway.env.
const GatewaySecretsDirName = "gateway-secrets"

// GatewayEnvFileName is the host-only env file passed to `sbx exec --env-file`.
const GatewayEnvFileName = "gateway.env"

const gatewayTokenPrefix = "kc-gw-"

// PlaceholderValuePattern is the only value shape the launcher puts in argv.
var PlaceholderValuePattern = regexp.MustCompile(`^kc-ph-[A-Za-z0-9_-]{4,64}$`)

var placeholderEnvNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)

var gatewayTokenPattern = regexp.MustCompile(`^kc-gw-[0-9a-f]{64}$`)

// reservedEnvNames may never be set from placeholder env (loader/runtime hijack or token spoof).
var reservedEnvNames = []string{
	GatewayTokenEnv, "PATH", "HOME", "USER", "SHELL", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

func isReservedEnvName(name string) bool {
	if slices.Contains(reservedEnvNames, name) {
		return true
	}
	for _, p := range []string{"LD_", "DYLD_", "NPM_CONFIG_", "OPENCLAW_"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func envPolicyErr(msg string) error {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodePolicyViolation,
		msg,
		"bind credentials through the credential backend so only kc-ph-* placeholders reach the launcher",
		backend.ErrPolicyViolation,
	)
}

// placeholderEnvArgs validates env (name -> placeholder) and returns sorted `-e NAME=VALUE`
// argv plus a fingerprint used to restart the gateway when any placeholder changes.
func placeholderEnvArgs(env map[string]string) ([]string, string, error) {
	names := make([]string, 0, len(env))
	for n := range env {
		names = append(names, n)
	}
	slices.Sort(names)
	var args []string
	h := sha256.New()
	for _, n := range names {
		v := env[n]
		if !placeholderEnvNamePattern.MatchString(n) {
			return nil, "", envPolicyErr(fmt.Sprintf("gateway placeholder env name %q is invalid", n))
		}
		if isReservedEnvName(n) {
			return nil, "", envPolicyErr(fmt.Sprintf("gateway placeholder env name %q is reserved", n))
		}
		if !PlaceholderValuePattern.MatchString(v) {
			return nil, "", envPolicyErr(fmt.Sprintf("gateway env %q value is not a kc-ph-* placeholder; refusing to place it in argv", n))
		}
		args = append(args, "-e", n+"="+v)
		fmt.Fprintf(h, "%s=%s\n", n, v)
	}
	return args, hex.EncodeToString(h.Sum(nil)), nil
}

// ensureGatewayEnvFile returns the host-only env file holding OPENCLAW_GATEWAY_TOKEN, creating
// it with a fresh random token on first use. It never follows symlinks and rejects a file that
// is not a regular 0600 file or whose content is not exactly one well-formed token line.
func (l *Launcher) ensureGatewayEnvFile(sandboxName string) (string, error) {
	if err := dockerruntime.ValidateSandboxName(sandboxName); err != nil {
		return "", err
	}
	base := filepath.Clean(l.resolveBaseDir())
	if !filepath.IsAbs(base) || base == string(filepath.Separator) {
		return "", envPolicyErr(fmt.Sprintf("gateway secrets base dir %q must be an absolute non-root path", base))
	}
	sbDir := filepath.Join(base, sandboxName)
	dir := filepath.Join(sbDir, GatewaySecretsDirName)
	if err := l.cfg.EnsureDir(dir); err != nil {
		return "", envPolicyErr(fmt.Sprintf("failed to create gateway secrets dir: %s", RedactSecrets(err.Error())))
	}
	for _, p := range []string{sbDir, dir} {
		fi, err := os.Lstat(p)
		if err != nil {
			return "", envPolicyErr(fmt.Sprintf("gateway secrets dir unavailable: %s", RedactSecrets(err.Error())))
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", envPolicyErr(fmt.Sprintf("refusing gateway secrets dir: %q is not a real directory", p))
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", envPolicyErr("failed to restrict gateway secrets dir permissions")
	}
	path := filepath.Join(dir, GatewayEnvFileName)
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", envPolicyErr("failed to generate gateway token")
		}
		line := GatewayTokenEnv + "=" + gatewayTokenPrefix + hex.EncodeToString(buf) + "\n"
		if err := dockerstorage.AtomicWriteFile(path, []byte(line), 0o600); err != nil {
			return "", envPolicyErr(fmt.Sprintf("failed to write gateway env file: %s", RedactSecrets(err.Error())))
		}
		return path, nil
	case err != nil:
		return "", envPolicyErr(fmt.Sprintf("gateway env file unavailable: %s", RedactSecrets(err.Error())))
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return "", envPolicyErr("refusing gateway env file: must be a regular file with mode 0600")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", envPolicyErr("failed to read gateway env file")
	}
	content := strings.TrimSuffix(string(raw), "\n")
	tok, ok := strings.CutPrefix(content, GatewayTokenEnv+"=")
	if !ok || strings.ContainsAny(tok, "\n\r") || !gatewayTokenPattern.MatchString(tok) {
		return "", envPolicyErr("refusing gateway env file: unexpected content (must hold only " + GatewayTokenEnv + ")")
	}
	return path, nil
}

// removeGatewaySecretsDir deletes the host-only gateway secrets dir without following symlinks.
func (l *Launcher) removeGatewaySecretsDir(sandboxName string) error {
	if err := dockerruntime.ValidateSandboxName(sandboxName); err != nil {
		return err
	}
	base := filepath.Clean(l.resolveBaseDir())
	sbDir := filepath.Join(base, sandboxName)
	dir := filepath.Join(sbDir, GatewaySecretsDirName)
	for _, p := range []string{sbDir, dir} {
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return sanitizeError(err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return envPolicyErr(fmt.Sprintf("refusing to remove gateway secrets dir: %q is not a real directory", p))
		}
	}
	return sanitizeError(os.RemoveAll(dir))
}

// existingGatewayEnvFile returns the validated gateway env file for sandboxName, or "" when it
// does not exist yet. Unlike ensureGatewayEnvFile it never creates a token (read-only callers).
func (l *Launcher) existingGatewayEnvFile(sandboxName string) (string, error) {
	if err := dockerruntime.ValidateSandboxName(sandboxName); err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Clean(l.resolveBaseDir()), sandboxName, GatewaySecretsDirName, GatewayEnvFileName)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return l.ensureGatewayEnvFile(sandboxName)
}

// modelGatewayKeyRequired reports whether openclaw.json reads the Model Gateway key from env.
func modelGatewayKeyRequired(rendered *coreopenclaw.RenderedConfig) bool {
	return rendered != nil && rendered.Config != nil &&
		slices.Contains(rendered.Config.Secrets.Providers[coreopenclaw.SecretProviderName].Allowlist, coreopenclaw.DefaultModelGatewayTokenEnvVar)
}

// requireModelGatewayCredential fails closed at render time when openclaw.json reads the Model
// Gateway key but the intent declares no mediated credential for it (backlog N1).
func requireModelGatewayCredential(desired *intent.OpenClawIntent, rendered *coreopenclaw.RenderedConfig) error {
	if !modelGatewayKeyRequired(rendered) {
		return nil
	}
	for _, c := range desired.Credentials {
		if c.Env == coreopenclaw.DefaultModelGatewayTokenEnvVar && c.Expose == intent.CredentialExposeMediated {
			return nil
		}
	}
	return envPolicyErr("model gateway is required but no mediated credential declares env " + coreopenclaw.DefaultModelGatewayTokenEnvVar)
}

// requireModelGatewayPlaceholder fails closed when openclaw.json reads the Model Gateway key
// from env but no mediated kc-ph-* placeholder supplies it (backlog N1).
func requireModelGatewayPlaceholder(rendered *coreopenclaw.RenderedConfig, envArgs []string) error {
	if !modelGatewayKeyRequired(rendered) {
		return nil
	}
	prefix := coreopenclaw.DefaultModelGatewayTokenEnvVar + "="
	for _, a := range envArgs {
		if strings.HasPrefix(a, prefix) {
			return nil
		}
	}
	return envPolicyErr("model gateway is required but no mediated credential supplies " + coreopenclaw.DefaultModelGatewayTokenEnvVar)
}
