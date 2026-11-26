package credential

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// SecretQuery identifies an abstract secret reference to resolve on the local host.
type SecretQuery struct {
	CredentialName string
	Provider       string
	SecretName     string
	SecretKey      string
}

// SecretResolver resolves local host secret values for ValidateSources and BindCredentials.
// Implementations must never include secret material in returned error messages.
type SecretResolver interface {
	Resolve(ctx context.Context, query SecretQuery) ([]byte, error)
}

// SecretResolverFunc adapts a function to SecretResolver.
type SecretResolverFunc func(ctx context.Context, query SecretQuery) ([]byte, error)

// Resolve calls f(ctx, query).
func (f SecretResolverFunc) Resolve(ctx context.Context, query SecretQuery) ([]byte, error) {
	return f(ctx, query)
}

// MemoryResolver is a thread-safe in-memory SecretResolver for unit and conformance tests.
type MemoryResolver struct {
	mu      sync.RWMutex
	secrets map[string]map[string][]byte
}

// NewMemoryResolver constructs an initialized MemoryResolver.
func NewMemoryResolver() *MemoryResolver {
	return &MemoryResolver{
		secrets: make(map[string]map[string][]byte),
	}
}

// Seed stores a secret value under secretName and key, returning the receiver for chaining.
func (m *MemoryResolver) Seed(secretName, key, value string) *MemoryResolver {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets[secretName] == nil {
		m.secrets[secretName] = make(map[string][]byte)
	}
	m.secrets[secretName][key] = []byte(value)
	return m
}

// Delete removes a seeded key (or entire secretName if key == "").
func (m *MemoryResolver) Delete(secretName, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key == "" {
		delete(m.secrets, secretName)
		return
	}
	if keys := m.secrets[secretName]; keys != nil {
		delete(keys, key)
	}
}

// Resolve looks up query.SecretName and query.SecretKey without leaking secret material in errors.
func (m *MemoryResolver) Resolve(_ context.Context, query SecretQuery) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys, ok := m.secrets[query.SecretName]
	if !ok {
		return nil, secretNotFoundError(query, "secret not found in local memory store")
	}
	val, ok := keys[query.SecretKey]
	if !ok {
		return nil, secretNotFoundError(query, "secret key not found in local memory store")
	}
	if len(val) == 0 {
		return nil, emptySecretError(query)
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, nil
}

// EnvResolver resolves secrets from local host environment variables.
// Lookup order for (SecretName, SecretKey):
//  1. KUBECLAW_SECRET_<SECRET_NAME>_<SECRET_KEY> (uppercased, non-alnum -> '_')
//  2. <SECRET_NAME>_<SECRET_KEY> (uppercased, non-alnum -> '_')
//  3. <SECRET_KEY> (only when provider == "env" and key is already a clean env var)
type EnvResolver struct {
	LookupEnv func(string) (string, bool)
}

// Resolve reads the secret value from the configured environment lookup function.
func (e EnvResolver) Resolve(_ context.Context, query SecretQuery) ([]byte, error) {
	lookup := e.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}

	candidates := envCandidateNames(query)
	for _, envName := range candidates {
		if val, ok := lookup(envName); ok {
			if val == "" {
				return nil, emptySecretError(query)
			}
			return []byte(val), nil
		}
	}
	return nil, secretNotFoundError(query, fmt.Sprintf("environment variable not set (checked %s)", strings.Join(candidates, ", ")))
}

func envCandidateNames(query SecretQuery) []string {
	normName := toUpperSnake(query.SecretName)
	normKey := toUpperSnake(query.SecretKey)
	candidates := []string{
		"KUBECLAW_SECRET_" + normName + "_" + normKey,
		normName + "_" + normKey,
	}
	if strings.EqualFold(strings.TrimSpace(query.Provider), "env") && envVarRe.MatchString(query.SecretKey) {
		candidates = append(candidates, query.SecretKey)
	}
	return candidates
}

func toUpperSnake(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
			lastUnderscore = false
		case (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			lastUnderscore = false
		default:
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

// FileResolver resolves secrets from a local host directory structured as
// <Dir>/<secretName>/<secretKey>. Trailing newlines (\r?\n) are trimmed.
type FileResolver struct {
	Dir string
}

// Resolve safely reads <Dir>/<SecretName>/<SecretKey> confined inside os.OpenRoot,
// rejecting parent directory symlinks, file symlinks, and path traversal.
func (f FileResolver) Resolve(_ context.Context, query SecretQuery) ([]byte, error) {
	dir := strings.TrimSpace(f.Dir)
	if dir == "" {
		return nil, secretNotFoundError(query, "local secret directory is not configured")
	}
	if err := validateSecretIdentifier("secretName", query.SecretName); err != nil {
		return nil, err
	}
	if err := validateSecretIdentifier("secretKey", query.SecretKey); err != nil {
		return nil, err
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			"failed to resolve local secret directory path",
			"verify local secret directory configuration",
			err,
		)
	}

	root, err := os.OpenRoot(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, secretNotFoundError(query, "local secret directory not found")
		}
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to open local secret directory for credential %q", query.CredentialName),
			"check local secret directory permissions",
			backend.ErrBackendUnavailable,
		)
	}
	defer func() { _ = root.Close() }()

	parentInfo, err := root.Lstat(query.SecretName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, secretNotFoundError(query, "secret directory not found")
		}
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to inspect secret directory for credential %q", query.CredentialName),
			"check secret directory permissions",
			backend.ErrBackendUnavailable,
		)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("secret directory for credential %q must be a real non-symlink directory", query.CredentialName),
			"store local file secrets in real directories without symlinks",
			backend.ErrPolicyViolation,
		)
	}

	relFile := filepath.Join(query.SecretName, query.SecretKey)
	fileInfo, err := root.Lstat(relFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, secretNotFoundError(query, "secret file not found")
		}
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to inspect secret file for credential %q", query.CredentialName),
			"check secret file permissions",
			backend.ErrBackendUnavailable,
		)
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("secret path for credential %q must be a regular non-symlink file", query.CredentialName),
			"store local file secrets as regular files with 0600 permissions",
			backend.ErrPolicyViolation,
		)
	}

	sf, err := root.Open(relFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, secretNotFoundError(query, "secret file not found")
		}
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to open secret file for credential %q", query.CredentialName),
			"check secret file permissions",
			backend.ErrBackendUnavailable,
		)
	}
	defer func() { _ = sf.Close() }()

	raw, err := io.ReadAll(sf)
	if err != nil {
		clear(raw)
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to read secret file for credential %q", query.CredentialName),
			"check secret file permissions",
			backend.ErrBackendUnavailable,
		)
	}

	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		clear(raw)
		return nil, emptySecretError(query)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	clear(raw)
	return out, nil
}

// KeychainResolver reads secrets from the macOS login keychain via `security find-generic-password`
// using explicit argv slices (zero shell).
type KeychainResolver struct {
	Runner        SecretRunner
	ServicePrefix string
	OS            string
}

// Resolve queries the macOS keychain for service "<prefix>/<SecretName>" and account "<SecretKey>".
func (k KeychainResolver) Resolve(ctx context.Context, query SecretQuery) ([]byte, error) {
	hostOS := strings.TrimSpace(k.OS)
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	if hostOS != "darwin" {
		return nil, secretNotFoundError(query, "macOS keychain resolver is unavailable on "+hostOS)
	}
	if err := validateSecretIdentifier("secretName", query.SecretName); err != nil {
		return nil, err
	}
	if err := validateSecretIdentifier("secretKey", query.SecretKey); err != nil {
		return nil, err
	}

	prefix := strings.TrimSpace(k.ServicePrefix)
	if prefix == "" {
		prefix = "kubeclaw"
	}
	if err := validateSecretIdentifier("servicePrefix", prefix); err != nil {
		return nil, err
	}

	runner := k.Runner
	if runner == nil {
		return nil, secretNotFoundError(query, "keychain command runner not configured")
	}

	service := prefix + "/" + query.SecretName

	res, err := runner.Run(ctx, CommandSpec{
		Bin:  "security",
		Args: []string{"find-generic-password", "-s", service, "-a", query.SecretKey, "-w"},
	})
	defer func() {
		clear(res.Stdout)
		clear(res.Stderr)
	}()
	if err != nil {
		// Never include stdout/stderr in case anything sensitive was printed.
		return nil, secretNotFoundError(query, fmt.Sprintf("keychain item (%s/%s) not found", service, query.SecretKey))
	}

	trimmed := bytes.TrimRight(res.Stdout, "\r\n")
	if len(trimmed) == 0 {
		return nil, emptySecretError(query)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out, nil
}

// ChainResolver tries multiple SecretResolvers in order.
// It stops immediately on validation/policy errors or empty-secret errors,
// and falls through only on ErrNotFound.
type ChainResolver struct {
	Resolvers []SecretResolver
}

// Resolve tries each configured resolver until one succeeds or returns a non-NotFound error.
func (c ChainResolver) Resolve(ctx context.Context, query SecretQuery) ([]byte, error) {
	var lastNotFound error
	for _, r := range c.Resolvers {
		if r == nil {
			continue
		}
		val, err := r.Resolve(ctx, query)
		if err == nil {
			if len(val) == 0 {
				return nil, emptySecretError(query)
			}
			return val, nil
		}
		if errors.Is(err, backend.ErrNotFound) {
			lastNotFound = err
			continue
		}
		return nil, err
	}
	if lastNotFound != nil {
		return nil, lastNotFound
	}
	return nil, secretNotFoundError(query, "no secret resolver succeeded")
}

// NewDefaultResolver builds the default local SecretResolver chain (file -> env -> optional keychain).
func NewDefaultResolver(secretsDir string, runner SecretRunner, enableKeychain bool, hostOS string) SecretResolver {
	var resolvers []SecretResolver
	if strings.TrimSpace(secretsDir) != "" {
		resolvers = append(resolvers, FileResolver{Dir: secretsDir})
	}
	resolvers = append(resolvers, EnvResolver{})
	if enableKeychain && runner != nil {
		resolvers = append(resolvers, KeychainResolver{
			Runner:        runner,
			ServicePrefix: "kubeclaw",
			OS:            hostOS,
		})
	}
	return ChainResolver{Resolvers: resolvers}
}

func secretNotFoundError(query SecretQuery, detail string) *backend.BackendError {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodeNotFound,
		fmt.Sprintf("secret %q key %q for credential %q (provider=%s) not found: %s",
			query.SecretName, query.SecretKey, query.CredentialName, query.Provider, detail),
		fmt.Sprintf("populate secret %q key %q in your local secret store before deploying", query.SecretName, query.SecretKey),
		backend.ErrNotFound,
	)
}

func emptySecretError(query SecretQuery) *backend.BackendError {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentCredentials,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("resolved secret %q key %q for credential %q is empty", query.SecretName, query.SecretKey, query.CredentialName),
		fmt.Sprintf("populate a non-empty value for secret %q key %q", query.SecretName, query.SecretKey),
		intent.ErrValidation,
	)
}
