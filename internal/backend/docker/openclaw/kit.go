package openclaw

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// KitOptions configures the KubeClaw supervising Schema v3 kit for OpenClaw Gateway (ADR-005).
type KitOptions struct {
	Name          string
	HostPort      int
	OpenClawImage string
	BaseKit       string
}

// BuildSupervisingKitManifest constructs and validates a Schema v3 KitManifest that runs
// `node /app/dist/index.js gateway` as its supervised entrypoint across `sbx stop`/`start`
// restarts, binds strictly to 127.0.0.1, pins images/kits by @sha256: digest, and mounts
// /home/node/.openclaw read-write (ADR-005, ADR-011).
func BuildSupervisingKitManifest(opts KitOptions) (dockerruntime.KitManifest, error) {
	hostPort := opts.HostPort
	if hostPort == 0 {
		hostPort = DefaultGatewayPort
	}
	m := dockerruntime.DefaultOpenClawKitManifest(hostPort)
	if strings.TrimSpace(opts.Name) != "" {
		m.Name = strings.TrimSpace(opts.Name)
	}
	if strings.TrimSpace(opts.OpenClawImage) != "" {
		m.Image = strings.TrimSpace(opts.OpenClawImage)
	}
	if strings.TrimSpace(opts.BaseKit) != "" {
		m.BaseKit = strings.TrimSpace(opts.BaseKit)
	}
	m.Entrypoint = GatewayArgv()

	if err := m.Validate(); err != nil {
		return dockerruntime.KitManifest{}, err
	}
	return m, nil
}

// MaterializeSupervisingKit writes spec.yaml atomically into kitDir and validates it via
// `sbx kit validate --no-input --offline <kitDir>` (and optionally packs a .zip archive via
// `sbx kit pack --no-input <kitDir> --output <packOutZip>`) using strictly argv-only commands.
func MaterializeSupervisingKit(
	ctx context.Context,
	runner dockerruntime.CommandRunner,
	sbxBinary string,
	kitDir string,
	manifest dockerruntime.KitManifest,
	packOutZip string,
	ensureDir func(string) error,
) (string, error) {
	if err := dockerruntime.ValidateHostDir("kitDir", kitDir); err != nil {
		return "", err
	}
	cleanKitDir := filepath.Clean(kitDir)

	specYAML, err := dockerruntime.RenderKitManifestYAML(manifest)
	if err != nil {
		return "", err
	}
	if err := validateNoSecretOutput("kit spec.yaml", string(specYAML)); err != nil {
		return "", err
	}

	if ensureDir != nil {
		if err := ensureDir(cleanKitDir); err != nil {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("failed to create kit directory %q: %s", cleanKitDir, RedactSecrets(err.Error())),
				"verify host directory permissions",
				sanitizeError(err),
			)
		}
	}

	specPath := filepath.Join(cleanKitDir, "spec.yaml")
	if err := dockerstorage.AtomicWriteFile(specPath, specYAML, 0o600); err != nil {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("failed to write kit manifest %q: %s", specPath, RedactSecrets(err.Error())),
			"verify host filesystem permissions",
			sanitizeError(err),
		)
	}

	if runner == nil {
		return specPath, nil
	}
	bin, err := validateSBXBinary(sbxBinary)
	if err != nil {
		return "", err
	}

	if _, err := runner.Run(ctx, dockerruntime.CommandSpec{
		Bin:  bin,
		Args: []string{"kit", "validate", "--no-input", "--offline", cleanKitDir},
	}); err != nil {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("sbx kit validate failed for %q: %s", cleanKitDir, RedactSecrets(err.Error())),
			"verify generated v3 kit spec.yaml and sbx CLI version (>= v0.54.0)",
			sanitizeError(err),
		)
	}

	if strings.TrimSpace(packOutZip) != "" {
		cleanZip, zerr := dockerruntime.ValidateCustomKitPath(packOutZip)
		if zerr != nil {
			return "", zerr
		}
		if _, err := runner.Run(ctx, dockerruntime.CommandSpec{
			Bin:  bin,
			Args: []string{"kit", "pack", "--no-input", cleanKitDir, "--output", cleanZip},
		}); err != nil {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("sbx kit pack failed for %q: %s", cleanKitDir, RedactSecrets(err.Error())),
				"verify sbx kit pack permissions and destination path",
				sanitizeError(err),
			)
		}
		return cleanZip, nil
	}

	return specPath, nil
}
