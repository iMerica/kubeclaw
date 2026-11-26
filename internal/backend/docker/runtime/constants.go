package runtime

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// DefaultSBXBinary is the default Docker Sandboxes CLI binary name.
	DefaultSBXBinary = "sbx"

	// MinSBXVersion is the minimum supported sbx CLI version verified in Wave 0 (ADR-005).
	MinSBXVersion = "0.54.0"

	// PinnedSBXVersion is the exact tested sbx release from COMPATIBILITY.md.
	PinnedSBXVersion = "v0.54.0"

	// DefaultOpenClawImage is the immutable digest-pinned OpenClaw image from COMPATIBILITY.md.
	DefaultOpenClawImage = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"

	// DefaultSBXShellKit is the immutable digest-pinned Docker Sandboxes Schema v3 shell kit from COMPATIBILITY.md.
	DefaultSBXShellKit = "docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4"

	// DefaultGatewayPort is the OpenClaw Gateway port inside the microVM.
	DefaultGatewayPort = 18789

	// DefaultHostBindIP restricts published OpenClaw Gateway ports to loopback only.
	DefaultHostBindIP = "127.0.0.1"

	// OpenClawStateContainerPath is the mandatory persistent mount target inside the microVM (ADR-005 / ADR-011).
	OpenClawStateContainerPath = "/home/node/.openclaw"

	// KitSchemaV3 is the Docker Sandboxes v3 kit schema version.
	KitSchemaV3 = 3
)

// KitManifest models a Docker Sandboxes Schema v3 kit spec.yaml used either via
// the pinned base shell kit or a KubeClaw-authored supervising v3 kit (ADR-005).
type KitManifest struct {
	Schema      int               `yaml:"schema"`
	Name        string            `yaml:"name"`
	Kind        string            `yaml:"kind"`
	BaseKit     string            `yaml:"baseKit,omitempty"`
	Image       string            `yaml:"image"`
	Binary      string            `yaml:"binary,omitempty"`
	Entrypoint  []string          `yaml:"entrypoint,omitempty"`
	Ports       []KitPortSpec     `yaml:"ports,omitempty"`
	Mounts      []KitMountSpec    `yaml:"mounts,omitempty"`
	Environment map[string]string `yaml:"env,omitempty"`
	Policies    []string          `yaml:"policies,omitempty"`
}

// KitPortSpec declares a loopback-only published port in a v3 kit manifest.
type KitPortSpec struct {
	HostIP        string `yaml:"hostIp"`
	HostPort      int    `yaml:"hostPort"`
	ContainerPort int    `yaml:"containerPort"`
	Protocol      string `yaml:"protocol,omitempty"`
}

// KitMountSpec declares an explicit host mount slot in a v3 kit manifest.
type KitMountSpec struct {
	Name          string `yaml:"name"`
	ContainerPath string `yaml:"containerPath"`
	ReadOnly      bool   `yaml:"readOnly,omitempty"`
}

// DefaultOpenClawKitManifest returns a hardened Schema v3 kit manifest that pins
// the OpenClaw image and base shell kit by immutable @sha256: digest and supervises
// the OpenClaw Gateway across sbx stop/start restarts (ADR-005).
func DefaultOpenClawKitManifest(hostPort int) KitManifest {
	if hostPort <= 0 {
		hostPort = DefaultGatewayPort
	}
	return KitManifest{
		Schema:  KitSchemaV3,
		Name:    "kubeclaw-openclaw",
		Kind:    "sandbox",
		BaseKit: DefaultSBXShellKit,
		Image:   DefaultOpenClawImage,
		Binary:  "node",
		Entrypoint: []string{
			"node",
			"/app/dist/index.js",
			"gateway",
		},
		Ports: []KitPortSpec{
			{
				HostIP:        DefaultHostBindIP,
				HostPort:      hostPort,
				ContainerPort: DefaultGatewayPort,
				Protocol:      "tcp4",
			},
		},
		Mounts: []KitMountSpec{
			{
				Name:          "openclaw-state",
				ContainerPath: OpenClawStateContainerPath,
			},
		},
		Policies: []string{"default-deny-all"},
	}
}

// Validate checks that a KitManifest adheres to Schema v3, immutable digest pinning,
// loopback port binding, and explicit state mount requirements.
func (m KitManifest) Validate() error {
	if m.Schema != KitSchemaV3 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("sbx kit schema must be %d, got %d", KitSchemaV3, m.Schema),
			"set kit manifest schema to 3",
			intent.ErrValidation,
		)
	}
	if err := ValidateSandboxName(m.Name); err != nil {
		return err
	}
	if strings.TrimSpace(m.Kind) != "sandbox" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("sbx kit kind must be %q, got %q", "sandbox", m.Kind),
			"set kit manifest kind to sandbox",
			intent.ErrValidation,
		)
	}
	if err := ValidateDigestPinnedRef("kit.image", m.Image); err != nil {
		return err
	}
	if strings.TrimSpace(m.BaseKit) != "" {
		if err := ValidateDigestPinnedRef("kit.baseKit", m.BaseKit); err != nil {
			return err
		}
	}
	for _, p := range m.Ports {
		if p.HostIP != DefaultHostBindIP {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("kit port hostIp must be %q, got %q", DefaultHostBindIP, p.HostIP),
				"bind published sandbox ports strictly to 127.0.0.1",
				intent.ErrValidation,
			)
		}
		if p.HostPort < 1 || p.HostPort > 65535 || p.ContainerPort < 1 || p.ContainerPort > 65535 {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				"kit port numbers must be within 1..65535",
				"specify valid TCP port numbers",
				intent.ErrValidation,
			)
		}
	}
	hasStateMount := false
	for _, mt := range m.Mounts {
		if mt.ContainerPath == OpenClawStateContainerPath {
			hasStateMount = true
			if mt.ReadOnly {
				return backend.NewError(
					intent.TargetLocal,
					backend.ComponentRuntime,
					backend.ErrorCodePolicyViolation,
					"openclaw state mount must be read-write",
					"mount /home/node/.openclaw read-write",
					intent.ErrValidation,
				)
			}
		}
	}
	if !hasStateMount {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("kit manifest must declare %s mount", OpenClawStateContainerPath),
			"attach an explicit persistent mount for /home/node/.openclaw",
			intent.ErrValidation,
		)
	}
	return nil
}

// RenderKitManifestYAML validates m and marshals it deterministically to spec.yaml bytes.
func RenderKitManifestYAML(m KitManifest) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal sbx v3 kit manifest: %w", err)
	}
	return out, nil
}
