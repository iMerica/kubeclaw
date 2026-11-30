package dependencies

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// ErrInvalidManifest is returned when a compatibility manifest fails pinning
// or schema validation (e.g., mutable :latest tag or missing @sha256 digest).
var ErrInvalidManifest = errors.New("invalid dependency manifest")

// ErrVersionSkew is returned when an installed OCE revision or contract version
// does not match the pinned compatibility manifest (fail closed before mutation).
var ErrVersionSkew = errors.New("oce version skew detected")

var (
	sha256DigestRegex = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	sha256HexRegex    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	gitCommitSHARegex = regexp.MustCompile(`^[a-f0-9]{40}$`)
	latestTagRegex    = regexp.MustCompile(`(?i)(^latest$|:latest(?:@|$))`)
)

// Manifest models deploy/dependencies/compatibility-manifest.yaml.
type Manifest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Metadata   ManifestMetadata `json:"metadata"`
	Spec       ManifestSpec     `json:"spec"`
}

// ManifestMetadata holds manifest identity metadata.
type ManifestMetadata struct {
	Name                string `json:"name"`
	CompatibilityStatus string `json:"compatibilityStatus"`
	BaselineCommit      string `json:"baselineCommit"`
	Wave0Checkpoint     string `json:"wave0Checkpoint"`
}

// ManifestSpec holds the pinned dependency specifications.
type ManifestSpec struct {
	OpenClawEnterprise OCESpec            `json:"openclawEnterprise"`
	OpenClaw           OpenClawSpec       `json:"openclaw"`
	AgentSubstrate     AgentSubstrateSpec `json:"agentSubstrate"`
	GVisor             GVisorSpec         `json:"gvisor"`
	Agentgateway       AgentgatewaySpec   `json:"agentgateway"`
	Chromium           ChromiumSpec       `json:"chromium"`
}

// OCESpec pins the OpenClaw Enterprise control plane revision and supported topologies.
type OCESpec struct {
	Version            string          `json:"version"`
	Repository         string          `json:"repository"`
	Commit             string          `json:"commit"`
	License            string          `json:"license"`
	Namespace          string          `json:"namespace"`
	ContractVersion    string          `json:"contractVersion"`
	LocalTopology      OCETopologySpec `json:"localTopology"`
	ProductionTopology OCETopologySpec `json:"productionTopology"`
}

// OCETopologySpec describes the minimal local or production OCE installation topology.
type OCETopologySpec struct {
	Mode          string   `json:"mode"`
	ComputeDriver string   `json:"computeDriver"`
	SandboxDriver string   `json:"sandboxDriver,omitempty"`
	Components    []string `json:"components"`
}

// CheckVersionSkew fails closed if an observed OCE commit or contract version
// does not match the pinned compatibility manifest.
func (o OCESpec) CheckVersionSkew(observedCommit, observedContract string) error {
	if strings.TrimSpace(observedCommit) != o.Commit {
		return fmt.Errorf("%w: installed OCE commit %q does not match pinned %q", ErrVersionSkew, observedCommit, o.Commit)
	}
	if strings.TrimSpace(observedContract) != o.ContractVersion {
		return fmt.Errorf("%w: installed OCE contract %q does not match pinned %q", ErrVersionSkew, observedContract, o.ContractVersion)
	}
	return nil
}

type OpenClawSpec struct {
	Version           string `json:"version"`
	Image             string `json:"image"`
	WebSocketProtocol int    `json:"websocketProtocol"`
}

type AgentSubstrateSpec struct {
	Version    string                         `json:"version"`
	Commit     string                         `json:"commit"`
	Namespace  string                         `json:"namespace"`
	Components map[string]SubstrateComponent  `json:"components"`
}

type SubstrateComponent struct {
	Version    string `json:"version"`
	Privileged bool   `json:"privileged"`
	Image      string `json:"image"`
}

type GVisorSpec struct {
	Version           string                   `json:"version"`
	Platform          string                   `json:"platform"`
	SandboxConfigName string                   `json:"sandboxConfigName"`
	SandboxClass      string                   `json:"sandboxClass"`
	Bundles           map[string]BundleArchive `json:"bundles"`
}

type BundleArchive struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type AgentgatewaySpec struct {
	Version         string            `json:"version"`
	DataPlaneImage  string            `json:"dataPlaneImage"`
	ControllerImage string            `json:"controllerImage"`
	Charts          map[string]string `json:"charts"`
}

type ChromiumSpec struct {
	Version string `json:"version"`
	Image   string `json:"image"`
}

// Component is a normalized, deterministically ordered pinned dependency item.
type Component struct {
	Name       string            `json:"name"`
	Namespace  string            `json:"namespace"`
	Version    string            `json:"version"`
	Artifacts  map[string]string `json:"artifacts"`
	Digest     string            `json:"digest"`
	Privileged bool              `json:"privileged"`
}

// LoadManifest reads and strictly validates a compatibility manifest YAML file.
func LoadManifest(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest %q: %w", path, err)
	}
	return ParseManifest(data)
}

// ParseManifest unmarshals and strictly validates a compatibility manifest.
func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: unmarshal yaml: %v", ErrInvalidManifest, err)
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate enforces zero :latest tags, explicit versions, and immutable SHA-256
// digests across every component in the manifest.
func (m Manifest) Validate() error {
	if m.Kind != "DependencyManifest" {
		return fmt.Errorf("%w: unexpected kind %q (want DependencyManifest)", ErrInvalidManifest, m.Kind)
	}
	if strings.TrimSpace(m.Metadata.Name) == "" {
		return fmt.Errorf("%w: metadata.name is required", ErrInvalidManifest)
	}

	if err := validateVersion("openclawEnterprise", m.Spec.OpenClawEnterprise.Version); err != nil {
		return err
	}
	if !gitCommitSHARegex.MatchString(m.Spec.OpenClawEnterprise.Commit) {
		return fmt.Errorf("%w: openclawEnterprise.commit %q is not a 40-hex git SHA", ErrInvalidManifest, m.Spec.OpenClawEnterprise.Commit)
	}
	if strings.TrimSpace(m.Spec.OpenClawEnterprise.Repository) == "" {
		return fmt.Errorf("%w: openclawEnterprise.repository is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Spec.OpenClawEnterprise.License) == "" {
		return fmt.Errorf("%w: openclawEnterprise.license is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Spec.OpenClawEnterprise.ContractVersion) == "" {
		return fmt.Errorf("%w: openclawEnterprise.contractVersion is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Spec.OpenClawEnterprise.LocalTopology.Mode) == "" || len(m.Spec.OpenClawEnterprise.LocalTopology.Components) == 0 {
		return fmt.Errorf("%w: openclawEnterprise.localTopology is incomplete", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Spec.OpenClawEnterprise.ProductionTopology.Mode) == "" || len(m.Spec.OpenClawEnterprise.ProductionTopology.Components) == 0 {
		return fmt.Errorf("%w: openclawEnterprise.productionTopology is incomplete", ErrInvalidManifest)
	}

	if err := validateVersion("openclaw", m.Spec.OpenClaw.Version); err != nil {
		return err
	}
	if err := validateDigestRef("openclaw.image", m.Spec.OpenClaw.Image); err != nil {
		return err
	}

	if err := validateVersion("agentSubstrate", m.Spec.AgentSubstrate.Version); err != nil {
		return err
	}
	if len(m.Spec.AgentSubstrate.Components) == 0 {
		return fmt.Errorf("%w: agentSubstrate.components is empty", ErrInvalidManifest)
	}
	for name, comp := range m.Spec.AgentSubstrate.Components {
		if err := validateVersion("agentSubstrate."+name, comp.Version); err != nil {
			return err
		}
		if err := validateDigestRef("agentSubstrate."+name+".image", comp.Image); err != nil {
			return err
		}
	}

	if err := validateVersion("gvisor", m.Spec.GVisor.Version); err != nil {
		return err
	}
	if len(m.Spec.GVisor.Bundles) == 0 {
		return fmt.Errorf("%w: gvisor.bundles is empty", ErrInvalidManifest)
	}
	for arch, b := range m.Spec.GVisor.Bundles {
		if strings.TrimSpace(b.URL) == "" || latestTagRegex.MatchString(b.URL) {
			return fmt.Errorf("%w: gvisor.bundles.%s.url %q is invalid or mutable", ErrInvalidManifest, arch, b.URL)
		}
		if !sha256HexRegex.MatchString(b.SHA256) {
			return fmt.Errorf("%w: gvisor.bundles.%s.sha256 %q is not a 64-hex sha256", ErrInvalidManifest, arch, b.SHA256)
		}
	}

	if err := validateVersion("agentgateway", m.Spec.Agentgateway.Version); err != nil {
		return err
	}
	if err := validateDigestRef("agentgateway.dataPlaneImage", m.Spec.Agentgateway.DataPlaneImage); err != nil {
		return err
	}
	if err := validateDigestRef("agentgateway.controllerImage", m.Spec.Agentgateway.ControllerImage); err != nil {
		return err
	}
	for chartName, ref := range m.Spec.Agentgateway.Charts {
		if err := validateDigestRef("agentgateway.charts."+chartName, ref); err != nil {
			return err
		}
	}

	if err := validateVersion("chromium", m.Spec.Chromium.Version); err != nil {
		return err
	}
	if err := validateDigestRef("chromium.image", m.Spec.Chromium.Image); err != nil {
		return err
	}

	return nil
}

// Components returns the deterministic ordered list of installable components.
func (m Manifest) Components() []Component {
	subNS := m.Spec.AgentSubstrate.Namespace
	if subNS == "" {
		subNS = "ate-system"
	}
	subArtifacts := make(map[string]string, len(m.Spec.AgentSubstrate.Components))
	subPrivileged := false
	for k, v := range m.Spec.AgentSubstrate.Components {
		subArtifacts[k] = v.Image
		if v.Privileged {
			subPrivileged = true
		}
	}

	gvisorArtifacts := make(map[string]string, len(m.Spec.GVisor.Bundles))
	for arch, b := range m.Spec.GVisor.Bundles {
		gvisorArtifacts[arch] = b.URL + "@sha256:" + b.SHA256
	}

	gwArtifacts := map[string]string{
		"dataPlane":  m.Spec.Agentgateway.DataPlaneImage,
		"controller": m.Spec.Agentgateway.ControllerImage,
	}
	for k, v := range m.Spec.Agentgateway.Charts {
		gwArtifacts["chart-"+k] = v
	}

	oceNS := m.Spec.OpenClawEnterprise.Namespace
	if oceNS == "" {
		oceNS = "oce-system"
	}

	return []Component{
		{
			Name:      "openclaw-enterprise",
			Namespace: oceNS,
			Version:   m.Spec.OpenClawEnterprise.Version,
			Artifacts: map[string]string{
				"repository":      m.Spec.OpenClawEnterprise.Repository,
				"commit":          m.Spec.OpenClawEnterprise.Commit,
				"contractVersion": m.Spec.OpenClawEnterprise.ContractVersion,
				"localMode":       m.Spec.OpenClawEnterprise.LocalTopology.Mode,
				"productionMode":  m.Spec.OpenClawEnterprise.ProductionTopology.Mode,
			},
			Digest: "git:" + m.Spec.OpenClawEnterprise.Commit,
		},
		{
			Name:       "agent-substrate",
			Namespace:  subNS,
			Version:    m.Spec.AgentSubstrate.Version,
			Artifacts:  subArtifacts,
			Digest:     extractDigest(m.Spec.AgentSubstrate.Components["atecontroller"].Image),
			Privileged: subPrivileged,
		},
		{
			Name:      "gvisor",
			Namespace: subNS,
			Version:   m.Spec.GVisor.Version,
			Artifacts: gvisorArtifacts,
			Digest:    "sha256:" + m.Spec.GVisor.Bundles["arm64"].SHA256,
		},
		{
			Name:      "agentgateway",
			Namespace: "kubeclaw-model-gateway",
			Version:   m.Spec.Agentgateway.Version,
			Artifacts: gwArtifacts,
			Digest:    extractDigest(m.Spec.Agentgateway.DataPlaneImage),
		},
		{
			Name:      "chromium",
			Namespace: "kubeclaw-system",
			Version:   m.Spec.Chromium.Version,
			Artifacts: map[string]string{"image": m.Spec.Chromium.Image},
			Digest:    extractDigest(m.Spec.Chromium.Image),
		},
		{
			Name:      "openclaw",
			Namespace: "kubeclaw-system",
			Version:   m.Spec.OpenClaw.Version,
			Artifacts: map[string]string{"image": m.Spec.OpenClaw.Image},
			Digest:    extractDigest(m.Spec.OpenClaw.Image),
		},
	}
}

func validateVersion(field, v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || latestTagRegex.MatchString(trimmed) {
		return fmt.Errorf("%w: %s version %q is empty or mutable", ErrInvalidManifest, field, v)
	}
	return nil
}

func validateDigestRef(field, ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\n\r") {
		return fmt.Errorf("%w: %s reference %q is empty or has whitespace", ErrInvalidManifest, field, ref)
	}
	if latestTagRegex.MatchString(trimmed) {
		return fmt.Errorf("%w: %s reference %q uses mutable :latest tag", ErrInvalidManifest, field, ref)
	}
	parts := strings.Split(trimmed, "@")
	if len(parts) != 2 || !sha256DigestRegex.MatchString(parts[1]) {
		return fmt.Errorf("%w: %s reference %q is missing immutable @sha256:<64-hex> digest", ErrInvalidManifest, field, ref)
	}
	return nil
}

func extractDigest(ref string) string {
	parts := strings.Split(ref, "@")
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}
