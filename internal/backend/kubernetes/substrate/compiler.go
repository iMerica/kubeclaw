package substrate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/openclaw"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

var (
	forbiddenGoldenEnvKeyFragments = []string{
		"OPENCLAW_GATEWAY_TOKEN",
		"GATEWAY_TOKEN",
		"DEVICE_KEY",
		"PRIVATE_KEY",
		"SIGNING_KEY",
		"ED25519",
		"API_KEY",
		"SECRET",
		"PASSWORD",
		"AUTH_TOKEN",
		"ACCESS_TOKEN",
		"REFRESH_TOKEN",
	}

	goldenEnvSecretValuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-proj-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-live-[a-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`),
		regexp.MustCompile(`\bghp_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgho_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY`),
		regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._-]{12,}`),
	}

	spiffeTrustDomainLabelRegex = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	spiffePathSegmentRegex      = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// Compile compiles a backend-neutral OpenClawIntent into validated internal Agent Substrate
// v1.0.1 resources (Atespace, WorkerPool, ActorTemplate, Actor) enforcing C-03, C-04, C-06,
// C-10, ADR-006, ADR-007, and ADR-011 fail-closed.
func Compile(desired *intent.OpenClawIntent, cfg Config, opts backend.ApplyOptions) (*CompiledWorkload, error) {
	if desired == nil {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"desired OpenClaw intent must not be nil", "provide a normalized OpenClawIntent", intent.ErrValidation)
	}
	if desired.Runtime.Target != intent.TargetKubernetes {
		return nil, backend.NewError(desired.Runtime.Target, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes runtime backend cannot execute target %q", desired.Runtime.Target),
			"set spec.runtime.target to 'kubernetes'", nil)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	if desired.Isolation.Level != intent.IsolationSandboxed && desired.Isolation.Level != intent.IsolationStrict {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported isolation level %q (must be 'sandboxed' or 'strict')", desired.Isolation.Level),
			"set spec.isolation.level to 'sandboxed' or 'strict'", intent.ErrValidation)
	}
	if desired.Network.Default != "" && desired.Network.Default != "deny" {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentNetworkPolicy, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("network.default=%q violates mandatory default-deny egress invariant", desired.Network.Default),
			"set spec.network.default to 'deny'", intent.ErrValidation)
	}
	if desired.Tools.Browser && desired.Tools.BrowserPolicy != nil && desired.Tools.BrowserPolicy.AllowNoSandbox {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"browser allowNoSandbox=true is forbidden (ADR-012)",
			"disable allowNoSandbox and run Chromium with internal sandbox under gVisor", intent.ErrValidation)
	}

	normCfg, err := normalizeAndValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	if normCfg.MaxSessionsLimit > 0 && desired.Scale.MaxSessions > normCfg.MaxSessionsLimit {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("requested scale.maxSessions (%d) exceeds backend limit (%d)", desired.Scale.MaxSessions, normCfg.MaxSessionsLimit),
			"reduce scale.maxSessions or increase backend MaxSessionsLimit", nil)
	}

	// Enforce C-03: expose: env credentials are forbidden alongside SNAPSHOT_FIDELITY_MEMORY
	// and golden ActorTemplate snapshots, and forbidden under strict isolation or without UnsafeAllowEnv.
	if err := validateEnvCredentialSnapshotPolicy(desired, normCfg); err != nil {
		return nil, err
	}

	// Enforce ADR-006 scale/idleSuspend capability alignment.
	if desired.Scale.IdleSuspend && !normCfg.SupportsIdleSuspend {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"idle suspension requested (scale.idleSuspend=true) but idle suspend is not enabled on this runtime",
			"set scale.idleSuspend=false or enable SupportsIdleSuspend on the runtime configuration",
			nil)
	}

	// Render hardened openclaw.json (protocol: 4, device-ed25519, zero dangerouslyDisableDeviceAuth,
	// zero wildcard origins, zero --no-sandbox, zero raw CDP :9222).
	modelEndpoint := normCfg.ModelGatewayEndpoint
	if cfg.ModelGatewayEndpointFunc != nil {
		modelEndpoint, err = cfg.ModelGatewayEndpointFunc(backend.WorkloadRefFromIntent(desired))
		if err == nil && strings.TrimSpace(modelEndpoint) == "" {
			err = errors.New("empty endpoint")
		}
		if err != nil {
			return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("failed to resolve model gateway endpoint: %v", err),
				"configure the model gateway backend", intent.ErrValidation)
		}
	}
	renderedCfg, err := openclaw.Render(desired, openclaw.RenderOptions{
		ModelGatewayEndpoint:  modelEndpoint,
		BrowserBrokerEndpoint: normCfg.BrowserBrokerEndpoint,
		AllowedOrigins:        slices.Clone(normCfg.AllowedOrigins),
		GatewayPort:           normCfg.GatewayPort,
	})
	if err != nil {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("failed to render hardened OpenClaw configuration: %v", err),
			"fix invalid gateway, origin, model, or browser configuration",
			intent.ErrValidation)
	}
	if err := openclaw.ValidateRenderedJSON(renderedCfg.JSON); err != nil {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("rendered OpenClaw configuration failed security audit: %v", err),
			"remove forbidden keys or secret literals",
			intent.ErrValidation)
	}

	rawNamespace := strings.TrimSpace(desired.Namespace)
	if rawNamespace == "" {
		rawNamespace = "default"
	}
	tenant := tenantLabelValue(rawNamespace)
	workloadName := sanitizeDNSLabel(desired.Name)
	if workloadName == "" {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("workload name %q cannot be mapped to a valid identifier", desired.Name),
			"use an RFC 1123 lowercase alphanumeric workload name", intent.ErrValidation)
	}

	atespaceName := atespaceNameForRef(ref)
	workerNamespace := workerNamespaceForTenant(normCfg.WorkerNamespacePrefix, rawNamespace)
	workerPoolName := workerPoolNameForWorkload(desired.Name)
	actorName := actorNameForRef(ref)
	workloadLabel := hashedDNSLabel(workloadName, strings.TrimSpace(desired.Name), 63)

	baseLabels := buildLabels(ref, tenant, opts.OwnershipLabels)
	workerSelector := map[string]string{
		ownership.LabelManagedBy: ownership.ManagedByValue,
		LabelTenant:              tenant,
		LabelWorkloadKey:         workloadLabel,
		LabelSandboxClass:        normCfg.SandboxClass,
	}

	spiffeIDs := slices.Clone(normCfg.IngressAllowedSPIFFEIDs)
	perActorAuthID := fmt.Sprintf("per-actor-auth/%s/%s", atespaceName, actorName)

	atespace := Atespace{
		Name:                    atespaceName,
		TenantID:                tenant,
		Labels:                  maps.Clone(baseLabels),
		Annotations:             map[string]string{ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10)},
		IngressAllowedSPIFFEIDs: slices.Clone(spiffeIDs),
	}

	workerPoolLabels := maps.Clone(baseLabels)
	workerPoolLabels[LabelWorkerPoolIsolation] = WorkerPoolIsolationValue
	workerPoolLabels[LabelSandboxClass] = normCfg.SandboxClass
	workerPoolLabels[LabelTenant] = tenant
	workerPoolLabels[LabelWorkloadKey] = workloadLabel

	workerPool := WorkerPool{
		APIVersion:           AteAPIGroupVersion,
		Kind:                 "WorkerPool",
		Name:                 workerPoolName,
		Namespace:            workerNamespace,
		TenantID:             tenant,
		Labels:               workerPoolLabels,
		Annotations:          map[string]string{ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10)},
		Replicas:             normCfg.WorkerPoolReplicas,
		WorkerImage:          normCfg.WorkerImage,
		SandboxClasses:       []SandboxClassRef{{Name: normCfg.SandboxClass}},
		CPURequestMillicores: maxInt64(normCfg.ActorCPUMillicores/4, 250),
		CPULimitMillicores:   normCfg.WorkerPoolCPUMillicores,
		MemoryRequestBytes:   minInt64(normCfg.ActorMemoryBytes, normCfg.WorkerPoolMemoryBytes),
		MemoryLimitBytes:     normCfg.WorkerPoolMemoryBytes,
	}

	volumes, mounts := buildCanonicalVolumes(desired, normCfg)

	snapshotFidelity := normCfg.PreferredSnapshotFidelity
	goldenSnapshot := normCfg.goldenSnapshotsEnabled()
	// ADR-016.1: expose: env is a capability error on Kubernetes (refused above),
	// so the compiled workload never carries unsafe env credentials and never
	// downgrades fidelity to SNAPSHOT_FIDELITY_NONE (absent from ateapi v1.0.1).
	unsafeEnv := false

	// Immutable ActorTemplate revision identifier derived from ALL immutable template inputs.
	templateRevision := computeTemplateRevision(templateRevisionInput{
		Image:            normCfg.OpenClawImage,
		ConfigSHA256:     renderedCfg.SHA256,
		Generation:       desired.Generation,
		SnapshotFidelity: snapshotFidelity,
		GoldenSnapshot:   goldenSnapshot,
		SandboxClass:     normCfg.SandboxClass,
		CPUMillicores:    normCfg.ActorCPUMillicores,
		MemoryBytes:      normCfg.ActorMemoryBytes,
		GatewayPort:      normCfg.GatewayPort,
		AllowedSPIFFEIDs: spiffeIDs,
		Volumes:          volumes,
	})
	templateName := joinDNSLabelSuffix(actorName, templateRevision, 63)

	// C-04: NEVER place OPENCLAW_GATEWAY_TOKEN or shared device/private keys in ActorTemplate env.
	// Only non-secret runtime wiring metadata belongs in golden ActorTemplate container env.
	templateEnv := []EnvVar{
		{Name: "OPENCLAW_GATEWAY_MODE", Value: openclaw.RequiredGatewayMode},
		{Name: "OPENCLAW_GATEWAY_BIND", Value: openclaw.RequiredGatewayBind},
		// ADR-017.1: the rendered config is secret-free, so it rides in env and the
		// entrypoint writes it to the state mount (ADR-016.4 delivery is deferred).
		{Name: "OPENCLAW_CONFIG_PATH", Value: StateOpenClawConfigPath},
		{Name: EnvOpenClawConfigB64, Value: base64.StdEncoding.EncodeToString(renderedCfg.JSON)},
	}
	if containsSecretValue(string(renderedCfg.JSON)) {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			"C-04/ADR-017.1 violation: rendered openclaw.json contains a secret literal and cannot be placed in snapshotted env",
			"use mediated credential references in the OpenClaw configuration", intent.ErrValidation)
	}

	templateAnnotations := map[string]string{
		ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10),
		AnnotationOpenClawConfigSHA256: renderedCfg.SHA256,
	}

	actorTemplate := ActorTemplate{
		Atespace:       atespaceName,
		Name:           templateName,
		Labels:         maps.Clone(baseLabels),
		Annotations:    templateAnnotations,
		WorkerSelector: workerSelector,
		SandboxClass:   normCfg.SandboxClass,
		Containers: []ActorContainerSpec{
			{
				Name:  "openclaw",
				Image: normCfg.OpenClawImage,
				Args: []string{"/bin/sh", "-c", configEntrypoint,
					"openclaw-entrypoint", "--bind", openclaw.RequiredGatewayBind,
					"--port", strconv.Itoa(normCfg.GatewayPort)},
				Env: templateEnv,
				WakeupProbe: &HTTPProbe{
					Path:           DefaultWakeupProbePath,
					Port:           int32(normCfg.GatewayPort),
					TimeoutSeconds: DefaultWakeupProbeTimeoutSeconds,
				},
				VolumeMounts: mounts,
				SecurityContext: ActorSecurityContext{
					RunAsNonRoot:             true,
					RunAsUser:                NonRootActorUID,
					RunAsGroup:               NonRootActorGID,
					AllowPrivilegeEscalation: false,
					ReadOnlyRootFilesystem:   true,
					CapabilitiesDrop:         []string{"ALL"},
				},
			},
		},
		Resources: ActorResourceRequirements{
			CPUMillicores: normCfg.ActorCPUMillicores,
			MemoryBytes:   normCfg.ActorMemoryBytes,
		},
		SnapshotConfig: SnapshotConfig{
			PreferredFidelity: snapshotFidelity,
			GoldenSnapshot:    goldenSnapshot,
		},
		Volumes: volumes,
		IngressAuth: IngressAuthConfig{
			PerActorAuth:          true,
			AllowedSPIFFEIDs:      slices.Clone(spiffeIDs),
			RequireDeviceIdentity: true,
			GatewayProtocol:       openclaw.RequiredGatewayProtocol,
			TokenDeliveryMode:     TokenDeliveryModePerActorRuntime,
		},
	}

	actorAnnotations := map[string]string{
		ownership.AnnotationGeneration: strconv.FormatInt(desired.Generation, 10),
		AnnotationOpenClawConfigSHA256: renderedCfg.SHA256,
		AnnotationPerActorAuthID:       perActorAuthID,
		AnnotationBrowserEnabled:       strconv.FormatBool(desired.Tools.Browser),
		AnnotationUnsafeEnvActive:      strconv.FormatBool(unsafeEnv),
	}

	actor := Actor{
		Atespace:                atespaceName,
		Name:                    actorName,
		TemplateName:            templateName,
		Generation:              desired.Generation,
		Labels:                  maps.Clone(baseLabels),
		Annotations:             actorAnnotations,
		SandboxClass:            normCfg.SandboxClass,
		WorkerPoolName:          workerPoolName,
		WorkerNamespace:         workerNamespace,
		Volumes:                 slices.Clone(volumes),
		OpenClawConfigJSON:      slices.Clone(renderedCfg.JSON),
		OpenClawConfigSHA256:    renderedCfg.SHA256,
		PerActorAuthID:          perActorAuthID,
		IngressAllowedSPIFFEIDs: slices.Clone(spiffeIDs),
	}

	compiled := &CompiledWorkload{
		Atespace:       atespace,
		WorkerPool:     workerPool,
		ActorTemplate:  actorTemplate,
		Actor:          actor,
		RenderedConfig: renderedCfg,
	}

	if err := ValidateCompiledWorkload(compiled, desired); err != nil {
		return nil, err
	}
	return compiled, nil
}

// ValidateCompiledWorkload statically audits all binding security invariants (C-03, C-04,
// C-06, C-10, NT-09, ADR-006, ADR-011) on compiled Substrate resources before any API call.
func ValidateCompiledWorkload(compiled *CompiledWorkload, desired *intent.OpenClawIntent) error {
	if compiled == nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"compiled workload must not be nil", "compile workload before validation", intent.ErrValidation)
	}
	if err := ValidateWorkerPoolSecurity(compiled.WorkerPool, compiled.ActorTemplate.Resources); err != nil {
		return err
	}
	hasEnvCreds := desired != nil && hasUnsafeEnvCredentials(desired)
	if err := ValidateActorTemplateSecurity(compiled.ActorTemplate, hasEnvCreds); err != nil {
		return err
	}
	if strings.TrimSpace(compiled.Actor.PerActorAuthID) == "" {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"actor missing unique per-actor gateway auth identifier (C-04)",
			"configure unique per-actor auth outside golden ActorTemplate snapshots",
			intent.ErrValidation)
	}
	if err := validateSPIFFEIDs(compiled.Actor.IngressAllowedSPIFFEIDs); err != nil {
		return err
	}
	if err := openclaw.ValidateRenderedJSON(compiled.Actor.OpenClawConfigJSON); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("actor OpenClaw config failed security validation: %v", err),
			"render hardened OpenClaw configuration via internal/openclaw.Render",
			intent.ErrValidation)
	}
	return nil
}

// ValidateWorkerPoolSecurity enforces C-06 (memory padding >= +256 MiB, gVisor sandbox class,
// per-tenant namespace isolation metadata) and C-10 (digest-pinned worker image).
func ValidateWorkerPoolSecurity(pool WorkerPool, actorResources ActorResourceRequirements) error {
	if err := bootstrap.ValidateImageReference(pool.WorkerImage, true); err != nil {
		return err
	}
	if len(pool.SandboxClasses) == 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"worker pool must specify sandbox class gvisor (never fall back to runc)",
			"configure sandbox class gvisor", nil)
	}
	for _, sc := range pool.SandboxClasses {
		if sc.Name != GVisorSandboxClass {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("forbidden sandbox class %q on WorkerPool (C-06: only gvisor permitted, never runc)", sc.Name),
				"use sandbox class gvisor", nil)
		}
	}
	minWorkerMem := actorResources.MemoryBytes + MinWorkerPoolMemoryPaddingBytes
	if pool.MemoryLimitBytes < minWorkerMem {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("WorkerPool memory limit (%d bytes) must be padded by at least +%d bytes (+256 MiB) above Actor memory limit (%d bytes) to prevent AssignWorker deadlock (C-06 / W0-P04)",
				pool.MemoryLimitBytes, MinWorkerPoolMemoryPaddingBytes, actorResources.MemoryBytes),
			"increase WorkerPool memory limit to at least actorMemoryBytes + 268435456",
			intent.ErrValidation)
	}
	if pool.CPULimitMillicores < actorResources.CPUMillicores {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("WorkerPool CPU limit (%dm) is below Actor CPU limit (%dm)",
				pool.CPULimitMillicores, actorResources.CPUMillicores),
			"set WorkerPool CPU limit >= Actor CPU limit",
			intent.ErrValidation)
	}
	if strings.TrimSpace(pool.Namespace) == "" || strings.TrimSpace(pool.TenantID) == "" {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"WorkerPool missing per-tenant namespace isolation metadata (C-06)",
			"assign a dedicated per-tenant namespace and TenantID to each WorkerPool",
			intent.ErrValidation)
	}
	if pool.Labels[LabelWorkerPoolIsolation] != WorkerPoolIsolationValue || pool.Labels[LabelTenant] == "" {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"WorkerPool missing required per-tenant isolation labels (C-06)",
			"attach kubeclaw.ai/workerpool-isolation=per-tenant and kubeclaw.ai/tenant labels",
			intent.ErrValidation)
	}
	return nil
}

// ValidateActorTemplateSecurity enforces C-03, C-04 (NT-09), C-06, and C-10 on an ActorTemplate.
func ValidateActorTemplateSecurity(tmpl ActorTemplate, hasEnvCredentials bool) error {
	if tmpl.SandboxClass != GVisorSandboxClass {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("ActorTemplate sandbox class %q rejected (only %q allowed, never runc)", tmpl.SandboxClass, GVisorSandboxClass),
			"configure sandbox class gvisor", nil)
	}

	// C-03 / ADR-016.1: env credentials are never valid on Kubernetes.
	if hasEnvCredentials {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeCapabilityUnsupported,
			"C-03 / ADR-016.1: expose: env credentials are not supported on the Kubernetes target",
			"use expose: mediated or expose: gateway credentials", nil)
	}

	// Only fidelities ateapi v1.0.1 accepts may reach the wire (F7).
	if err := validateSnapshotFidelity(tmpl.SnapshotConfig.PreferredFidelity, true); err != nil {
		return err
	}

	// C-04: Require per-actor auth + atenet-router SPIFFE mTLS + WS protocol 4 + device identity.
	if !tmpl.IngressAuth.PerActorAuth {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"C-04 violation: ActorTemplate must enforce unique per-actor gateway auth (never shared golden token)",
			"enable IngressAuth.PerActorAuth", intent.ErrValidation)
	}
	if !tmpl.IngressAuth.RequireDeviceIdentity || tmpl.IngressAuth.GatewayProtocol != openclaw.RequiredGatewayProtocol {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"ADR-006 violation: ActorTemplate must enforce OpenClaw WS protocol 4 and device identity",
			"set GatewayProtocol=4 and RequireDeviceIdentity=true", intent.ErrValidation)
	}
	if err := validateSPIFFEIDs(tmpl.IngressAuth.AllowedSPIFFEIDs); err != nil {
		return err
	}

	if len(tmpl.Containers) == 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"ActorTemplate must define at least one container", "add the OpenClaw container spec", intent.ErrValidation)
	}

	for _, c := range tmpl.Containers {
		// C-10: Digest-pinned image required.
		if err := bootstrap.ValidateImageReference(c.Image, true); err != nil {
			return err
		}

		// C-06: Hardened non-root container security context.
		sc := c.SecurityContext
		if !sc.RunAsNonRoot || sc.RunAsUser != NonRootActorUID || sc.RunAsGroup != NonRootActorGID {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: container %q must set runAsNonRoot=true, runAsUser=%d, runAsGroup=%d (got runAsNonRoot=%v, runAsUser=%d, runAsGroup=%d)",
					c.Name, NonRootActorUID, NonRootActorGID, sc.RunAsNonRoot, sc.RunAsUser, sc.RunAsGroup),
				"enforce non-root 1000:1000 on ActorTemplate containers", intent.ErrValidation)
		}
		if sc.AllowPrivilegeEscalation {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: container %q must set allowPrivilegeEscalation=false", c.Name),
				"set AllowPrivilegeEscalation=false", intent.ErrValidation)
		}
		if !sc.ReadOnlyRootFilesystem {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: container %q must set readOnlyRootFilesystem=true", c.Name),
				"set ReadOnlyRootFilesystem=true", intent.ErrValidation)
		}
		if !slices.Contains(sc.CapabilitiesDrop, "ALL") {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-06 violation: container %q must drop ALL capabilities", c.Name),
				"set capabilities.drop=[ALL]", intent.ErrValidation)
		}

		// Forbid --no-sandbox and secret literals in container args.
		for _, arg := range c.Args {
			if strings.Contains(arg, "--no-sandbox") {
				return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
					fmt.Sprintf("forbidden flag --no-sandbox detected in container %q args", c.Name),
					"remove --no-sandbox from container arguments", intent.ErrValidation)
			}
			if containsSecretValue(arg) {
				return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
					fmt.Sprintf("C-04/NT-09 violation: secret literal detected in container %q args", c.Name),
					"remove secret material from container arguments", intent.ErrValidation)
			}
		}

		// C-04 / NT-09: ZERO OPENCLAW_GATEWAY_TOKEN, device keys, or secret literals in ActorTemplate env.
		for _, env := range c.Env {
			if err := validateGoldenTemplateEnvVar(env); err != nil {
				return err
			}
		}
	}

	// Scan template annotations and labels for accidentally leaked secrets (NT-09).
	for k, v := range tmpl.Annotations {
		if containsSecretValue(v) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: secret-like value detected in ActorTemplate annotation %q", k),
				"never place secret material in ActorTemplate metadata or snapshots", intent.ErrValidation)
		}
	}
	for k, v := range tmpl.Labels {
		if containsSecretValue(v) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: secret-like value detected in ActorTemplate label %q", k),
				"never place secret material in ActorTemplate metadata or snapshots", intent.ErrValidation)
		}
	}

	return nil
}

func validateGoldenTemplateEnvVar(env EnvVar) error {
	upperName := strings.ToUpper(strings.TrimSpace(env.Name))
	for _, frag := range forbiddenGoldenEnvKeyFragments {
		if strings.Contains(upperName, frag) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/NT-09 violation: forbidden secret/auth env var %q in ActorTemplate (never bake OPENCLAW_GATEWAY_TOKEN or shared device keys into golden ActorTemplate snapshots)", env.Name),
				"deliver per-actor auth outside golden ActorTemplate env and mediate provider credentials",
				intent.ErrValidation)
		}
	}
	if containsSecretValue(env.Value) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04/NT-09 violation: secret literal detected in ActorTemplate env var %q", env.Name),
			"remove plaintext secrets from ActorTemplate container env",
			intent.ErrValidation)
	}
	return nil
}

func containsSecretValue(val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	for _, pat := range goldenEnvSecretValuePatterns {
		if pat.MatchString(val) {
			return true
		}
	}
	return false
}

func validateSnapshotFidelity(fidelity SnapshotFidelity, requireExplicit bool) error {
	switch fidelity {
	case SnapshotFidelityVolumes, SnapshotFidelityRootFS, SnapshotFidelityMemory:
		return nil
	case SnapshotFidelityNone:
		// ADR-016.1 / F7: ateapi v1.0.1 rejects SNAPSHOT_FIDELITY_NONE.
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
			"SNAPSHOT_FIDELITY_NONE is not supported on the Kubernetes target (Agent Substrate v1.0.1 always snapshots, ADR-016.1)",
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS or SNAPSHOT_FIDELITY_MEMORY; disable golden snapshots with GoldenSnapshots=false",
			nil)
	case "", SnapshotFidelityUnspecified:
		if requireExplicit {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeCapabilityUnsupported,
				"ActorTemplate snapshot fidelity must be explicit (ateapi v1.0.1 rejects SNAPSHOT_FIDELITY_UNSPECIFIED)",
				"set SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS or SNAPSHOT_FIDELITY_MEMORY",
				nil)
		}
		return nil
	default:
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("unsupported snapshot fidelity %q", fidelity),
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS, or SNAPSHOT_FIDELITY_MEMORY",
			intent.ErrValidation)
	}
}

func validateSPIFFEIDs(ids []string) error {
	if len(ids) == 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"C-04 violation: at least one atenet-router SPIFFE mTLS identity is required in ingress-allowed-spiffe-ids",
			fmt.Sprintf("configure IngressAllowedSPIFFEIDs (e.g. %s)", DefaultRouterAllowedSPIFFEID),
			intent.ErrValidation)
	}
	for _, raw := range ids {
		if err := validateSingleSPIFFEID(raw); err != nil {
			return err
		}
	}
	return nil
}

func validateSingleSPIFFEID(raw string) error {
	id := strings.TrimSpace(raw)
	if id != raw || id == "" || strings.ContainsAny(id, "* \t\r\n?#\\") || !strings.HasPrefix(id, "spiffe://") {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: invalid or wildcard SPIFFE identity %q", raw),
			"use explicit spiffe://<trust-domain>/ns/<namespace>/sa/<service-account> identities without wildcards",
			intent.ErrValidation)
	}
	rest := strings.TrimPrefix(id, "spiffe://")
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx <= 0 || slashIdx == len(rest)-1 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: SPIFFE identity %q must include a valid trust domain and non-empty workload path", raw),
			"use spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>",
			intent.ErrValidation)
	}
	trustDomain := rest[:slashIdx]
	pathPart := rest[slashIdx+1:]

	if len(trustDomain) > 255 || strings.HasPrefix(trustDomain, ".") || strings.HasSuffix(trustDomain, ".") || strings.Contains(trustDomain, "..") {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: SPIFFE identity %q has invalid trust domain %q", raw, trustDomain),
			"use a valid lowercase RFC 1123 trust domain (e.g. cluster.local)",
			intent.ErrValidation)
	}
	for _, label := range strings.Split(trustDomain, ".") {
		if !spiffeTrustDomainLabelRegex.MatchString(label) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04 violation: SPIFFE identity %q has invalid trust-domain label %q", raw, label),
				"trust-domain labels must be lowercase alphanumeric with interior hyphens only",
				intent.ErrValidation)
		}
	}

	segments := strings.Split(pathPart, "/")
	if len(segments) == 0 {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: SPIFFE identity %q has empty workload path", raw),
			"specify a non-empty SPIFFE workload path",
			intent.ErrValidation)
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || !spiffePathSegmentRegex.MatchString(seg) {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04 violation: SPIFFE identity %q contains invalid path segment %q", raw, seg),
				"avoid empty, '.', or '..' path segments in SPIFFE IDs",
				intent.ErrValidation)
		}
	}
	return nil
}

func validateEnvCredentialSnapshotPolicy(desired *intent.OpenClawIntent, cfg Config) error {
	if !hasUnsafeEnvCredentials(desired) {
		return nil
	}
	if desired.Isolation.Level == intent.IsolationStrict {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			"C-03 violation: expose: env credentials are forbidden under strict isolation",
			"use expose: mediated or expose: gateway credentials",
			intent.ErrValidation)
	}
	for _, c := range desired.Credentials {
		if c.Expose == intent.CredentialExposeEnv && !c.UnsafeAllowEnv {
			return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-03 violation: credential %q uses expose: env without explicit unsafeAllowEnv opt-in", c.Name),
				"use expose: mediated or set unsafeAllowEnv: true under non-strict isolation with snapshots disabled",
				intent.ErrValidation)
		}
	}
	// ADR-016.1 (F7): production always snapshots and Agent Substrate v1.0.1 has
	// no SNAPSHOT_FIDELITY_NONE, so env-exposed (or memory-snapshot-incompatible)
	// credentials are a capability error on the Kubernetes target regardless of cfg.
	_ = cfg
	return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeCapabilityUnsupported,
		"C-03 / ADR-016.1: expose: env credentials are not supported on the Kubernetes target (Agent Substrate always snapshots; SNAPSHOT_FIDELITY_NONE does not exist)",
		"use expose: mediated or expose: gateway credentials",
		nil)
}

func hasUnsafeEnvCredentials(desired *intent.OpenClawIntent) bool {
	if desired == nil {
		return false
	}
	if desired.HasUnsafeEnvCredentials() {
		return true
	}
	for _, c := range desired.Credentials {
		if c.IncompatibleWithMemorySnapshot {
			return true
		}
	}
	return false
}

func buildCanonicalVolumes(desired *intent.OpenClawIntent, cfg Config) ([]ActorVolume, []VolumeMount) {
	if !desired.Persistence.Enabled {
		return nil, nil
	}
	kind := cfg.VolumeKind
	if kind == "" {
		kind = VolumeKindExternal
	}
	csiName := ""
	if kind == VolumeKindExternal {
		csiName = cfg.CSIDriverConfigName
		if csiName == "" {
			csiName = DefaultCSIDriverConfigName
		}
	}
	sizeBytes := desired.Persistence.SizeBytes
	if sizeBytes <= 0 {
		sizeBytes = 20 * 1024 * 1024 * 1024
	}
	// ADR-011: Keep logical volume names ("workspace", "openclaw-state") and mount paths
	// strictly immutable across OpenClaw versions and UpdateActor upgrades.
	volumes := []ActorVolume{
		{
			Name:                CanonicalWorkspaceVolumeName,
			Kind:                kind,
			MountPath:           DefaultWorkspaceMountPath,
			SizeBytes:           sizeBytes,
			CSIDriverConfigName: csiName,
		},
		{
			Name:                CanonicalStateVolumeName,
			Kind:                kind,
			MountPath:           DefaultOpenClawStateMountPath,
			SizeBytes:           sizeBytes,
			CSIDriverConfigName: csiName,
		},
	}
	mounts := []VolumeMount{
		{
			Name:      CanonicalWorkspaceVolumeName,
			MountPath: DefaultWorkspaceMountPath,
		},
		{
			Name:      CanonicalStateVolumeName,
			MountPath: DefaultOpenClawStateMountPath,
		},
	}
	return volumes, mounts
}

func buildLabels(ref backend.WorkloadRef, tenant string, extra map[string]string) map[string]string {
	labels := make(map[string]string, len(extra)+5)
	for k, v := range extra {
		labels[k] = v
	}
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[ownership.LabelComponent] = string(backend.ComponentRuntime)
	labels[LabelTenant] = tenant
	if v := sanitizeDNSLabel(ref.Name); v != "" {
		labels[ownership.LabelOwnerName] = v
		labels[ownership.LabelAppInstance] = v
	}
	if v := sanitizeDNSLabel(ref.Namespace); v != "" {
		labels[ownership.LabelOwnerNamespace] = v
	}
	return labels
}

type templateRevisionInput struct {
	Image            string
	ConfigSHA256     string
	Generation       int64
	SnapshotFidelity SnapshotFidelity
	GoldenSnapshot   bool
	SandboxClass     string
	CPUMillicores    int64
	MemoryBytes      int64
	GatewayPort      int
	AllowedSPIFFEIDs []string
	Volumes          []ActorVolume
}

func tenantLabelValue(rawNamespace string) string {
	raw := strings.TrimSpace(rawNamespace)
	if raw == "" {
		return "default"
	}
	san := sanitizeDNSLabel(raw)
	if san == "" {
		san = "tenant"
	}
	return hashedDNSLabel(san, raw, 63)
}

func atespaceNameForRef(ref backend.WorkloadRef) string {
	rawNS := strings.TrimSpace(ref.Namespace)
	if rawNS == "" {
		rawNS = "default"
	}
	rawName := strings.TrimSpace(ref.Name)
	sanNS := sanitizeDNSLabel(rawNS)
	if sanNS == "" {
		sanNS = "default"
	}
	sanName := sanitizeDNSLabel(rawName)
	if sanName == "" {
		sanName = "openclaw"
	}
	// Always append a deterministic hash of rawNS\x00rawName so neither 63-char truncation,
	// separator sanitization, nor namespace/name boundary shifts ("a-b"/"c" vs "a"/"b-c")
	// can ever collide across tenants or workloads (C-06).
	base := "kc-" + sanNS + "-" + sanName
	suffix := shortHash(rawNS + "\x00" + rawName)
	return joinDNSLabelSuffix(base, suffix, 63)
}

func actorNameForRef(ref backend.WorkloadRef) string {
	rawName := strings.TrimSpace(ref.Name)
	san := sanitizeDNSLabel(rawName)
	if san == "" {
		return "openclaw"
	}
	return hashedDNSLabel(san, rawName, 44)
}

func workerNamespaceForTenant(prefix, rawTenant string) string {
	rawP := strings.TrimSpace(prefix)
	if rawP == "" {
		rawP = DefaultWorkerNamespacePrefix
	}
	sanP := sanitizeDNSLabel(rawP)
	if sanP == "" {
		sanP = DefaultWorkerNamespacePrefix
	}
	rawT := strings.TrimSpace(rawTenant)
	if rawT == "" {
		rawT = "default"
	}
	sanT := sanitizeDNSLabel(rawT)
	if sanT == "" {
		sanT = "default"
	}
	cand := sanP + "-" + sanT
	if len(cand) <= 63 && sanT == rawT && sanP == rawP {
		return cand
	}
	// Append a deterministic short SHA-256 suffix within 63 chars whenever truncation
	// or sanitization alters the identifier to prevent cross-tenant collisions (C-06).
	return joinDNSLabelSuffix(cand, shortHash(rawP+"\x00"+rawT), 63)
}

func workerPoolNameForWorkload(rawWorkloadName string) string {
	raw := strings.TrimSpace(rawWorkloadName)
	san := sanitizeDNSLabel(raw)
	if san == "" {
		san = "openclaw"
	}
	cand := san + "-pool"
	if len(cand) <= 63 && san == raw {
		return cand
	}
	return joinDNSLabelSuffix(cand, shortHash(raw), 63)
}

func hashedDNSLabel(sanitized, rawCanonical string, maxLen int) string {
	if len(sanitized) <= maxLen && sanitized == rawCanonical {
		return sanitized
	}
	return joinDNSLabelSuffix(sanitized, shortHash(rawCanonical), maxLen)
}

func joinDNSLabelSuffix(base, suffix string, maxLen int) string {
	if suffix == "" {
		return truncateDNSLabel(base, maxLen)
	}
	maxBase := maxLen - 1 - len(suffix)
	if maxBase <= 0 {
		return truncateDNSLabel(suffix, maxLen)
	}
	trimmedBase := truncateDNSLabel(base, maxBase)
	if trimmedBase == "" {
		return truncateDNSLabel(suffix, maxLen)
	}
	return trimmedBase + "-" + suffix
}

func shortHash(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:5]) // 10 hex chars (40-bit deterministic suffix)
}

func computeTemplateRevision(in templateRevisionInput) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "img=%s|cfg=%s|gen=%d|fid=%s|gold=%t|sc=%s|cpu=%d|mem=%d|port=%d",
		in.Image, in.ConfigSHA256, in.Generation, in.SnapshotFidelity, in.GoldenSnapshot,
		in.SandboxClass, in.CPUMillicores, in.MemoryBytes, in.GatewayPort)
	sortedSPIFFE := slices.Clone(in.AllowedSPIFFEIDs)
	slices.Sort(sortedSPIFFE)
	for _, id := range sortedSPIFFE {
		_, _ = fmt.Fprintf(h, "|spiffe=%s", id)
	}
	for _, v := range in.Volumes {
		_, _ = fmt.Fprintf(h, "|vol=%s:%s:%s:%d:%s",
			v.Name, v.Kind, v.MountPath, v.SizeBytes, v.CSIDriverConfigName)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("g%d-%s", in.Generation, sum[:8])
}

func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func truncateDNSLabel(s string, maxLen int) string {
	if len(s) <= maxLen {
		return strings.Trim(s, "-")
	}
	return strings.TrimRight(s[:maxLen], "-")
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// configEntrypoint writes the secret-free openclaw.json from env to the state mount
// (mode 0600, atomic rename) and then execs the Gateway with the remaining args. It
// fails closed (does not start the Gateway) if the config is missing or unwritable.
//
// Token delivery (ADR-016.4) is deferred, and C-04 forbids tokens in snapshotted env. The
// Gateway auth token and the model gateway token are therefore random per boot, generated
// in the process only: never in template env, on disk or known to KubeClaw. The Gateway
// runs and answers health, but no client can authenticate and model calls are refused by
// the gateway (fail closed) until delivery lands (ADR-020, backlog N1).
const configEntrypoint = `set -eu
umask 077
: "${` + EnvOpenClawConfigB64 + `:?missing config}"
node -e 'const fs=require("fs");const p=process.env.OPENCLAW_CONFIG_PATH;const b=Buffer.from(process.env.` + EnvOpenClawConfigB64 + `,"base64");JSON.parse(b);fs.writeFileSync(p+".tmp",b,{mode:0o600});fs.renameSync(p+".tmp",p)'
unset ` + EnvOpenClawConfigB64 + `
rnd() { node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))'; }
` + gatewayTokenEnvVar + `=$(rnd); export ` + gatewayTokenEnvVar + `
` + openclaw.DefaultModelGatewayTokenEnvVar + `=$(rnd); export ` + openclaw.DefaultModelGatewayTokenEnvVar + `
exec node openclaw.mjs gateway "$@"`

// gatewayTokenEnvVar is the OpenClaw Gateway auth token env read by openclaw.json.
const gatewayTokenEnvVar = "OPENCLAW_GATEWAY_TOKEN"
