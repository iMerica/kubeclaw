package tools

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	nonRootUIDGIDRegex = regexp.MustCompile(`^[1-9][0-9]*(?::[1-9][0-9]*)?$`)
	loopbackPortRegex  = regexp.MustCompile(`^127\.0\.0\.1:([1-9][0-9]*):([1-9][0-9]*)(?:/tcp4?)?$`)
)

// ValidateBrowserIsolationIntent verifies fail-closed that desired BrowserIsolationIntent
// does not weaken any ADR-012 / C-08 / NT-10 security invariant.
func ValidateBrowserIsolationIntent(policy *intent.BrowserIsolationIntent) error {
	if policy == nil {
		return nil
	}
	if policy.AllowNoSandbox {
		return policyViolation("tools.browserPolicy.allowNoSandbox must be false (NT-10 / C-08)")
	}
	if !policy.SeparateSandbox {
		return policyViolation("tools.browserPolicy.separateSandbox must be true (ADR-012)")
	}
	if policy.WorkspaceAccess {
		return policyViolation("tools.browserPolicy.workspaceAccess must be false (zero /workspace mount, ADR-012)")
	}
	if policy.StateAccess {
		return policyViolation("tools.browserPolicy.stateAccess must be false (zero /home/node/.openclaw mount, ADR-012)")
	}
	if policy.CredentialAccess {
		return policyViolation("tools.browserPolicy.credentialAccess must be false (zero secrets in browser sandbox, ADR-012)")
	}
	if !policy.ReadOnlyRootFilesystem {
		return policyViolation("tools.browserPolicy.readOnlyRootFilesystem must be true (--read-only, ADR-012)")
	}
	if !policy.RunAsNonRoot {
		return policyViolation("tools.browserPolicy.runAsNonRoot must be true (uid 1000:1000, ADR-012)")
	}
	if !policy.DropAllCapabilities {
		return policyViolation("tools.browserPolicy.dropAllCapabilities must be true (--cap-drop=ALL, ADR-012)")
	}
	if policy.AllowPrivilegeEscalation {
		return policyViolation("tools.browserPolicy.allowPrivilegeEscalation must be false (no-new-privileges, ADR-012)")
	}
	if policy.AutomountServiceAccountToken {
		return policyViolation("tools.browserPolicy.automountServiceAccountToken must be false (ADR-012)")
	}
	if !policy.EgressFollowsNetworkPolicy {
		return policyViolation("tools.browserPolicy.egressFollowsNetworkPolicy must be true (ADR-012)")
	}
	return nil
}

// AuditBrowserCommandSpec performs strict static C-01 and NT-10 security auditing on a
// CommandSpec intended to launch the separate browser container.
// Only `docker` and `sbx` binaries are allowlisted; shell wrappers and arbitrary sbx
// flags before `docker run` are rejected fail-closed.
func AuditBrowserCommandSpec(spec dockerruntime.CommandSpec) error {
	bin := spec.Bin
	if bin == "" || strings.TrimSpace(bin) != bin || strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\x00\n\r\t ") {
		return policyViolation("browser command binary must be a clean executable path without whitespace or control characters (C-01)")
	}
	base := filepath.Base(bin)
	if base != DefaultDockerBinary && base != DefaultSBXBinary {
		return policyViolation(fmt.Sprintf("browser command binary %q is not in allowlist (%s, %s) (C-01)", base, DefaultSBXBinary, DefaultDockerBinary))
	}

	// Pre-scan all env, stdin, and args before flag parsing so no value arg can skip checks.
	for _, env := range spec.Env {
		if strings.ContainsAny(env, "\x00\n\r") {
			return policyViolation("browser command environment contains control characters (NT-10)")
		}
		if err := checkBrowserEnv(env); err != nil {
			return err
		}
	}
	if len(spec.Stdin) > 0 {
		if err := dockerstorage.ScanZeroSecrets(spec.Stdin); err != nil {
			return policyViolation("browser command stdin contains secret-like literal (NT-10)")
		}
	}
	for _, arg := range spec.Args {
		if err := preScanArg(arg); err != nil {
			return err
		}
	}

	dockerArgs := spec.Args
	if base == DefaultSBXBinary {
		var err error
		dockerArgs, err = unwrapSBXDockerRunArgs(spec.Args)
		if err != nil {
			return err
		}
	}
	return AuditBrowserContainerArgs(dockerArgs)
}

// unwrapSBXDockerRunArgs strictly enforces:
//   sbx exec [--no-input] <valid-sandbox-name> docker run <args...>
func unwrapSBXDockerRunArgs(args []string) ([]string, error) {
	if len(args) < 4 || args[0] != "exec" {
		return nil, policyViolation("sbx browser launch must invoke 'sbx exec [--no-input] <sandbox> docker run ...' (C-01)")
	}
	idx := 1
	if args[idx] == "--no-input" {
		idx++
	}
	if idx+2 >= len(args) {
		return nil, policyViolation("sbx browser launch missing sandbox name or 'docker run' (C-01)")
	}
	sandboxName := args[idx]
	if err := dockerruntime.ValidateSandboxName(sandboxName); err != nil {
		return nil, policyViolation(fmt.Sprintf("invalid sbx sandbox name %q before docker run: %v (C-01)", sandboxName, err))
	}
	idx++
	if filepath.Base(args[idx]) != DefaultDockerBinary || strings.HasPrefix(args[idx], "-") {
		return nil, policyViolation(fmt.Sprintf("unexpected executable %q inside sbx exec; must invoke %q directly without shells (C-01)", args[idx], DefaultDockerBinary))
	}
	return args[idx+1:], nil
}

// AuditBrowserContainerArgs statically audits `docker run [options...] <image> [chromium-args...]`
// with strict pre-image vs post-image boundary enforcement and allowlisted Docker options (NT-10 / C-08).
func AuditBrowserContainerArgs(args []string) error {
	if len(args) == 0 || args[0] != "run" {
		return policyViolation("browser container args must begin with docker 'run'")
	}

	for _, arg := range args {
		if err := preScanArg(arg); err != nil {
			return err
		}
	}

	var (
		hasCapDropAll     bool
		hasNoNewPrivs     bool
		hasSeccompProfile bool
		hasReadOnly       bool
		hasShm512m        bool
		hasNonRootUser    bool
		hasEntrypoint     bool
		hasName           bool
	)

	// Phase 1: Parse pre-image Docker `run` flags strictly via allowlist.
	i := 1
	imageIdx := -1
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				imageIdx = i + 1
			}
			break
		}
		if !strings.HasPrefix(arg, "-") {
			imageIdx = i
			break
		}

		flagName, inlineVal, hasInline := splitFlag(arg)
		switch flagName {
		case "-d", "--detach", "--init", "--rm":
			if hasInline && inlineVal != "true" {
				return policyViolation(fmt.Sprintf("unexpected value on boolean flag %q", arg))
			}

		case "--read-only":
			if hasReadOnly {
				return policyViolation("duplicate --read-only flag is forbidden (NT-10)")
			}
			if hasInline && !strings.EqualFold(inlineVal, "true") {
				return policyViolation(fmt.Sprintf("forbidden %q on browser container (must be read-only, NT-10)", arg))
			}
			hasReadOnly = true

		case "--name":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if hasName {
				return policyViolation("duplicate --name flag is forbidden")
			}
			if err := dockerruntime.ValidateSandboxName(val); err != nil {
				return policyViolation(fmt.Sprintf("invalid browser container name %q: %v", val, err))
			}
			hasName = true
			i = nextIdx

		case "--user", "-u":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if hasNonRootUser {
				return policyViolation("duplicate --user flag is forbidden (prevents last-wins root override, NT-10)")
			}
			if err := validateNonRootUser(val); err != nil {
				return err
			}
			hasNonRootUser = true
			i = nextIdx

		case "--cap-drop":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if !strings.EqualFold(val, "ALL") {
				return policyViolation(fmt.Sprintf("browser --cap-drop must be ALL, got %q (NT-10)", val))
			}
			hasCapDropAll = true
			i = nextIdx

		case "--security-opt":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if err := classifySecurityOpt(val, &hasNoNewPrivs, &hasSeccompProfile); err != nil {
				return err
			}
			i = nextIdx

		case "--tmpfs":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if err := validateBrowserTmpfs(val); err != nil {
				return err
			}
			i = nextIdx

		case "--shm-size":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if hasShm512m {
				return policyViolation("duplicate --shm-size flag is forbidden")
			}
			if !strings.EqualFold(val, DefaultBrowserShmSize) {
				return policyViolation(fmt.Sprintf("browser --shm-size must be %s, got %q (NT-10)", DefaultBrowserShmSize, val))
			}
			hasShm512m = true
			i = nextIdx

		case "-e", "--env":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if err := checkBrowserEnv(val); err != nil {
				return err
			}
			i = nextIdx

		case "--entrypoint":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if hasEntrypoint {
				return policyViolation("duplicate --entrypoint flag is forbidden (NT-10)")
			}
			if val != DefaultBrowserEntrypoint {
				return policyViolation(fmt.Sprintf("browser --entrypoint must be %q, got %q (NT-10)", DefaultBrowserEntrypoint, val))
			}
			hasEntrypoint = true
			i = nextIdx

		case "-p", "--publish":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			if err := checkPublishedPort(val); err != nil {
				return err
			}
			i = nextIdx

		default:
			// Fail closed on every non-allowlisted Docker run flag, including:
			// --privileged, --cap-add, --net/--network/--pid/--ipc/--userns, -v/--volume/--mount,
			// --volumes-from, --device, -P/--publish-all, --env-file, and attached short flags (-u0:0, -v/...).
			return policyViolation(fmt.Sprintf("forbidden or non-allowlisted docker run flag %q on browser container (NT-10)", arg))
		}
		i++
	}

	if imageIdx < 0 || imageIdx >= len(args) {
		return policyViolation("browser container args missing digest-pinned image reference (NT-10)")
	}

	// Phase 2: Validate the exact positional container image.
	image := args[imageIdx]
	if !strings.HasPrefix(image, "chromedp/headless-shell@sha256:") {
		return policyViolation(fmt.Sprintf("browser image %q must be digest-pinned chromedp/headless-shell@sha256:... (NT-10 / C-10)", image))
	}
	if err := dockerruntime.ValidateDigestPinnedRef("browserImage", image); err != nil {
		return err
	}

	// Verify all required pre-image Docker hardening flags were set BEFORE the image.
	if !hasEntrypoint {
		return policyViolation(fmt.Sprintf("browser container must set --entrypoint %s before image (NT-10)", DefaultBrowserEntrypoint))
	}
	if !hasCapDropAll {
		return policyViolation("browser container must specify --cap-drop=ALL before image (NT-10)")
	}
	if !hasNoNewPrivs {
		return policyViolation("browser container must specify --security-opt no-new-privileges before image (NT-10)")
	}
	if !hasSeccompProfile {
		return policyViolation("browser container must specify --security-opt seccomp=<seccomp-chromium.json> before image (NT-10)")
	}
	if !hasReadOnly {
		return policyViolation("browser container must specify --read-only before image (NT-10)")
	}
	if !hasShm512m {
		return policyViolation("browser container must specify --shm-size=512m before image (NT-10)")
	}
	if !hasNonRootUser {
		return policyViolation("browser container must run as non-root (--user 1000:1000) before image (NT-10)")
	}

	// Phase 3: Audit post-image Chromium headless-shell arguments strictly.
	return auditChromiumArgs(args[imageIdx+1:])
}

func auditChromiumArgs(args []string) error {
	var (
		hasLoopbackCDPAddr bool
		hasLoopbackCDPPort bool
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(arg)

		// Reject any sandbox-disabling flag (single-dash or double-dash, with or without =value).
		stripped := strings.TrimLeft(lower, "-")
		key := stripped
		if eq := strings.IndexByte(stripped, '='); eq >= 0 {
			key = stripped[:eq]
		}
		switch key {
		case "no-sandbox",
			"disable-setuid-sandbox",
			"disable-seccomp-filter-sandbox",
			"disable-namespace-sandbox",
			"disable-gpu-sandbox",
			"no-zygote",
			"single-process":
			return policyViolation(fmt.Sprintf("forbidden Chromium sandbox-weakening flag %q detected (NT-10 / C-08)", arg))
		}
		if strings.Contains(lower, "run.sh") || arg == ForbiddenBrowserEntrypoint {
			return policyViolation(fmt.Sprintf("forbidden browser wrapper %q detected (NT-10)", arg))
		}

		// Strictly validate remote debugging address & port (reject space-separated, non-loopback, or duplicates).
		if key == "remote-debugging-address" {
			if arg != "--remote-debugging-address=127.0.0.1" {
				return policyViolation(fmt.Sprintf("forbidden %q (must be exact --remote-debugging-address=127.0.0.1, NT-10)", arg))
			}
			if hasLoopbackCDPAddr {
				return policyViolation("duplicate --remote-debugging-address flag is forbidden (NT-10)")
			}
			hasLoopbackCDPAddr = true
			continue
		}
		if key == "remote-debugging-port" {
			if arg != "--remote-debugging-port=9222" {
				return policyViolation(fmt.Sprintf("forbidden %q (must be exact --remote-debugging-port=9222, NT-10)", arg))
			}
			if hasLoopbackCDPPort {
				return policyViolation("duplicate --remote-debugging-port flag is forbidden (NT-10)")
			}
			hasLoopbackCDPPort = true
			continue
		}
	}

	if !hasLoopbackCDPAddr || !hasLoopbackCDPPort {
		return policyViolation("browser container must bind CDP strictly to --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 (NT-10)")
	}
	return nil
}

func preScanArg(arg string) error {
	if strings.ContainsAny(arg, "\x00\r\n") {
		return policyViolation("browser container args contain forbidden control characters (C-01)")
	}
	trimmed := strings.TrimSpace(arg)
	if strings.HasPrefix(trimmed, "-") && trimmed != arg {
		return policyViolation(fmt.Sprintf("browser container flag %q contains forbidden leading/trailing whitespace (NT-10)", arg))
	}
	if err := dockerstorage.ScanZeroSecrets([]byte(arg)); err != nil {
		return policyViolation("browser container arg contains secret-like value (NT-10)")
	}
	if strings.Contains(arg, "kc-cdp-") {
		return policyViolation("browser container arg must not contain CDP broker session tokens (NT-10)")
	}
	return nil
}

func splitFlag(arg string) (name, val string, hasInline bool) {
	if eq := strings.IndexByte(arg, '='); eq >= 0 {
		return arg[:eq], arg[eq+1:], true
	}
	return arg, "", false
}

func requireFlagValue(args []string, i int, flagName, inlineVal string, hasInline bool) (string, int, error) {
	if hasInline {
		if inlineVal == "" {
			return "", i, policyViolation(fmt.Sprintf("empty value for flag %q", flagName))
		}
		return inlineVal, i, nil
	}
	if i+1 >= len(args) {
		return "", i, policyViolation(fmt.Sprintf("missing value for flag %q", flagName))
	}
	return args[i+1], i + 1, nil
}

func classifySecurityOpt(val string, hasNoNewPrivs, hasSeccomp *bool) error {
	trimmed := strings.TrimSpace(val)
	if trimmed != val || trimmed == "" {
		return policyViolation(fmt.Sprintf("invalid --security-opt value %q", val))
	}
	lower := strings.ToLower(trimmed)
	switch {
	case lower == "no-new-privileges" || lower == "no-new-privileges:true" || lower == "no-new-privileges=true":
		*hasNoNewPrivs = true
		return nil
	case strings.HasPrefix(lower, "seccomp=") || strings.HasPrefix(lower, "seccomp:"):
		if *hasSeccomp {
			return policyViolation("duplicate seccomp --security-opt is forbidden (prevents last-wins override, NT-10)")
		}
		prof := trimmed[len("seccomp="):]
		if prof == "" || strings.EqualFold(prof, "unconfined") {
			return policyViolation("seccomp=unconfined is forbidden on browser container (NT-10)")
		}
		if filepath.Base(prof) != SeccompProfileFileName {
			return policyViolation(fmt.Sprintf("browser seccomp profile must reference %s, got %q (NT-10)", SeccompProfileFileName, prof))
		}
		for _, seg := range strings.Split(prof, "/") {
			if seg == ".." {
				return policyViolation(fmt.Sprintf("browser seccomp profile path %q must not contain '..'", prof))
			}
		}
		*hasSeccomp = true
		return nil
	default:
		// Rejects no-new-privileges:false, apparmor=unconfined, label=disable, and any unknown security-opt.
		return policyViolation(fmt.Sprintf("forbidden or unrecognized --security-opt %q on browser container (NT-10)", val))
	}
}

func validateNonRootUser(userSpec string) error {
	if !nonRootUIDGIDRegex.MatchString(userSpec) {
		return policyViolation(fmt.Sprintf("browser container user %q must be explicit non-root numeric uid[:gid] (e.g. 1000:1000, NT-10)", userSpec))
	}
	parts := strings.Split(userSpec, ":")
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil || n == 0 {
			return policyViolation(fmt.Sprintf("browser container user %q must have non-zero uid and gid (NT-10)", userSpec))
		}
	}
	return nil
}

func validateBrowserTmpfs(val string) error {
	if !strings.HasPrefix(val, "/tmp:") {
		return policyViolation(fmt.Sprintf("browser --tmpfs %q must mount /tmp only (NT-10)", val))
	}
	opts := strings.Split(val[len("/tmp:"):], ",")
	var hasNoExec, hasNoSuid bool
	for _, o := range opts {
		switch strings.TrimSpace(strings.ToLower(o)) {
		case "noexec":
			hasNoExec = true
		case "nosuid":
			hasNoSuid = true
		case "exec", "suid", "dev":
			return policyViolation(fmt.Sprintf("browser --tmpfs %q contains forbidden option %q", val, o))
		}
	}
	if !hasNoExec || !hasNoSuid {
		return policyViolation(fmt.Sprintf("browser --tmpfs %q must include noexec,nosuid (NT-10)", val))
	}
	return nil
}

func checkPublishedPort(portSpec string) error {
	m := loopbackPortRegex.FindStringSubmatch(portSpec)
	if m == nil {
		return policyViolation(fmt.Sprintf("browser published port %q must be single 127.0.0.1:<hostPort>:<containerPort>[/tcp] without ranges (NT-10)", portSpec))
	}
	hostPort, err1 := strconv.Atoi(m[1])
	containerPort, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil || hostPort < 1 || hostPort > 65535 || containerPort < 1 || containerPort > 65535 {
		return policyViolation(fmt.Sprintf("browser published port %q has out-of-range port number", portSpec))
	}
	if hostPort == DefaultCDPRawPort || containerPort == DefaultCDPRawPort {
		return policyViolation(fmt.Sprintf("raw CDP port %d must never be published (%q, NT-10)", DefaultCDPRawPort, portSpec))
	}
	return nil
}

func checkBrowserEnv(envSpec string) error {
	if err := dockerstorage.ScanZeroSecrets([]byte(envSpec)); err != nil {
		return policyViolation("browser container env contains secret-like value (NT-10)")
	}
	if strings.Contains(envSpec, "kc-cdp-") {
		return policyViolation("browser container env must not contain CDP broker session token (NT-10)")
	}
	idx := strings.IndexByte(envSpec, '=')
	if idx <= 0 {
		return policyViolation(fmt.Sprintf("browser container env %q must be explicit KEY=VALUE (ambient host env inheritance forbidden, NT-10)", envSpec))
	}
	key := envSpec[:idx]
	switch key {
	case "HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "TZ", "LANG":
		return nil
	default:
		return policyViolation(fmt.Sprintf("browser container env key %q is not in non-secret allowlist (ADR-012 / NT-10)", key))
	}
}

func policyViolation(msg string) *backend.BackendError {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentRuntime,
		backend.ErrorCodePolicyViolation,
		msg,
		"enforce ADR-012 / C-08 / NT-10 browser sandbox isolation invariants",
		backend.ErrPolicyViolation,
	)
}
