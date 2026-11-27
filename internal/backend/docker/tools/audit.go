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
	nonRootUIDGIDRegex = regexp.MustCompile(`^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$`)
	browserNetRegex    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,57}-bnet$`)
	identityNonceRegex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	proxyServerRegex   = regexp.MustCompile(`^http://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?:[1-9][0-9]{0,4}$`)
	containerIDRegex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	loopbackPortRegex  = regexp.MustCompile(`^127\.0\.0\.1:([1-9][0-9]*):([1-9][0-9]*)(?:/tcp4?)?$`)
	tmpfsSizeRegex     = regexp.MustCompile(`^[1-9][0-9]{0,5}[kmg]?$`)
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
	return auditContainerArgs(dockerArgs, base == DefaultSBXBinary)
}

// unwrapSBXDockerRunArgs strictly enforces:
//
//	sbx exec [--no-input] <valid-sandbox-name> docker run <args...>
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
	if !IsAllowedInnerDockerBinary(args[idx]) {
		return nil, policyViolation(fmt.Sprintf("unexpected executable %q inside sbx exec; must invoke %q directly without shells (C-01)", args[idx], DefaultDockerBinary))
	}
	return args[idx+1:], nil
}

// allowedInnerDockerBinaries lists the only Docker CLI spellings accepted inside the sbx
// microVM. Arbitrary paths ending in "docker" (for example /workspace/docker) are rejected
// because the agent can write them.
var allowedInnerDockerBinaries = map[string]bool{
	DefaultDockerBinary:     true,
	"/usr/bin/docker":       true,
	"/usr/local/bin/docker": true,
}

// IsAllowedInnerDockerBinary reports whether bin is an allowlisted Docker CLI invocation.
func IsAllowedInnerDockerBinary(bin string) bool {
	return allowedInnerDockerBinaries[bin]
}

// AuditBrowserContainerArgs statically audits `docker run [options...] <image> [chromium-args...]`
// with strict pre-image vs post-image boundary enforcement and allowlisted Docker options (NT-10 / C-08).
func AuditBrowserContainerArgs(args []string) error {
	return auditContainerArgs(args, false)
}

// auditContainerArgs audits docker run argv; inVM additionally pins the seccomp profile to SeccompVMDir.
func auditContainerArgs(args []string, inVM bool) error {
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
		hasPidsLimit      bool
		hasMemory         bool
		hasMemorySwap     bool
		hasNetwork        bool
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
			if err := classifySecurityOpt(val, inVM, &hasNoNewPrivs, &hasSeccompProfile); err != nil {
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

		case "--pids-limit", "--memory", "--memory-swap", "--network", "--net":
			val, nextIdx, err := requireFlagValue(args, i, flagName, inlineVal, hasInline)
			if err != nil {
				return err
			}
			var seen *bool
			var ok bool
			switch flagName {
			case "--pids-limit":
				seen, ok = &hasPidsLimit, val == DefaultBrowserPidsLimit
			case "--memory":
				seen, ok = &hasMemory, val == DefaultBrowserMemory
			case "--memory-swap":
				seen, ok = &hasMemorySwap, val == DefaultBrowserMemory
			default:
				// Only the dedicated per-workload browser bridge; host, container:*, default bridge rejected.
				seen, ok = &hasNetwork, browserNetRegex.MatchString(val)
			}
			if *seen {
				return policyViolation(fmt.Sprintf("duplicate %s flag is forbidden (NT-10)", flagName))
			}
			if !ok {
				return policyViolation(fmt.Sprintf("forbidden %s value %q on browser container (NT-10)", flagName, val))
			}
			*seen = true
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
	if !hasPidsLimit || !hasMemory || !hasMemorySwap {
		return policyViolation(fmt.Sprintf("browser container must set --pids-limit=%s --memory=%s --memory-swap=%s before image (NT-10)", DefaultBrowserPidsLimit, DefaultBrowserMemory, DefaultBrowserMemory))
	}
	if !hasNetwork {
		return policyViolation("browser container must join its dedicated <name>-bnet network before image (NT-10)")
	}

	// Phase 3: Audit post-image launcher arguments (socat UNIX-LISTEN + EXEC Chromium pipe).
	return auditLauncherArgs(args[imageIdx+1:])
}

// allowedChromiumFlags is the Chromium argv allowlist (inside the launcher EXEC string).
// Anything else, including positional arguments (initial URLs) and every sandbox-weakening
// switch, is rejected (default deny). There is deliberately no TCP DevTools flag here.
var allowedChromiumFlags = map[string]bool{
	"disable-gpu":                     true,
	"headless":                        true,
	"no-first-run":                    true,
	"remote-debugging-pipe":           true,
	"user-data-dir":                   true,
	"proxy-server":                    true,
	"proxy-bypass-list":               true,
	"force-webrtc-ip-handling-policy": true,
}

// forbiddenDevToolsFlags would open a TCP DevTools listener or relax its origin check. Page
// JavaScript can reach any loopback listener (proven live on Chromium 159), so none may appear.
var forbiddenDevToolsFlags = map[string]bool{
	"remote-debugging-port":        true,
	"remote-debugging-address":     true,
	"remote-allow-origins":         true,
	"remote-debugging-socket-name": true,
}

// BrowserCDPSocketPath is the unix socket the in-container launcher serves the CDP pipe on.
// The per-launch nonce in the name binds the broker tunnel to this exact launch.
func BrowserCDPSocketPath(nonce string) string {
	return "/tmp/kubeclaw-" + nonce + ".sock"
}

// BuildBrowserLauncherArgs returns the post-image argv for the pinned image's socat acting as
// the launcher. socat listens on a unix socket (one client at a time) and for each connection
// starts Chromium with --remote-debugging-pipe, wiring the connection to Chromium's fds 3/4.
// No shell is involved (socat EXEC uses execvp) and Chromium opens no TCP DevTools port.
func BuildBrowserLauncherArgs(nonce, proxyServer string) []string {
	chromium := []string{
		ChromiumBinary,
		"--remote-debugging-pipe",
		"--disable-gpu",
		"--no-first-run",
		"--user-data-dir=" + DefaultBrowserUserDataDir,
		"--proxy-server=" + proxyServer,
		"--proxy-bypass-list=" + BrowserProxyBypassList,
		"--force-webrtc-ip-handling-policy=" + BrowserWebRTCPolicy,
	}
	escaped := make([]string, len(chromium))
	for i, a := range chromium {
		escaped[i] = socatEscape(a)
	}
	return []string{
		"UNIX-LISTEN:" + BrowserCDPSocketPath(nonce) + ",fork,max-children=1,mode=600,unlink-early",
		"EXEC:" + strings.Join(escaped, " ") + ",fdin=3,fdout=4",
	}
}

func socatEscape(s string) string {
	return strings.NewReplacer(":", "\\:", ",", "\\,").Replace(s)
}

// auditLauncherArgs requires exactly the two socat launcher arguments and audits the Chromium
// command line embedded in the EXEC address.
func auditLauncherArgs(args []string) error {
	if len(args) != 2 {
		return policyViolation("browser launcher must take exactly UNIX-LISTEN:<socket>,... and EXEC:<chromium>,fdin=3,fdout=4 (NT-10)")
	}
	listen, ok := strings.CutPrefix(args[0], "UNIX-LISTEN:/tmp/kubeclaw-")
	if !ok {
		return policyViolation(fmt.Sprintf("browser launcher listen address %q is not the pinned unix socket (NT-10)", args[0]))
	}
	nonce, rest, ok := strings.Cut(listen, ".sock")
	if !ok || !identityNonceRegex.MatchString(nonce) || rest != ",fork,max-children=1,mode=600,unlink-early" {
		return policyViolation(fmt.Sprintf("browser launcher listen address %q is not the pinned unix socket (NT-10)", args[0]))
	}
	inner, ok := strings.CutPrefix(args[1], "EXEC:")
	if !ok {
		return policyViolation("browser launcher must use socat EXEC (SYSTEM and other address types run a shell or open sockets, NT-10)")
	}
	inner, ok = strings.CutSuffix(inner, ",fdin=3,fdout=4")
	if !ok {
		return policyViolation("browser launcher EXEC must wire the connection to Chromium fds 3/4 only (fdin=3,fdout=4, NT-10)")
	}
	tokens, err := socatSplitCommand(inner)
	if err != nil {
		return err
	}
	if len(tokens) == 0 || tokens[0] != ChromiumBinary {
		return policyViolation(fmt.Sprintf("browser launcher must exec %s directly (NT-10)", ChromiumBinary))
	}
	return auditChromiumArgs(tokens[1:])
}

// socatSplitCommand unescapes a socat EXEC command line. Only a conservative character set is
// accepted; ':' and ',' must be backslash-escaped, and nothing else may be escaped or quoted.
func socatSplitCommand(inner string) ([]string, error) {
	var (
		tokens []string
		cur    strings.Builder
	)
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c == '\\':
			if i+1 >= len(inner) || (inner[i+1] != ':' && inner[i+1] != ',') {
				return nil, policyViolation("browser launcher EXEC contains an unsupported escape (NT-10)")
			}
			cur.WriteByte(inner[i+1])
			i++
		case c == ' ':
			if cur.Len() == 0 {
				return nil, policyViolation("browser launcher EXEC contains empty arguments (NT-10)")
			}
			tokens = append(tokens, cur.String())
			cur.Reset()
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '=' || c == '-' || c == '<' || c == '>':
			cur.WriteByte(c)
		default:
			// Unescaped ':' or ',' would end the address or start socat options; quotes, '!',
			// '$', '%' and other bytes are refused outright.
			return nil, policyViolation(fmt.Sprintf("browser launcher EXEC contains forbidden byte %q (NT-10)", c))
		}
	}
	if cur.Len() == 0 {
		return nil, policyViolation("browser launcher EXEC is empty or ends with a space (NT-10)")
	}
	return append(tokens, cur.String()), nil
}

func auditChromiumArgs(args []string) error {
	var (
		hasPipe        bool
		hasUserDataDir bool
		seenValued     = map[string]bool{}
	)

	for _, arg := range args {
		lower := strings.ToLower(arg)
		if strings.Contains(lower, "run.sh") || arg == ForbiddenBrowserEntrypoint {
			return policyViolation(fmt.Sprintf("forbidden browser wrapper %q detected (NT-10)", arg))
		}
		// Chromium accepts both "-flag" and "--flag"; normalize for the deny checks and then
		// require the canonical double-dash form for the allowlist.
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
		if forbiddenDevToolsFlags[key] {
			return policyViolation(fmt.Sprintf("forbidden %q: the browser must not expose a TCP DevTools listener; use --remote-debugging-pipe (NT-10)", arg))
		}
		if !strings.HasPrefix(arg, "--") || strings.HasPrefix(arg, "---") {
			return policyViolation(fmt.Sprintf("Chromium argument %q is not an allowlisted --flag (positional args and single-dash flags forbidden, NT-10)", arg))
		}
		name, val, hasVal := splitFlag(arg[2:])
		if !allowedChromiumFlags[name] {
			return policyViolation(fmt.Sprintf("Chromium flag %q is not allowlisted (NT-10)", arg))
		}

		switch name {
		case "remote-debugging-pipe":
			if hasVal || hasPipe {
				return policyViolation("--remote-debugging-pipe must appear once without a value (NT-10)")
			}
			hasPipe = true
		case "user-data-dir":
			if !hasVal || !strings.HasPrefix(val, "/tmp/") || filepath.Clean(val) != val {
				return policyViolation(fmt.Sprintf("forbidden %q (user data dir must be a clean path under /tmp, NT-10)", arg))
			}
			if hasUserDataDir {
				return policyViolation("duplicate --user-data-dir flag is forbidden (NT-10)")
			}
			hasUserDataDir = true
		case "proxy-server", "proxy-bypass-list", "force-webrtc-ip-handling-policy":
			if seenValued[name] {
				return policyViolation(fmt.Sprintf("duplicate --%s flag is forbidden (NT-10)", name))
			}
			seenValued[name] = true
			if err := validateValuedChromiumFlag(name, val, hasVal); err != nil {
				return err
			}
		default:
			if hasVal {
				return policyViolation(fmt.Sprintf("boolean Chromium flag %q must not carry a value (NT-10)", arg))
			}
		}
	}
	for _, required := range []string{"proxy-server", "proxy-bypass-list", "force-webrtc-ip-handling-policy"} {
		if !seenValued[required] {
			return policyViolation(fmt.Sprintf("browser container must set --%s (forced egress proxy, NT-10)", required))
		}
	}
	if !hasPipe {
		return policyViolation("browser must use --remote-debugging-pipe (no TCP DevTools listener, NT-10)")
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

func classifySecurityOpt(val string, inVM bool, hasNoNewPrivs, hasSeccomp *bool) error {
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
		if err := validateSeccompProfilePath(prof, inVM); err != nil {
			return err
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
		switch {
		case o == "noexec":
			hasNoExec = true
		case o == "nosuid":
			hasNoSuid = true
		case o == "rw" || o == "nodev":
		case strings.HasPrefix(o, "size=") && tmpfsSizeRegex.MatchString(o[len("size="):]):
		default:
			// Allowlist only: exec, suid, dev and every unknown option are rejected.
			return policyViolation(fmt.Sprintf("browser --tmpfs %q contains forbidden option %q (NT-10)", val, o))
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

// agentWritableRoots are path prefixes the agent (or anyone) can write in the microVM or that
// map to agent-writable host mounts. The seccomp profile must never live under them.
var agentWritableRoots = []string{"/workspace", "/home", "/tmp", "/var/tmp", "/dev/shm", "/run/user", "/root"}

func validateSeccompProfilePath(prof string, inVM bool) error {
	if !filepath.IsAbs(prof) || filepath.Clean(prof) != prof {
		return policyViolation(fmt.Sprintf("browser seccomp profile path %q must be absolute and clean (NT-10)", prof))
	}
	if filepath.Base(prof) != SeccompProfileFileName {
		return policyViolation(fmt.Sprintf("browser seccomp profile must reference %s, got %q (NT-10)", SeccompProfileFileName, prof))
	}
	for _, seg := range strings.Split(prof, "/") {
		switch seg {
		case "..", ".openclaw", "openclaw-state", "workspace":
			return policyViolation(fmt.Sprintf("browser seccomp profile path %q is inside an agent-writable tree (NT-10)", prof))
		}
	}
	if inVM {
		if filepath.Dir(prof) != SeccompVMDir {
			return policyViolation(fmt.Sprintf("in-VM browser seccomp profile must be %s/%s, got %q (NT-10)", SeccompVMDir, SeccompProfileFileName, prof))
		}
		return nil
	}
	for _, root := range agentWritableRoots {
		if prof == root || strings.HasPrefix(prof, root+"/") {
			// Host-side DirectDocker paths under the user's home are allowed only outside agent mounts,
			// which the segment check above enforces; /home is a VM-side concern only.
			if root == "/home" {
				continue
			}
			return policyViolation(fmt.Sprintf("browser seccomp profile path %q is under agent-writable %s (NT-10)", prof, root))
		}
	}
	return nil
}

func validateValuedChromiumFlag(name, val string, hasVal bool) error {
	if !hasVal || val == "" {
		return policyViolation(fmt.Sprintf("--%s requires an inline value (NT-10)", name))
	}
	switch name {
	case "proxy-server":
		if !proxyServerRegex.MatchString(val) {
			return policyViolation(fmt.Sprintf("--proxy-server %q must be http://<host>:<port> (NT-10)", val))
		}
	case "proxy-bypass-list":
		if val != BrowserProxyBypassList {
			return policyViolation(fmt.Sprintf("--proxy-bypass-list must be exactly %s (NT-10)", BrowserProxyBypassList))
		}
	case "force-webrtc-ip-handling-policy":
		if val != BrowserWebRTCPolicy {
			return policyViolation(fmt.Sprintf("--force-webrtc-ip-handling-policy must be %s (NT-10)", BrowserWebRTCPolicy))
		}
	}
	return nil
}

// BuildBrowserTunnelArgs returns the argv (after the docker binary) that opens a byte stream to
// the launcher's CDP pipe socket inside the browser container. The container is addressed by
// its full immutable ID and the socket by the launch nonce, so no other browser (for example a
// user's Chrome on host port 9222) is reachable by construction.
func BuildBrowserTunnelArgs(containerID, nonce string) ([]string, error) {
	if !containerIDRegex.MatchString(containerID) {
		return nil, policyViolation(fmt.Sprintf("browser tunnel requires a full 64-hex container id, got %q", containerID))
	}
	if !identityNonceRegex.MatchString(nonce) {
		return nil, policyViolation("browser tunnel requires the 32-hex launch nonce")
	}
	return []string{"exec", "-i", containerID, BrowserTunnelBinary, "STDIO", "UNIX-CONNECT:" + BrowserCDPSocketPath(nonce)}, nil
}

// AuditBrowserTunnelSpec verifies a tunnel command is exactly
// `[sbx exec -i --no-input <sandbox>] docker exec -i <containerID> socat STDIO UNIX-CONNECT:<socket>`.
func AuditBrowserTunnelSpec(spec dockerruntime.CommandSpec, sbxBin, dockerBin, containerID, nonce string) error {
	want, err := BuildBrowserTunnelArgs(containerID, nonce)
	if err != nil {
		return err
	}
	if len(spec.Env) > 0 || len(spec.Stdin) > 0 {
		return policyViolation("browser tunnel command must not carry env or stdin (C-01)")
	}
	// The configured binaries are themselves base-name allowlisted; the spec must then name them
	// exactly (no filepath.Base match, so /tmp/evil/sbx never passes for a configured /usr/bin/sbx).
	if sbxBin == "" || filepath.Base(sbxBin) != DefaultSBXBinary {
		return policyViolation(fmt.Sprintf("configured sbx binary %q is not allowlisted (C-01)", sbxBin))
	}
	if dockerBin == "" || filepath.Base(dockerBin) != DefaultDockerBinary {
		return policyViolation(fmt.Sprintf("configured docker binary %q is not allowlisted (C-01)", dockerBin))
	}
	args := spec.Args
	switch spec.Bin {
	case sbxBin:
		// sbx v0.54: --no-input only means "never prompt"; -i/--interactive keeps stdin open,
		// without which the tunnel would never forward the broker's CDP messages.
		if len(args) < 5 || args[0] != "exec" || args[1] != "-i" || args[2] != "--no-input" {
			return policyViolation("browser tunnel must be 'sbx exec -i --no-input <sandbox> docker ...' (C-01)")
		}
		if err := dockerruntime.ValidateSandboxName(args[3]); err != nil {
			return err
		}
		if args[4] != dockerBin || !IsAllowedInnerDockerBinary(args[4]) {
			return policyViolation(fmt.Sprintf("browser tunnel inner binary %q is not the configured allowlisted docker (C-01)", args[4]))
		}
		args = args[5:]
	case dockerBin:
	default:
		return policyViolation(fmt.Sprintf("browser tunnel binary %q is not the configured sbx or docker binary (C-01)", spec.Bin))
	}
	if len(args) != len(want) {
		return policyViolation("browser tunnel argv does not match the pinned docker exec form (C-01)")
	}
	for i := range want {
		if args[i] != want[i] {
			return policyViolation(fmt.Sprintf("browser tunnel argv[%d] = %q, want %q (C-01)", i, args[i], want[i]))
		}
	}
	return nil
}
