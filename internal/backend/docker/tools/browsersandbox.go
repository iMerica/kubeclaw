package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ADR-015 local placement: Chromium runs in a second, dedicated sbx sandbox per workload. That
// sandbox uses the pinned shell kit's own template (it ships dockerd, verified live on sbx
// v0.54), has no workspace, no host or runtime mounts, no published ports, no secrets and a
// static empty MCP set. Inside it the ADR-012 hardened headless-shell container runs exactly as
// before (seccomp profile, --read-only, cap-drop ALL, uid 1000, pipe-only CDP). The CDP broker
// stays in the host process on 127.0.0.1 and reaches Chromium only through
// `sbx exec -i --no-input <browser sandbox> docker exec -i <id> socat STDIO UNIX-CONNECT:<sock>`,
// so the browser sandbox has no listener at all and nothing is published.

var addedRuleIDRegex = regexp.MustCompile(`Added rule ([0-9a-fA-F-]{36})`)

// DefaultBrowserSandboxMemory sizes the browser microVM (sbx minimum is 512m).
const DefaultBrowserSandboxMemory = "2g"

// DefaultBrowserImagePullHosts are the registry endpoints opened, sandbox-scoped, only while the
// pinned image is pulled into an empty browser sandbox (no browser container exists then). The
// rules are removed by id right after the pull and their absence is verified before launch.
var DefaultBrowserImagePullHosts = []string{
	"registry-1.docker.io:443",
	"auth.docker.io:443",
	"production.cloudflare.docker.com:443",
	"production.cloudfront.docker.com:443",
}

// BrowserSandboxName returns the dedicated browser sandbox name for an OpenClaw sandbox.
func BrowserSandboxName(openclawSandbox string) (string, error) {
	return browserContainerName(openclawSandbox)
}

// BrowserSandboxNameForRef returns the browser sandbox name for a workload, for the network
// backend to apply the workload's allow rules to it (ADR-012 point 4).
func (m *Manager) BrowserSandboxNameForRef(ref backend.WorkloadRef) (string, error) {
	sb, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return "", err
	}
	return BrowserSandboxName(sb)
}

// browserSandboxInspect is the subset of `sbx inspect --json` the isolation check reads.
type browserSandboxInspect struct {
	Name          string            `json:"name"`
	Kits          []string          `json:"kits"`
	State         string            `json:"state"`
	Secrets       []json.RawMessage `json:"secrets"`
	HostMounts    []json.RawMessage `json:"host_mounts"`
	RuntimeMounts []json.RawMessage `json:"runtime_mounts"`
	WorkingDir    string            `json:"working_dir"`
	Ports         json.RawMessage   `json:"ports"`
	MCPServers    []json.RawMessage `json:"mcp_servers"`
}

// verifyBrowserSandboxInspect fails closed unless the sandbox is exactly the credential-less,
// mount-less, port-less browser sandbox this Manager creates.
func verifyBrowserSandboxInspect(raw []byte, name, kit string) error {
	var info browserSandboxInspect
	if err := json.Unmarshal(raw, &info); err != nil {
		return policyViolation("browser sandbox inspect output is not valid JSON; refusing to use it")
	}
	switch {
	case info.Name != name:
		return policyViolation(fmt.Sprintf("browser sandbox inspect names %q, want %q", info.Name, name))
	case len(info.Kits) != 1 || info.Kits[0] != kit:
		return policyViolation(fmt.Sprintf("browser sandbox %q is not built from the pinned shell kit only", name))
	case len(info.Secrets) != 0:
		return policyViolation(fmt.Sprintf("browser sandbox %q has secrets bound; it must be credential-less (ADR-012)", name))
	case len(info.HostMounts) != 0 || len(info.RuntimeMounts) != 0 || info.WorkingDir != "":
		return policyViolation(fmt.Sprintf("browser sandbox %q has a workspace or mounts; it must have none (ADR-012)", name))
	case len(info.MCPServers) != 0:
		return policyViolation(fmt.Sprintf("browser sandbox %q has MCP servers; it must have none", name))
	}
	if p := strings.TrimSpace(string(info.Ports)); p != "" && p != "null" && p != "[]" && p != "{}" {
		return policyViolation(fmt.Sprintf("browser sandbox %q publishes ports; it must publish none", name))
	}
	return nil
}

func (m *Manager) browserSandboxCreateSpec(name string) dockerruntime.CommandSpec {
	return dockerruntime.CommandSpec{
		Bin: m.cfg.SBXBinary,
		Args: []string{
			"create", "--no-input", "--no-progress",
			"--name", name,
			"--memory", m.cfg.BrowserSandboxMemory,
			"--static-mcp", "none",
			m.cfg.BrowserSandboxKit,
		},
	}
}

// ensureBrowserSandbox creates the browser sandbox if absent and verifies its isolation.
func (m *Manager) ensureBrowserSandbox(ctx context.Context, name string) error {
	inspect := dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary, Args: []string{"inspect", "--no-input", "--json", name}}
	res, err := m.runner.Run(ctx, inspect)
	if err != nil {
		if !strings.Contains(strings.ToLower(combineResult(res, err)), "not found") {
			return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
				fmt.Sprintf("failed to inspect browser sandbox %q: %s", name, combineResult(res, err)),
				"verify sandboxd is running", sanitizeToolError(err))
		}
		cres, cerr := m.runner.Run(ctx, m.browserSandboxCreateSpec(name))
		if cerr != nil {
			return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
				fmt.Sprintf("failed to create browser sandbox %q: %s", name, combineResult(cres, cerr)),
				"verify sbx can create sandboxes from the pinned shell kit", sanitizeToolError(cerr))
		}
		if res, err = m.runner.Run(ctx, inspect); err != nil {
			return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
				fmt.Sprintf("failed to inspect browser sandbox %q after create: %s", name, combineResult(res, err)),
				"verify sandboxd is running", sanitizeToolError(err))
		}
	}
	return verifyBrowserSandboxInspect(res.Stdout, name, m.cfg.BrowserSandboxKit)
}

// policyRule is the subset of `sbx policy ls --json` rules read here (string or array resources).
type policyRule struct {
	ID        string          `json:"id"`
	Scope     string          `json:"scope"`
	Decision  string          `json:"decision"`
	Type      string          `json:"resource_type"`
	Resources json.RawMessage `json:"resources"`
}

func (r policyRule) resourceList() []string {
	var list []string
	if err := json.Unmarshal(r.Resources, &list); err == nil {
		return list
	}
	var one string
	if err := json.Unmarshal(r.Resources, &one); err == nil && one != "" {
		return strings.Split(one, ",")
	}
	return nil
}

func (m *Manager) listBrowserSandboxRules(ctx context.Context, name string) ([]policyRule, error) {
	res, err := m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary, Args: []string{"policy", "ls", "--no-input", "--json", name}})
	if err != nil {
		return nil, backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
			fmt.Sprintf("failed to list browser sandbox policy: %s", combineResult(res, err)),
			"verify sandboxd is running", sanitizeToolError(err))
	}
	var parsed struct {
		Rules []policyRule `json:"rules"`
	}
	if err := json.Unmarshal(res.Stdout, &parsed); err != nil {
		return nil, policyViolation("browser sandbox policy listing is not valid JSON; refusing to launch")
	}
	return parsed.Rules, nil
}

// forbiddenBrowserAllow reports whether an allow resource would let the browser reach host
// loopback (the broker, the OpenClaw Gateway publish) or everything.
func forbiddenBrowserAllow(res string) bool {
	r := strings.ToLower(strings.TrimSpace(res))
	if r == "**" || r == "*" || r == "0.0.0.0/0" || r == "::/0" {
		return true
	}
	if strings.HasPrefix(r, "**:") || strings.HasPrefix(r, "*:") {
		return true
	}
	host := r
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i > 0 {
			host = host[1:i]
		}
	} else if i := strings.LastIndex(host, ":"); i > 0 && strings.Count(host, ":") == 1 {
		host = host[:i]
	}
	switch host {
	case "localhost", "::1", "host.docker.internal", "gateway.docker.internal", "0.0.0.0":
		return true
	}
	return strings.HasPrefix(host, "127.") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".docker.internal")
}

// verifyBrowserSandboxPolicy fails closed if any network allow that applies to the browser
// sandbox could reach host loopback or everything, or if a pull-window rule survived.
func (m *Manager) verifyBrowserSandboxPolicy(ctx context.Context, name string, stale []string) error {
	rules, err := m.listBrowserSandboxRules(ctx, name)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if slices.Contains(stale, r.ID) {
			return policyViolation(fmt.Sprintf("browser sandbox %q still has an image-pull rule; refusing to launch", name))
		}
		if !strings.EqualFold(r.Decision, "allow") || (r.Type != "" && r.Type != "network") {
			continue
		}
		for _, res := range r.resourceList() {
			if forbiddenBrowserAllow(res) {
				return policyViolation(fmt.Sprintf("browser sandbox %q has a network allow for %q; the browser must not reach host loopback or all hosts (ADR-012)", name, res))
			}
		}
	}
	return nil
}

func (m *Manager) imagePresent(ctx context.Context, sandbox string) bool {
	res, err := m.runner.Run(ctx, m.dockerCommandSpec(sandbox, "image", "inspect", "--format", "{{json .RepoDigests}}", m.cfg.BrowserImage))
	if err != nil {
		return false
	}
	var digests []string
	if json.Unmarshal([]byte(strings.TrimSpace(string(res.Stdout))), &digests) != nil {
		return false
	}
	return slices.Contains(digests, m.cfg.BrowserImage) || slices.Contains(digests, "docker.io/"+m.cfg.BrowserImage)
}

// ensureBrowserImage makes the pinned image available in the browser sandbox's dockerd. It is
// pulled only when absent, only with no browser container present, through sandbox-scoped
// registry allows that are removed by id immediately after the pull (pass or fail).
func (m *Manager) ensureBrowserImage(ctx context.Context, sandbox, browserName string) (ids []string, retErr error) {
	if m.imagePresent(ctx, sandbox) {
		return nil, nil
	}
	if err := m.removeBrowserContainer(ctx, sandbox, browserName); err != nil {
		return nil, err
	}
	defer func() {
		for _, id := range ids {
			_, _ = m.runner.Run(context.WithoutCancel(ctx), dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary,
				Args: []string{"policy", "rm", "network", "--no-input", "--force", "--sandbox", sandbox, "--id", id}})
		}
	}()
	res, err := m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary,
		Args: []string{"policy", "allow", "network", "--no-input", "--sandbox", sandbox, strings.Join(m.cfg.BrowserImagePullHosts, ",")}})
	for _, mm := range addedRuleIDRegex.FindAllStringSubmatch(string(res.Stdout)+string(res.Stderr), -1) {
		ids = append(ids, mm[1])
	}
	if err != nil {
		return ids, backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
			fmt.Sprintf("failed to open the image-pull window for the browser sandbox: %s", combineResult(res, err)),
			"verify sbx policy allow support", sanitizeToolError(err))
	}
	if len(ids) != len(m.cfg.BrowserImagePullHosts) {
		return ids, policyViolation("sbx policy allow did not report one rule id per image-pull host; refusing to continue")
	}
	pres, perr := m.runner.Run(ctx, m.dockerCommandSpec(sandbox, "pull", "-q", m.cfg.BrowserImage))
	if perr != nil {
		return ids, backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
			fmt.Sprintf("failed to pull the pinned browser image into the browser sandbox: %s", combineResult(pres, perr)),
			"verify registry reachability for the pinned chromedp/headless-shell digest", sanitizeToolError(perr))
	}
	if !m.imagePresent(ctx, sandbox) {
		return ids, policyViolation("pulled browser image does not carry the pinned digest")
	}
	return ids, nil
}

// stageSeccompInBrowserSandbox writes the embedded profile as root, read-only, into the browser
// sandbox at SeccompVMDir (there are no mounts to carry it).
func (m *Manager) stageSeccompInBrowserSandbox(ctx context.Context, sandbox, path string, profile []byte) error {
	dir := path[:strings.LastIndex(path, "/")]
	steps := []dockerruntime.CommandSpec{
		{Bin: m.cfg.SBXBinary, Args: []string{"exec", "--no-input", "-u", "root", sandbox, "mkdir", "-p", "-m", "0755", dir}},
		{Bin: m.cfg.SBXBinary, Args: []string{"exec", "-i", "--no-input", "-u", "root", sandbox, "tee", path}, Stdin: profile},
		{Bin: m.cfg.SBXBinary, Args: []string{"exec", "--no-input", "-u", "root", sandbox, "chmod", "0444", path}},
	}
	for _, s := range steps {
		if res, err := m.runner.Run(ctx, s); err != nil {
			return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
				fmt.Sprintf("failed to stage the seccomp profile in the browser sandbox: %s", combineResult(res, err)),
				"verify sbx exec as root in the browser sandbox", sanitizeToolError(err))
		}
	}
	return nil
}

// startKeepalive holds one `sbx exec` session on the browser sandbox for as long as the browser
// container runs: sbx stops a sandbox with no sessions (verified live), which would kill
// Chromium. When the session ends (container exit, VM stop, Close) onExit runs.
func (m *Manager) startKeepalive(ctx context.Context, sandbox, containerID string, onExit func()) (io.Closer, error) {
	spec := dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary,
		Args: []string{"exec", "-i", "--no-input", sandbox, m.cfg.DockerBinary, "wait", containerID}}
	rwc, err := m.cfg.StreamStarter.StartStream(ctx, spec)
	if err != nil {
		return nil, backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
			"failed to start the browser sandbox keepalive session: "+RedactToolSecrets(err.Error()),
			"verify sbx exec in the browser sandbox", sanitizeToolError(err))
	}
	go func() {
		_, _ = io.Copy(io.Discard, rwc)
		if onExit != nil {
			onExit()
		}
	}()
	return rwc, nil
}

// removeBrowserSandbox removes the browser sandbox (sbx drops its sandbox-scoped policy and
// secrets with it, verified live) and then sweeps any rule or secret still scoped to it.
func (m *Manager) removeBrowserSandbox(ctx context.Context, name string) error {
	res, err := m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary, Args: []string{"rm", "--no-input", "--force", name}})
	if err != nil && !strings.Contains(strings.ToLower(combineResult(res, err)), "not found") {
		return backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeTransient,
			fmt.Sprintf("failed to remove browser sandbox %q: %s", name, combineResult(res, err)),
			"retry delete; check sandboxd", sanitizeToolError(err))
	}
	// Sweep: global listing, rules scoped to the removed sandbox.
	if lres, lerr := m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary, Args: []string{"policy", "ls", "--no-input", "--json"}}); lerr == nil {
		var parsed struct {
			Rules []policyRule `json:"rules"`
		}
		if json.Unmarshal(lres.Stdout, &parsed) == nil {
			for _, r := range parsed.Rules {
				if r.Scope == "sandbox:"+name && r.ID != "" {
					_, _ = m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary,
						Args: []string{"policy", "rm", "network", "--no-input", "--force", "--sandbox", name, "--id", r.ID}})
				}
			}
		}
	}
	if sres, serr := m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary, Args: []string{"secret", "ls", "--json"}}); serr == nil {
		var parsed struct {
			Custom []struct {
				Sandbox     string `json:"sandbox"`
				Placeholder string `json:"placeholder"`
			} `json:"custom_secrets"`
		}
		if json.Unmarshal(sres.Stdout, &parsed) == nil {
			for _, c := range parsed.Custom {
				if c.Sandbox == name && placeholderRegex.MatchString(c.Placeholder) {
					_, _ = m.runner.Run(ctx, dockerruntime.CommandSpec{Bin: m.cfg.SBXBinary,
						Args: []string{"secret", "rm", "-f", "--no-input", "--sandbox", name, "--placeholder", c.Placeholder}})
				}
			}
		}
	}
	return nil
}

// BrowserCDPURL returns the capability URL OpenClaw renders as browser.cdpUrl (ADR-015):
// http://host.docker.internal:<port>/s/<capability>/. It fails closed unless the browser is
// ready and the listener is alive. The URL is a bearer secret: never log it.
func (m *Manager) BrowserCDPURL(ref backend.WorkloadRef) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr := m.tracked[ref.Key()]
	if tr == nil || !tr.status.BrowserReady || !tr.host.alive() || tr.capability == "" {
		return "", backend.NewError(intent.TargetLocal, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("browser broker for workload %q is not ready", ref.Key()),
			"reconcile tools with the browser enabled before launching OpenClaw", backend.ErrNotFound)
	}
	return fmt.Sprintf("http://%s%s%s/", net.JoinHostPort(BrokerHostAlias, fmt.Sprint(tr.host.port)), CapabilityPathPrefix, tr.capability), nil
}
