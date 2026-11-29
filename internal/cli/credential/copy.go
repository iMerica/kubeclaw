package credential

import (
	"fmt"
	"strings"
)

// User-facing copy for kubeclaw credential. Every string a user reads lives here.

const (
	Use   = "credential"
	Short = "Manage credential references"
	Long  = `Manage the credentials OpenClaw may use.

The config stores references only. Secret values are never written to the
config file, never read by this command and never printed.`

	ListUse    = "list"
	ListShort  = "List credential references"
	ShowUse    = "show <name>"
	ShowShort  = "Show a credential reference and how to supply its value"
	SetUse     = "set <name>"
	SetShort   = "Add or change a credential reference"
	SetLong    = `Add or change a credential reference in the config.

Only the reference is stored: which secret, how OpenClaw may use it, and which
hosts it is sent to. Every host must already be allowed (kubeclaw allow <host>).
Run "kubeclaw credential show <name>" to see how to supply the value.`
	RemoveUse   = "remove <name>"
	RemoveShort = "Remove a credential reference"

	FlagFile       = "Path to the KubeClaw config file"
	FlagDryRun     = "Validate and show the result without writing the file"
	FlagSecret     = "Name of the secret that holds the value"
	FlagKey        = "Key within the secret"
	FlagExpose     = "How OpenClaw may use it: mediated (injected on the way out) or gateway (model gateway only)"
	FlagHost       = "Host the credential is sent to (repeatable; mediated only)"
	FlagHeader     = "HTTP header to inject (mediated only, default Authorization)"
	FlagPrefix     = "Literal prefix before the value, e.g. \"Bearer \" (mediated only)"
	FlagEnv        = "Variable name OpenClaw sees; holds a placeholder (required unless --expose gateway)"
	FlagUnsafeEnv  = "UNSAFE: put the real value in OpenClaw's environment (audited)"
	DefaultHeader  = "Authorization"
	ListEmpty      = "No credentials."
	DryRunNotice   = "Dry run: the config file was not changed."
	UnsafeEnvWarn  = "WARNING: unsafe env exposure is on. OpenClaw holds the real value. This is audited."
	GatewayNoHosts = "--host, --header, --prefix and --env apply only to --expose mediated."
)

// ListLine prints one credential in list output.
func ListLine(name, expose, secret, key string, hosts []string) string {
	h := "-"
	if len(hosts) > 0 {
		h = strings.Join(hosts, ",")
	}
	return fmt.Sprintf("  %-16s %-9s secret %s/%s  hosts %s", name, expose, secret, key, h)
}

// ShowText prints a credential reference and supply instructions.
func ShowText(name, expose, secret, key, provider, env string, hosts []string, header, prefix, localVar, k8sNS string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Credential %s\n", name)
	fmt.Fprintf(&b, "  Secret      %s, key %s\n", secret, key)
	if provider != "" && provider != "default" {
		fmt.Fprintf(&b, "  Store       %s\n", provider)
	}
	fmt.Fprintf(&b, "  Exposure    %s\n", exposeText(expose))
	if len(hosts) > 0 {
		fmt.Fprintf(&b, "  Hosts       %s\n", strings.Join(hosts, ", "))
	}
	switch {
	case header != "" && prefix != "":
		fmt.Fprintf(&b, "  Injected as %s: %q + value\n", header, prefix)
	case header != "":
		fmt.Fprintf(&b, "  Injected as %s header\n", header)
	}
	if env != "" {
		fmt.Fprintf(&b, "  OpenClaw sees variable %s\n", env)
	}
	b.WriteString("How to supply the value (kubeclaw never reads or prints it):\n")
	fmt.Fprintf(&b, "  kubeclaw dev     export %s in the shell that runs kubeclaw dev\n", localVar)
	fmt.Fprintf(&b, "  kubeclaw deploy  Kubernetes Secret %q, key %q, namespace %q", secret, key, k8sNS)
	return b.String()
}

func exposeText(e string) string {
	switch e {
	case "gateway":
		return "gateway (only the model gateway uses it; OpenClaw never holds it)"
	case "env":
		return "env (UNSAFE: OpenClaw holds the real value)"
	}
	return "mediated (injected on the way out; OpenClaw sees a placeholder)"
}

// Saved reports a written reference.
func Saved(name, file string) string { return fmt.Sprintf("Saved credential %s in %s.", name, file) }

// Unchanged reports a no-op set.
func Unchanged(name string) string { return fmt.Sprintf("Credential %s is already set this way. Nothing changed.", name) }

// Removed reports a removed reference.
func Removed(name, file string) string { return fmt.Sprintf("Removed credential %s from %s.", name, file) }

// NotFound reports a missing credential.
func NotFound(name string) string { return fmt.Sprintf("No credential named %s in the config.", name) }

// NothingToRemove reports a no-op remove.
func NothingToRemove(name string) string { return fmt.Sprintf("No credential named %s. Nothing changed.", name) }

// ShowHint points at the supply instructions.
func ShowHint(name string) string { return fmt.Sprintf("Next: kubeclaw credential show %s", name) }

// HostsNotAllowed explains uncovered mediated hosts.
func HostsNotAllowed(hosts []string) string {
	var b strings.Builder
	b.WriteString("These hosts are not allowed, so the credential could never be sent to them. Allow them first:")
	for _, h := range hosts {
		fmt.Fprintf(&b, "\n  kubeclaw allow %s", h)
	}
	return b.String()
}

// Errors shown to the user.
func ErrLoad(file string, err error) string {
	return fmt.Sprintf("cannot read config %s: %v", file, err)
}
func ErrInvalid(err error) string { return fmt.Sprintf("the change is not valid; nothing was written: %v", err) }
func ErrUnsupported(err error) string {
	return fmt.Sprintf("this target cannot enforce the change; nothing was written: %v", err)
}
func ErrWrite(file string, err error) string { return fmt.Sprintf("cannot write %s: %v", file, err) }
func ErrAudit(err error) string {
	return fmt.Sprintf("cannot record the audit event, so nothing was written: %v", err)
}

const (
	ErrName       = "credential name must be lowercase letters, digits and '-' (e.g. github)"
	ErrSecretKey  = "--secret and --key are required"
	ErrExpose     = "--expose must be mediated or gateway (use --unsafe-allow-env for env)"
	ErrNeedHosts  = "--expose mediated needs at least one --host"
	ErrNeedEnv    = "--env is required: the variable name OpenClaw sees (a placeholder unless --unsafe-allow-env)"
	ErrUnsafeEnvX = "--unsafe-allow-env cannot be combined with --expose gateway or --host"
)
