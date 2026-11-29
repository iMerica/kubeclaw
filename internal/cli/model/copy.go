package model

import (
	"fmt"
	"strings"
)

// User-facing copy for kubeclaw model. Every string a user reads lives here.

const (
	Use   = "model"
	Short = "Show or change the model OpenClaw uses"
	Long  = `Manage the model provider and model in your KubeClaw config.

Model calls go through the model gateway. Provider keys stay out of the
OpenClaw sandbox.`

	SetUse   = "set"
	SetShort = "Change the model provider, model or allowed models"
	SetLong  = `Change the model provider, model or allowed models in the config.

Only the flags you pass are changed. --unsafe-direct-egress=true lets model
calls skip the model gateway (no model policy); it is audited and never set
unless you pass it.`

	FlagFile         = "Path to the KubeClaw config file"
	FlagDryRun       = "Validate and show the result without writing the file"
	FlagProvider     = "Model provider: anthropic, openai, gemini, vertex or custom"
	FlagModel        = "Model name, e.g. claude-sonnet"
	FlagAllowed      = "Models OpenClaw may call (repeatable; replaces the list)"
	FlagUnsafeDirect = "UNSAFE: let model calls go straight to the provider, skipping the model gateway (audited)"

	DirectOff    = "off (calls go through the model gateway)"
	DirectOn     = "ON, UNSAFE: calls go straight to the provider with no model policy. Audited."
	UnsafeWarn   = "WARNING: model calls skip the model gateway. This is audited."
	NoKey        = "  Key         none declared (add one with kubeclaw credential set)"
	DryRunNotice = "Dry run: the config file was not changed."
	NothingToSet = "Pass at least one of --provider, --model, --allowed-model or --unsafe-direct-egress."
	Unchanged    = "The model is already set this way. Nothing changed."
)

// ShowText prints the model block.
func ShowText(provider, model string, allowed []string, required, direct bool) string {
	var b strings.Builder
	b.WriteString("Model\n")
	fmt.Fprintf(&b, "  Provider    %s\n", orDash(provider))
	fmt.Fprintf(&b, "  Model       %s\n", orDash(model))
	a := "any"
	if len(allowed) > 0 {
		a = strings.Join(allowed, ", ")
	}
	fmt.Fprintf(&b, "  Allowed     %s\n", a)
	g := "required"
	if !required {
		g = "not required"
	}
	fmt.Fprintf(&b, "  Gateway     %s\n", g)
	d := DirectOff
	if direct {
		d = DirectOn
	}
	fmt.Fprintf(&b, "  Direct      %s", d)
	return b.String()
}

// KeyLine names a credential that carries the provider key.
func KeyLine(name string) string {
	return fmt.Sprintf("  Key         credential %s (kubeclaw credential show %s for how to supply it)", name, name)
}

// Saved reports a write.
func Saved(file string) string { return fmt.Sprintf("Saved model settings in %s.", file) }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Errors shown to the user.
func ErrLoad(file string, err error) string { return fmt.Sprintf("cannot read config %s: %v", file, err) }
func ErrInvalid(err error) string {
	return fmt.Sprintf("the change is not valid; nothing was written: %v", err)
}
func ErrUnsupported(err error) string {
	return fmt.Sprintf("this target cannot enforce the change; nothing was written: %v", err)
}
func ErrWrite(file string, err error) string { return fmt.Sprintf("cannot write %s: %v", file, err) }
func ErrAudit(err error) string {
	return fmt.Sprintf("cannot record the audit event, so nothing was written: %v", err)
}
