package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
	enginepolicy "github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
)

// Exit codes (ADR-013).
const (
	ExitValidation = 1
	ExitCapability = 2
)

// Sink receives policy.change audit events. Memory until the backlog wires a
// durable sink.
var Sink audit.Sink = &audit.Memory{}

// ExitError carries the process exit code for a failed command.
type ExitError struct {
	Code int
	Msg  string
	Err  error
}

func (e *ExitError) Error() string { return e.Msg }
func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode implements the exit-code contract read by main.
func (e *ExitError) ExitCode() int { return e.Code }

// Options are the shared flags.
type Options struct {
	File     string
	Port     int // 0 = unset
	Protocol string
	DryRun   bool
}

// capInfo is a classified capability failure.
type capInfo struct{ Target, Field, Message string }

func classifyCapability(err error) (capInfo, bool) {
	var ie *intent.CapabilityError
	if errors.As(err, &ie) {
		return capInfo{string(ie.Target), ie.Field, ie.Message}, true
	}
	var se *schema.CapabilityError
	if errors.As(err, &se) {
		return capInfo{string(se.Target), se.Field, se.Message}, true
	}
	var ve *v1alpha1.CapabilityError
	if errors.As(err, &ve) {
		return capInfo{Field: ve.Field, Message: ve.Message}, true
	}
	if errors.Is(err, intent.ErrCapability) || errors.Is(err, schema.ErrCapability) {
		return capInfo{Message: err.Error()}, true
	}
	return capInfo{}, false
}

func targetOf(oc *v1alpha1.OpenClaw) string {
	if oc.Spec.Runtime.Target == "" {
		return string(v1alpha1.RuntimeTargetLocal)
	}
	return string(oc.Spec.Runtime.Target)
}

// capabilityFailure prints the unsupported capability and remediation and
// returns an exit-2 error.
func capabilityFailure(w io.Writer, target string, c capInfo, cause error) error {
	if c.Target != "" {
		target = c.Target
	}
	fmt.Fprintln(w, Unsupported(c.Field, c.Message))
	fmt.Fprintln(w, Remediation(RemediationFor(c.Field)))
	return &ExitError{Code: ExitCapability, Msg: ErrUnsupported(target), Err: cause}
}

func load(w io.Writer, file string) (*v1alpha1.OpenClaw, error) {
	oc, err := configfile.LoadFile(file)
	if err != nil {
		if c, ok := classifyCapability(err); ok {
			return nil, capabilityFailure(w, "", c, err)
		}
		return nil, &ExitError{Code: ExitValidation, Msg: ErrLoad(file, err), Err: err}
	}
	return oc, nil
}

// validate runs the same validation and normalization as apply for the file's
// target. It returns the normalized intent.
func validate(w io.Writer, oc *v1alpha1.OpenClaw) (*intent.OpenClawIntent, error) {
	err := configfile.Validate(oc)
	var in *intent.OpenClawIntent
	if err == nil {
		in, err = intent.Normalize(oc)
	}
	if err != nil {
		if c, ok := classifyCapability(err); ok {
			return nil, capabilityFailure(w, targetOf(oc), c, err)
		}
		return nil, &ExitError{Code: ExitValidation, Msg: ErrInvalid(err), Err: err}
	}
	return in, nil
}

// portability validates oc against every runtime target. nil means portable.
func portability(oc *v1alpha1.OpenClaw) *capInfo {
	if _, err := schema.ValidateAndNormalize(oc.Spec.Network, schema.TargetPortable); err != nil {
		if c, ok := classifyCapability(err); ok {
			return &c
		}
		return &capInfo{Message: err.Error()}
	}
	for _, t := range []v1alpha1.RuntimeTarget{v1alpha1.RuntimeTargetLocal, v1alpha1.RuntimeTargetKubernetes} {
		cp := oc.DeepCopy()
		cp.Spec.Runtime.Target = t
		if _, err := intent.Normalize(cp); err != nil {
			if c, ok := classifyCapability(err); ok {
				return &c
			}
			return &capInfo{Target: string(t), Message: err.Error()}
		}
	}
	return nil
}

func printPortability(w io.Writer, oc *v1alpha1.OpenClaw) {
	if c := portability(oc); c != nil {
		fmt.Fprintln(w, PortableNo(c.Field, c.Message))
		fmt.Fprintln(w, Remediation(RemediationFor(c.Field)))
		return
	}
	fmt.Fprintln(w, PortableYes)
}

func printRules(w io.Writer, in *intent.OpenClawIntent) {
	if len(in.Network.Allow) == 0 {
		fmt.Fprintln(w, ListEmpty)
		return
	}
	for _, r := range in.Network.Allow {
		fmt.Fprintln(w, RuleLine(r.Host, r.Port, r.Protocol))
	}
}

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }

// flagRule resolves the protocol and port flags with the portable defaults.
func flagRule(o Options) (string, int32, error) {
	proto := strings.ToLower(strings.TrimSpace(o.Protocol))
	if proto == "" {
		proto = schema.ProtocolHTTPS
	}
	switch proto {
	case schema.ProtocolHTTPS, schema.ProtocolHTTP, schema.ProtocolTLS:
	default:
		return "", 0, &ExitError{Code: ExitValidation, Msg: ErrProtocol(o.Protocol)}
	}
	if o.Port != 0 && (o.Port < 1 || o.Port > 65535) {
		return "", 0, &ExitError{Code: ExitValidation, Msg: ErrPort(o.Port)}
	}
	if o.Port != 0 {
		return proto, int32(o.Port), nil
	}
	switch proto {
	case schema.ProtocolHTTP:
		return proto, 80, nil
	case schema.ProtocolTLS:
		return "", 0, &ExitError{Code: ExitValidation, Msg: ErrTLSPort}
	}
	return proto, 443, nil
}

func digest(oc *v1alpha1.OpenClaw) string {
	b, err := configfile.Encode(oc)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func emit(oc *v1alpha1.OpenClaw, op, host, before, after string) error {
	name := oc.Name
	if name == "" {
		name = "openclaw"
	}
	return audit.Emit(Sink, audit.Event{
		Kind: audit.KindPolicyChange, Outcome: audit.OutcomeApplied,
		Workload: audit.Workload{Namespace: oc.Namespace, Name: name},
		Target:   targetOf(oc), Reason: op,
		Policy: &audit.Policy{Operation: op, Host: host, BeforeDigest: before, AfterDigest: after},
	})
}

// commit validates next, reports, and writes it unless dry-run.
func commit(w io.Writer, o Options, prev, next *v1alpha1.OpenClaw, op, host, done string) error {
	in, err := validate(w, next)
	if err != nil {
		return err
	}
	fmt.Fprintln(w, ResultHeader)
	printRules(w, in)
	fmt.Fprintln(w, TargetValid(targetOf(next)))
	printPortability(w, next)
	if o.DryRun {
		fmt.Fprintln(w, DryRunNotice)
		return nil
	}
	b, err := configfile.Encode(next)
	if err != nil {
		return &ExitError{Code: ExitValidation, Msg: ErrWrite(o.File, err), Err: err}
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(o.File); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(o.File, b, mode); err != nil {
		return &ExitError{Code: ExitValidation, Msg: ErrWrite(o.File, err), Err: err}
	}
	fmt.Fprintln(w, done)
	return emit(next, op, host, digest(prev), digest(next))
}

// Allow adds an allow rule for host.
func Allow(w io.Writer, host string, o Options) error {
	proto, port, err := flagRule(o)
	if err != nil {
		return err
	}
	h := normHost(host)
	oc, err := load(w, o.File)
	if err != nil {
		return err
	}
	cur, err := validate(w, oc)
	if err != nil {
		return err
	}
	rule := RuleLine(h, port, proto)
	for _, r := range cur.Network.Allow {
		if r.Host == h && r.Port == port && r.Protocol == proto {
			fmt.Fprintln(w, AlreadyAllowed(strings.TrimSpace(rule)))
			return nil
		}
	}
	next := oc.DeepCopy()
	nr := v1alpha1.NetworkAllowRule{Host: h, Protocol: proto}
	if o.Port != 0 {
		p := port
		nr.Port = &p
	}
	next.Spec.Network.Allow = append(next.Spec.Network.Allow, nr)
	return commit(w, o, oc, next, "add", h, Added(strings.TrimSpace(rule), o.File))
}

// Deny removes matching allow rules for host. Port and protocol narrow the
// match when set. It never writes explicit deny rules (ADR-021.2).
func Deny(w io.Writer, host string, o Options) error {
	h := normHost(host)
	proto := strings.ToLower(strings.TrimSpace(o.Protocol))
	if proto != "" && proto != schema.ProtocolHTTPS && proto != schema.ProtocolHTTP && proto != schema.ProtocolTLS {
		return &ExitError{Code: ExitValidation, Msg: ErrProtocol(o.Protocol)}
	}
	if o.Port < 0 || o.Port > 65535 {
		return &ExitError{Code: ExitValidation, Msg: ErrPort(o.Port)}
	}
	oc, err := load(w, o.File)
	if err != nil {
		return err
	}
	cur, err := validate(w, oc)
	if err != nil {
		return err
	}
	next := oc.DeepCopy()
	kept := next.Spec.Network.Allow[:0:0]
	removed := 0
	// Normalized rules are index-aligned with spec rules.
	for i, r := range cur.Network.Allow {
		if r.Host == h && (o.Port == 0 || r.Port == int32(o.Port)) && (proto == "" || r.Protocol == proto) {
			removed++
			continue
		}
		kept = append(kept, next.Spec.Network.Allow[i])
	}
	if removed == 0 {
		fmt.Fprintln(w, NothingToRemove(h))
		return nil
	}
	if len(kept) == 0 {
		kept = nil
	}
	next.Spec.Network.Allow = kept
	return commit(w, o, oc, next, "remove", h, Removed(removed, h, o.File))
}

// List prints the normalized allow rules.
func List(w io.Writer, o Options) error {
	oc, err := load(w, o.File)
	if err != nil {
		return err
	}
	in, err := validate(w, oc)
	if err != nil {
		return err
	}
	fmt.Fprintln(w, ListHeader)
	fmt.Fprintln(w, TargetLine(targetOf(oc)))
	printRules(w, in)
	printPortability(w, oc)
	return nil
}

// Check evaluates one destination with policy.Decide.
func Check(w io.Writer, host string, o Options) error {
	proto, port, err := flagRule(o)
	if err != nil {
		return err
	}
	oc, err := load(w, o.File)
	if err != nil {
		return err
	}
	in, err := validate(w, oc)
	if err != nil {
		return err
	}
	h := normHost(host)
	d := enginepolicy.Decide(in.Network, h, port, proto)
	fmt.Fprintln(w, Verdict(string(d.Verdict), h, port, proto))
	fmt.Fprintln(w, ReasonLine(string(d.Reason)))
	fmt.Fprintln(w, RuleMatch(d.Rule))
	if d.Reason == enginepolicy.ReasonExplicitDeny {
		fmt.Fprintln(w, ExplicitDenyNote)
	}
	printPortability(w, oc)
	return nil
}
