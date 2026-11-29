// Package credential implements kubeclaw credential: reference management only.
// It never reads, writes or prints secret values or key files.
package credential

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/cli/configedit"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy/match"
)

// DefaultNamespace is the deploy namespace when the config sets none
// (kept equal to internal/cli/deploy.DefaultNamespace by test).
const DefaultNamespace = "kubeclaw"

// Sink receives audit events.
var Sink audit.Sink = &audit.Memory{}

// Options are the shared flags.
type Options struct {
	File   string
	DryRun bool
}

// SetOptions are the set flags.
type SetOptions struct {
	Options
	Secret, Key    string
	Expose         string
	Hosts          []string
	Header, Prefix string
	Env            string
	UnsafeEnv      bool
}

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func load(file string) (*configedit.Doc, *v1alpha1.OpenClaw, *intent.OpenClawIntent, error) {
	d, err := configedit.Load(file)
	if err != nil {
		return nil, nil, nil, configedit.Fail(configedit.ExitInvalid, ErrLoad(file, err), err)
	}
	oc, in, err := d.Decode()
	if err != nil {
		return nil, nil, nil, classify(err)
	}
	return d, oc, in, nil
}

func classify(err error) error {
	if configedit.IsCapability(err) {
		return configedit.Fail(configedit.ExitCapability, ErrUnsupported(err), err)
	}
	return configedit.Fail(configedit.ExitInvalid, ErrInvalid(err), err)
}

func names(oc *v1alpha1.OpenClaw) []string {
	out := make([]string, 0, len(oc.Spec.Credentials))
	for n := range oc.Spec.Credentials {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func exposeOf(c v1alpha1.CredentialSpec) string {
	if c.Expose == "" {
		return string(v1alpha1.CredentialExposeMediated)
	}
	return string(c.Expose)
}

func ref(c v1alpha1.CredentialSpec) (string, string) {
	if c.Source.SecretRef == nil {
		return "", ""
	}
	return c.Source.SecretRef.Name, c.Source.SecretRef.Key
}

// LocalEnvVar is the host variable the local runtime reads for (secret, key).
func LocalEnvVar(secret, key string) string {
	return "KUBECLAW_SECRET_" + upperSnake(secret) + "_" + upperSnake(key)
}

func upperSnake(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// SecretNamespace is where a deployed workload reads the Secret for a credential.
func SecretNamespace(oc *v1alpha1.OpenClaw, expose string) string {
	ns := oc.Namespace
	if ns == "" {
		ns = DefaultNamespace
	}
	if expose == string(v1alpha1.CredentialExposeGateway) {
		return ns + "-gw"
	}
	return ns
}

// List prints every credential reference.
func List(w io.Writer, o Options) error {
	_, oc, _, err := load(o.File)
	if err != nil {
		return err
	}
	ns := names(oc)
	if len(ns) == 0 {
		fmt.Fprintln(w, ListEmpty)
		return nil
	}
	for _, n := range ns {
		c := oc.Spec.Credentials[n]
		s, k := ref(c)
		fmt.Fprintln(w, ListLine(n, exposeOf(c), s, k, c.Hosts))
	}
	return nil
}

// Show prints one reference and how each target supplies its value.
func Show(w io.Writer, name string, o Options) error {
	_, oc, _, err := load(o.File)
	if err != nil {
		return err
	}
	c, ok := oc.Spec.Credentials[name]
	if !ok {
		return configedit.Fail(configedit.ExitInvalid, NotFound(name), nil)
	}
	fmt.Fprintln(w, describe(oc, name, c))
	return nil
}

func describe(oc *v1alpha1.OpenClaw, name string, c v1alpha1.CredentialSpec) string {
	s, k := ref(c)
	var header, prefix string
	if c.Inject != nil {
		header, prefix = c.Inject.Header, c.Inject.Prefix
	}
	e := exposeOf(c)
	return ShowText(name, e, s, k, c.Source.Provider, c.Env, c.Hosts, header, prefix, LocalEnvVar(s, k), SecretNamespace(oc, e))
}

func (o SetOptions) spec() (v1alpha1.CredentialSpec, error) {
	bad := func(m string) error { return configedit.Fail(configedit.ExitInvalid, m, nil) }
	if strings.TrimSpace(o.Secret) == "" || strings.TrimSpace(o.Key) == "" {
		return v1alpha1.CredentialSpec{}, bad(ErrSecretKey)
	}
	c := v1alpha1.CredentialSpec{Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: o.Secret, Key: o.Key}}}
	expose := strings.ToLower(strings.TrimSpace(o.Expose))
	if o.UnsafeEnv {
		if expose == string(v1alpha1.CredentialExposeGateway) || len(o.Hosts) > 0 {
			return c, bad(ErrUnsafeEnvX)
		}
		if o.Env == "" {
			return c, bad(ErrNeedEnv)
		}
		c.Expose, c.Env, c.UnsafeAllowEnv = v1alpha1.CredentialExposeEnv, o.Env, true
		return c, nil
	}
	switch expose {
	case "", string(v1alpha1.CredentialExposeMediated):
		if len(o.Hosts) == 0 {
			return c, bad(ErrNeedHosts)
		}
		if o.Env == "" {
			return c, bad(ErrNeedEnv)
		}
		header := o.Header
		if header == "" {
			header = DefaultHeader
		}
		c.Expose, c.Env = v1alpha1.CredentialExposeMediated, o.Env
		for _, h := range o.Hosts {
			c.Hosts = append(c.Hosts, normHost(h))
		}
		c.Inject = &v1alpha1.CredentialInjection{Location: "header", Header: header, Prefix: o.Prefix}
	case string(v1alpha1.CredentialExposeGateway):
		if len(o.Hosts) > 0 || o.Header != "" || o.Prefix != "" || o.Env != "" {
			return c, bad(GatewayNoHosts)
		}
		c.Expose = v1alpha1.CredentialExposeGateway
	default:
		return c, bad(ErrExpose)
	}
	return c, nil
}

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }

// uncovered lists hosts no allow rule covers at all. A host covered only by a
// tls rule is left to validation, which rejects it as a capability (exit 2).
func uncovered(in *intent.OpenClawIntent, hosts []string) []string {
	var out []string
	for _, h := range hosts {
		ok := false
		for _, r := range in.Network.Allow {
			if r.Host == h || match.Covers(r.Host, h) {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, h)
		}
	}
	return out
}

// Set adds or replaces a credential reference.
func Set(w io.Writer, name string, o SetOptions) error {
	if !nameRe.MatchString(name) {
		return configedit.Fail(configedit.ExitInvalid, ErrName, nil)
	}
	spec, err := o.spec()
	if err != nil {
		return err
	}
	d, oc, in, err := load(o.File)
	if err != nil {
		return err
	}
	if cur, ok := oc.Spec.Credentials[name]; ok && equalSpec(cur, spec) {
		fmt.Fprintln(w, Unchanged(name))
		return nil
	}
	if miss := uncovered(in, spec.Hosts); len(miss) > 0 {
		return configedit.Fail(configedit.ExitInvalid, HostsNotAllowed(miss), nil)
	}
	before := digest(d)
	if err := d.Set([]string{"spec", "credentials", name}, spec); err != nil {
		return configedit.Fail(configedit.ExitInvalid, ErrInvalid(err), err)
	}
	next, _, err := d.Decode()
	if err != nil {
		return classify(err)
	}
	fmt.Fprintln(w, describe(next, name, next.Spec.Credentials[name]))
	if spec.UnsafeAllowEnv {
		fmt.Fprintln(w, UnsafeEnvWarn)
	}
	if o.DryRun {
		fmt.Fprintln(w, DryRunNotice)
		return nil
	}
	return commit(w, d, next, "add", before, spec.UnsafeAllowEnv, Saved(name, o.File))
}

func equalSpec(a, b v1alpha1.CredentialSpec) bool {
	if a.Expose == "" {
		a.Expose = v1alpha1.CredentialExposeMediated
	}
	if a.Inject != nil && a.Inject.Location == "" {
		cp := *a.Inject
		cp.Location = "header"
		a.Inject = &cp
	}
	if a.Source.Provider == "default" {
		a.Source.Provider = ""
	}
	return reflect.DeepEqual(a, b)
}

// Remove deletes a credential reference.
func Remove(w io.Writer, name string, o Options) error {
	d, oc, _, err := load(o.File)
	if err != nil {
		return err
	}
	if _, ok := oc.Spec.Credentials[name]; !ok {
		fmt.Fprintln(w, NothingToRemove(name))
		return nil
	}
	before := digest(d)
	d.Delete([]string{"spec", "credentials", name})
	if len(oc.Spec.Credentials) == 1 {
		d.Delete([]string{"spec", "credentials"})
	}
	next, _, err := d.Decode()
	if err != nil {
		return classify(err)
	}
	if o.DryRun {
		fmt.Fprintln(w, DryRunNotice)
		return nil
	}
	return commit(w, d, next, "remove", before, false, Removed(name, o.File))
}

func digest(d *configedit.Doc) string {
	b, err := d.Bytes()
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// commit audits first and writes only when the audit event was recorded (fail closed).
func commit(w io.Writer, d *configedit.Doc, oc *v1alpha1.OpenClaw, op, before string, unsafeEnv bool, done string) error {
	wl := audit.Workload{Namespace: oc.Namespace, Name: oc.Name}
	if wl.Name == "" {
		wl.Name = "openclaw"
	}
	target := string(oc.Spec.Runtime.Target)
	if target == "" {
		target = string(v1alpha1.RuntimeTargetLocal)
	}
	evs := []audit.Event{{Kind: audit.KindPolicyChange, Outcome: audit.OutcomeApplied, Workload: wl, Target: target, Reason: "credential",
		Policy: &audit.Policy{Operation: op, BeforeDigest: before, AfterDigest: digest(d)}}}
	if unsafeEnv {
		evs = append(evs, audit.Event{Kind: audit.KindEscapeHatch, Outcome: audit.OutcomeWarn, Workload: wl, Target: target, Reason: "unsafeAllowEnv"})
	}
	for _, e := range evs {
		if err := audit.Emit(Sink, e); err != nil {
			return configedit.Fail(configedit.ExitInvalid, ErrAudit(err), err)
		}
	}
	if err := d.Write(); err != nil {
		return configedit.Fail(configedit.ExitInvalid, ErrWrite(d.Path, err), err)
	}
	fmt.Fprintln(w, done)
	return nil
}

