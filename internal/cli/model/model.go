// Package model implements kubeclaw model.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"sort"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/cli/configedit"
	"github.com/iMerica/kubeclaw/internal/policy/match"
	policymodel "github.com/iMerica/kubeclaw/internal/policy/model"
)

// Sink receives audit events.
var Sink audit.Sink = &audit.Memory{}

// Options are the model flags. Nil pointers mean "flag not passed".
type Options struct {
	File         string
	DryRun       bool
	Provider     *string
	Model        *string
	Allowed      *[]string
	UnsafeDirect *bool
}

func classify(err error) error {
	if configedit.IsCapability(err) {
		return configedit.Fail(configedit.ExitCapability, ErrUnsupported(err), err)
	}
	return configedit.Fail(configedit.ExitInvalid, ErrInvalid(err), err)
}

func load(file string) (*configedit.Doc, *v1alpha1.OpenClaw, error) {
	d, err := configedit.Load(file)
	if err != nil {
		return nil, nil, configedit.Fail(configedit.ExitInvalid, ErrLoad(file, err), err)
	}
	oc, _, err := d.Decode()
	if err != nil {
		return nil, nil, classify(err)
	}
	return d, oc, nil
}

func gw(m v1alpha1.ModelSpec) (required, direct bool) {
	required = true
	if m.Gateway != nil {
		if m.Gateway.Required != nil {
			required = *m.Gateway.Required
		}
		direct = m.Gateway.UnsafeAllowDirectEgress
	}
	return
}

// keyCredentials names credentials that carry the provider key: gateway-bound
// ones, or mediated ones sent to the provider's upstream host.
func keyCredentials(oc *v1alpha1.OpenClaw) []string {
	up, _ := policymodel.UpstreamFor(string(oc.Spec.Model.Provider), "")
	var out []string
	for n, c := range oc.Spec.Credentials {
		if c.Expose == v1alpha1.CredentialExposeGateway {
			out = append(out, n)
			continue
		}
		for _, h := range c.Hosts {
			if up.Host != "" && (h == up.Host || match.Covers(h, up.Host)) {
				out = append(out, n)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func show(w io.Writer, oc *v1alpha1.OpenClaw) {
	m := oc.Spec.Model
	req, direct := gw(m)
	fmt.Fprintln(w, ShowText(string(m.Provider), m.Model, m.AllowedModels, req, direct))
	keys := keyCredentials(oc)
	if len(keys) == 0 {
		fmt.Fprintln(w, NoKey)
	}
	for _, k := range keys {
		fmt.Fprintln(w, KeyLine(k))
	}
}

// Show prints the model settings.
func Show(w io.Writer, file string) error {
	_, oc, err := load(file)
	if err != nil {
		return err
	}
	show(w, oc)
	return nil
}

// Set changes only the passed fields.
func Set(w io.Writer, o Options) error {
	if o.Provider == nil && o.Model == nil && o.Allowed == nil && o.UnsafeDirect == nil {
		return configedit.Fail(configedit.ExitInvalid, NothingToSet, nil)
	}
	d, oc, err := load(o.File)
	if err != nil {
		return err
	}
	before := digest(d)
	m := oc.Spec.Model
	_, wasDirect := gw(m)
	set := func(path []string, v any) error {
		if err := d.Set(append([]string{"spec", "model"}, path...), v); err != nil {
			return configedit.Fail(configedit.ExitInvalid, ErrInvalid(err), err)
		}
		return nil
	}
	if o.Provider != nil && *o.Provider != string(m.Provider) {
		if err := set([]string{"provider"}, *o.Provider); err != nil {
			return err
		}
	}
	if o.Model != nil && *o.Model != m.Model {
		if err := set([]string{"model"}, *o.Model); err != nil {
			return err
		}
	}
	if o.Allowed != nil && !reflect.DeepEqual(*o.Allowed, m.AllowedModels) && !(len(*o.Allowed) == 0 && len(m.AllowedModels) == 0) {
		if len(*o.Allowed) == 0 {
			d.Delete([]string{"spec", "model", "allowedModels"})
		} else if err := set([]string{"allowedModels"}, *o.Allowed); err != nil {
			return err
		}
	}
	if o.UnsafeDirect != nil && *o.UnsafeDirect != wasDirect {
		if *o.UnsafeDirect {
			if err := set([]string{"gateway", "unsafeAllowDirectEgress"}, true); err != nil {
				return err
			}
		} else {
			d.Delete([]string{"spec", "model", "gateway", "unsafeAllowDirectEgress"})
		}
	}
	after := digest(d)
	if after == before {
		fmt.Fprintln(w, Unchanged)
		return nil
	}
	next, _, err := d.Decode()
	if err != nil {
		return classify(err)
	}
	show(w, next)
	_, direct := gw(next.Spec.Model)
	if direct {
		fmt.Fprintln(w, UnsafeWarn)
	}
	if o.DryRun {
		fmt.Fprintln(w, DryRunNotice)
		return nil
	}
	wl := audit.Workload{Namespace: next.Namespace, Name: next.Name}
	if wl.Name == "" {
		wl.Name = "openclaw"
	}
	target := string(next.Spec.Runtime.Target)
	if target == "" {
		target = string(v1alpha1.RuntimeTargetLocal)
	}
	evs := []audit.Event{{Kind: audit.KindPolicyChange, Outcome: audit.OutcomeApplied, Workload: wl, Target: target, Reason: "model",
		Policy: &audit.Policy{Operation: "apply", BeforeDigest: before, AfterDigest: after}}}
	if direct && !wasDirect {
		evs = append(evs, audit.Event{Kind: audit.KindEscapeHatch, Outcome: audit.OutcomeWarn, Workload: wl, Target: target, Reason: "unsafeAllowDirectEgress"})
	}
	for _, e := range evs {
		if err := audit.Emit(Sink, e); err != nil {
			return configedit.Fail(configedit.ExitInvalid, ErrAudit(err), err)
		}
	}
	if err := d.Write(); err != nil {
		return configedit.Fail(configedit.ExitInvalid, ErrWrite(o.File, err), err)
	}
	fmt.Fprintln(w, Saved(o.File))
	return nil
}

func digest(d *configedit.Doc) string {
	b, err := d.Bytes()
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}
