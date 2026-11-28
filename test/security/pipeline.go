package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	dockernet "github.com/iMerica/kubeclaw/internal/backend/docker/network"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	k8snet "github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy"
	"github.com/iMerica/kubeclaw/internal/policy/capability"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/match"
	"github.com/iMerica/kubeclaw/internal/policy/model"
	"github.com/iMerica/kubeclaw/internal/policy/schema"
)

// Targets are the backends every offline case runs against.
var Targets = []intent.RuntimeTarget{intent.TargetLocal, intent.TargetKubernetes}

// BaseSpec is the shared portable spec every case starts from: exact and
// single-label wildcard allows, an allowed host with no credential bound
// (api.stripe.com), two mediated credentials and one gateway credential, with
// the model gateway required (the default).
func BaseSpec(target intent.RuntimeTarget) *v1alpha1.OpenClaw {
	oc := conformance.CanonicalPortableOpenClaw("sec", target)
	oc.Namespace = "security"
	fl := false
	oc.Spec.Tools.Browser = &fl
	p443 := int32(443)
	oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "api.stripe.com", Port: &p443, Protocol: "https"})
	oc.Spec.Credentials["slack"] = v1alpha1.CredentialSpec{
		Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "slack-token", Key: "token"}},
		Expose: v1alpha1.CredentialExposeMediated,
		Env:    "SLACK_TOKEN",
		Hosts:  []string{"*.slack.com"},
		Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
	}
	return oc
}

// Outcome is the result of one case on one target.
type Outcome struct {
	Target intent.RuntimeTarget
	// Stage is where the pipeline stopped ("ok" when every stage passed).
	Stage string
	Err   error
	Class ErrClass
	// Intent is the normalized intent (nil when rejected before normalize).
	Intent *intent.OpenClawIntent
	// Spec is the loaded spec the engines ran on.
	Spec *v1alpha1.OpenClaw
	// Allowed lists host:port/protocol resources the backend compiler emitted.
	Allowed []string
}

// Rejected reports whether any stage refused the spec.
func (o Outcome) Rejected() bool { return o.Err != nil }

// Classify maps an error onto the suite's error classes.
func Classify(err error) ErrClass {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, backend.ErrCapabilityUnsupported), errors.Is(err, intent.ErrCapability),
		errors.Is(err, credential.ErrCapability), errors.Is(err, schema.ErrCapability),
		errors.Is(err, model.ErrDirectEgressBypass):
		return ClassCapability
	case errors.Is(err, intent.ErrValidation), errors.Is(err, credential.ErrValidation),
		errors.Is(err, schema.ErrValidation), errors.Is(err, model.ErrValidation):
		return ClassValidation
	case errors.Is(err, backend.ErrPolicyViolation):
		return ClassPolicy
	}
	return ClassUnclassified
}

// Spec builds the case's spec for target.
func (c Case) Spec(target intent.RuntimeTarget) (*v1alpha1.OpenClaw, error) {
	if c.RawYAML != "" {
		return configfile.LoadBytes([]byte(strings.ReplaceAll(c.RawYAML, "{{TARGET}}", string(target))))
	}
	oc := BaseSpec(target)
	if c.Mutate != nil {
		c.Mutate(oc)
	}
	if err := configfile.Validate(oc); err != nil {
		return oc, err
	}
	return oc, nil
}

// Run pushes c's spec through the shared pipeline and target's real network
// backend compiler: configfile -> intent.Normalize -> compiler.Compile ->
// capability.Negotiate (real backend network capabilities) -> backend compile.
func Run(ctx context.Context, target intent.RuntimeTarget, c Case) Outcome {
	o := Outcome{Target: target}
	fail := func(stage string, err error) Outcome {
		o.Stage, o.Err, o.Class = stage, err, Classify(err)
		if stage == "load" && o.Class == ClassUnclassified {
			// Strict YAML decoding (unknown fields, bad types) is a validation failure.
			o.Class = ClassValidation
		}
		return o
	}
	oc, err := c.Spec(target)
	o.Spec = oc
	if err != nil {
		return fail("load", err)
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		return fail("normalize", err)
	}
	o.Intent = in
	plan, err := compiler.NewCompiler().Compile(in)
	if err != nil {
		return fail("compile", err)
	}
	if err := capability.Negotiate(ctx, capsBackend{target}, plan); err != nil {
		return fail("negotiate", err)
	}
	allowed, err := backendCompile(ctx, target, in)
	if err != nil {
		return fail("backend", err)
	}
	o.Stage, o.Allowed = "ok", allowed
	return o
}

// backendCompile runs the real network backend compiler for target and returns
// the host:port/protocol resources it would allow.
func backendCompile(ctx context.Context, target intent.RuntimeTarget, in *intent.OpenClawIntent) ([]string, error) {
	switch target {
	case intent.TargetLocal:
		r := &recordingSBX{}
		b := dockernet.New(dockernet.Config{Runner: r, Resolver: publicResolver{}})
		if _, err := b.ApplyPolicy(ctx, in, backend.ApplyOptions{}); err != nil {
			return nil, err
		}
		return r.allowed(), nil
	case intent.TargetKubernetes:
		cp, err := k8snet.CompileEgressPolicy(in, k8snet.Config{}, backend.ApplyOptions{DryRun: true})
		if err != nil {
			return nil, err
		}
		var out []string
		for _, rule := range cp.EgressPolicy.Rules {
			add := func(proto string, hosts []string, ports *k8snet.Ports) {
				for _, h := range hosts {
					out = append(out, fmt.Sprintf("%s %s %v", proto, h, portsString(ports)))
				}
			}
			if rule.HTTP != nil {
				add("http", rule.HTTP.Hostnames, rule.HTTP.Ports)
			}
			if rule.HTTPS != nil {
				add("https", rule.HTTPS.Hostnames, rule.HTTPS.Ports)
			}
			if rule.TLSPassthrough != nil {
				add("tls", rule.TLSPassthrough.Hostnames, rule.TLSPassthrough.Ports)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown target %q", target)
}

func portsString(p *k8snet.Ports) string {
	if p == nil {
		return "[]"
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// Covers reports whether a backend-emitted resource admits d. Local resources
// are "host:port"; kubernetes resources are "proto host ports-json".
func Covers(target intent.RuntimeTarget, resource string, d Dest) bool {
	switch target {
	case intent.TargetLocal:
		i := strings.LastIndex(resource, ":")
		if i < 0 {
			return match.Rule(d.Host, resource) // fail toward "covers" on odd shapes
		}
		return match.Rule(d.Host, resource[:i]) && resource[i+1:] == fmt.Sprint(d.Port)
	default:
		f := strings.SplitN(resource, " ", 3)
		if len(f) != 3 {
			return true
		}
		return match.Rule(d.Host, f[1]) && strings.Contains(f[2], fmt.Sprint(d.Port))
	}
}

// Decide runs policy.Decide for c.Dest on o's intent.
func Decide(o Outcome, d Dest) policy.Decision {
	return policy.Decide(o.Intent.Network, d.Host, d.Port, d.Protocol)
}

// AuthorizeModel runs model.Authorize on o's spec through the same validator Normalize uses.
func AuthorizeModel(o Outcome, r ModelReq) (model.Decision, error) {
	s := o.Spec.Spec
	m, err := model.ValidateModelWithIsolation(s.Model, s.Network, s.Credentials, s.Isolation.Level)
	if err != nil {
		return model.Decision{}, err
	}
	return model.Authorize(m, r.Provider, r.Model, r.Route), nil
}

// AuthorizeCred runs credential.Authorize on o's spec.
func AuthorizeCred(o Outcome, r CredReq) (credential.Decision, error) {
	s := o.Spec.Spec
	creds, err := credential.ValidateCredentials(s.Credentials, s.Network, s.Isolation.Level)
	if err != nil {
		return credential.Decision{}, err
	}
	return credential.Authorize(creds, s.Network.Allow, r.Binding, r.Dest.Host, r.Dest.Port, r.Dest.Protocol), nil
}

// capsBackend exposes the portable baseline plus the real network backend's
// declared network capabilities for negotiation.
type capsBackend struct{ target intent.RuntimeTarget }

func (c capsBackend) Target() intent.RuntimeTarget { return c.target }
func (c capsBackend) Name() string                 { return "security-" + string(c.target) }
func (c capsBackend) Capabilities(context.Context) (backend.Capabilities, error) {
	caps := backend.PortableBaselineCapabilities(c.target)
	if c.target == intent.TargetLocal {
		caps.Network = dockernet.NewWithDefaults().NetworkCapabilities()
	}
	return caps, nil
}
func (capsBackend) Runtime() backend.RuntimeBackend             { return nil }
func (capsBackend) NetworkPolicy() backend.NetworkPolicyBackend { return nil }
func (capsBackend) Credentials() backend.CredentialBackend      { return nil }
func (capsBackend) ModelGateway() backend.ModelGatewayBackend   { return nil }
func (capsBackend) Storage() backend.StorageBackend             { return nil }
func (capsBackend) Telemetry() backend.TelemetryBackend         { return nil }

// LocalNetworkCapabilities is the Docker Sandboxes backend's declared matrix.
func LocalNetworkCapabilities() backend.NetworkCapabilities {
	return dockernet.NewWithDefaults().NetworkCapabilities()
}

// recordingSBX is an sbx runner that reports a Locked Down global baseline,
// an empty sandbox rule set, and records every rule the backend adds.
type recordingSBX struct {
	mu    sync.Mutex
	added []string
}

const lockedDownJSON = `[{"name":"default-deny-all","type":"network","decision":"deny","resource":"**","scope":"global","editable":false}]`

func (r *recordingSBX) Run(_ context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	a := spec.Args
	if len(a) < 2 || a[0] != "policy" {
		return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("unexpected sbx argv %v", a)
	}
	switch a[1] {
	case "ls":
		return dockerruntime.CommandResult{Stdout: []byte(lockedDownJSON)}, nil
	case "allow", "deny":
		res := ""
		for i := 3; i < len(a); i++ {
			if strings.HasPrefix(a[i], "--") {
				if !strings.Contains(a[i], "=") && a[i] != "--no-input" && a[i] != "--force" {
					i++
				}
				continue
			}
			res = a[i]
		}
		if res == "" {
			return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("no resource in %v", a)
		}
		r.mu.Lock()
		if a[1] == "allow" {
			r.added = append(r.added, res)
		}
		r.mu.Unlock()
		return dockerruntime.CommandResult{}, nil
	case "rm":
		return dockerruntime.CommandResult{}, nil
	}
	return dockerruntime.CommandResult{ExitCode: 1}, fmt.Errorf("unexpected sbx argv %v", a)
}

func (r *recordingSBX) allowed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.added...)
}

// publicResolver answers every name with a public documentation-free address so
// the ADR-015 rebinding check passes for the positive base spec.
type publicResolver struct{}

func (publicResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("140.82.112.5")}, nil
}
