// Package audit defines KubeClaw's stable, backend-neutral audit event schema.
//
// Redaction is by construction: events carry only typed, enumerated or
// identifier-shaped fields. There is no free-form map, no error string and no
// field that can hold a credential value. Credential references carry the
// binding name and secret key name only. Detail text is limited to a short,
// validated, secret-free token set.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// SchemaVersion is bumped only on a breaking change to the event shape.
const SchemaVersion = "kubeclaw.ai/audit/v1"

// Kind identifies an audit event type. The set is closed.
type Kind string

const (
	KindPolicyChange       Kind = "policy.change"
	KindEgressDecision     Kind = "egress.decision"
	KindCredentialDecision Kind = "credential.decision"
	KindModelRouting       Kind = "model.routing"
	KindLifecycle          Kind = "lifecycle"
	KindEscapeHatch        Kind = "policy.escape_hatch"
)

// Outcome is the result recorded by an event.
type Outcome string

const (
	OutcomeAllow   Outcome = "allow"
	OutcomeDeny    Outcome = "deny"
	OutcomeApplied Outcome = "applied"
	OutcomeFailed  Outcome = "failed"
	OutcomeWarn    Outcome = "warn"
)

// Event is one audit record. Field names and JSON tags are the stable schema.
type Event struct {
	Schema   string    `json:"schema"`
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	Outcome  Outcome   `json:"outcome"`
	Workload Workload  `json:"workload"`
	// Target is the portable runtime target ("local", "kubernetes").
	Target string `json:"target,omitempty"`
	// Reason is a machine token (e.g. "default-deny", "C-02").
	Reason string `json:"reason,omitempty"`

	Egress     *Egress     `json:"egress,omitempty"`
	Credential *Credential `json:"credential,omitempty"`
	Model      *Model      `json:"model,omitempty"`
	Policy     *Policy     `json:"policy,omitempty"`
	Lifecycle  *Lifecycle  `json:"lifecycle,omitempty"`
}

// Workload names the workload an event is about.
type Workload struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Egress describes a destination decision.
type Egress struct {
	Host     string `json:"host"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
	Rule     string `json:"rule,omitempty"`
}

// Credential describes a credential injection decision. It never holds a value.
type Credential struct {
	Binding   string `json:"binding"`
	SecretKey string `json:"secretKey,omitempty"`
	Host      string `json:"host,omitempty"`
	Expose    string `json:"expose,omitempty"`
}

// Model describes a model routing decision.
type Model struct {
	Provider string `json:"provider"`
	Model    string `json:"model,omitempty"`
	Route    string `json:"route"` // "gateway" or "direct"
}

// Policy describes a policy change. Digests, never contents.
type Policy struct {
	Operation    string `json:"operation"` // "add", "remove", "apply"
	Host         string `json:"host,omitempty"`
	BeforeDigest string `json:"beforeDigest,omitempty"`
	AfterDigest  string `json:"afterDigest,omitempty"`
}

// Lifecycle describes a workload lifecycle transition.
type Lifecycle struct {
	Action string `json:"action"` // "start", "stop", "suspend", "resume", "delete"
}

var (
	// ErrInvalidEvent is returned for events that violate the schema.
	ErrInvalidEvent = errors.New("invalid audit event")

	identRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)
	hostRe   = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$`)
	tokenRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	digestRe = regexp.MustCompile(`^(sha256:)?[a-f0-9]{16,64}$`)
	keyRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)
)

var kinds = map[Kind]bool{KindPolicyChange: true, KindEgressDecision: true, KindCredentialDecision: true, KindModelRouting: true, KindLifecycle: true, KindEscapeHatch: true}
var outcomes = map[Outcome]bool{OutcomeAllow: true, OutcomeDeny: true, OutcomeApplied: true, OutcomeFailed: true, OutcomeWarn: true}

// Validate enforces the schema. Every string field must match a narrow
// identifier, host, token or digest grammar, so secret-shaped values
// (whitespace, "Bearer ...", base64 padding, URLs, long blobs) are rejected.
func (e Event) Validate() error {
	bad := func(f string, _ any) error { return fmt.Errorf("%w: field %s", ErrInvalidEvent, f) }
	for _, v := range e.strings() {
		if looksSecret(v) {
			return bad("value", nil)
		}
	}
	if e.Schema != SchemaVersion {
		return bad("schema", e.Schema)
	}
	if e.Time.IsZero() {
		return bad("time", "")
	}
	if !kinds[e.Kind] {
		return bad("kind", e.Kind)
	}
	if !outcomes[e.Outcome] {
		return bad("outcome", e.Outcome)
	}
	if !identRe.MatchString(e.Workload.Name) {
		return bad("workload.name", e.Workload.Name)
	}
	if e.Workload.Namespace != "" && !identRe.MatchString(e.Workload.Namespace) {
		return bad("workload.namespace", e.Workload.Namespace)
	}
	if e.Target != "" && e.Target != "local" && e.Target != "kubernetes" {
		return bad("target", e.Target)
	}
	if e.Reason != "" && !tokenRe.MatchString(e.Reason) {
		return bad("reason", e.Reason)
	}
	n := 0
	if g := e.Egress; g != nil {
		n++
		if !hostRe.MatchString(g.Host) || g.Port < 1 || g.Port > 65535 || !tokenRe.MatchString(g.Protocol) || (g.Rule != "" && !hostRe.MatchString(g.Rule)) {
			return bad("egress", *g)
		}
	}
	if c := e.Credential; c != nil {
		n++
		if !identRe.MatchString(c.Binding) || (c.SecretKey != "" && !keyRe.MatchString(c.SecretKey)) || (c.Host != "" && !hostRe.MatchString(c.Host)) || (c.Expose != "" && !tokenRe.MatchString(c.Expose)) {
			return bad("credential", c.Binding)
		}
	}
	if m := e.Model; m != nil {
		n++
		if !tokenRe.MatchString(m.Provider) || (m.Model != "" && !tokenRe.MatchString(m.Model)) || (m.Route != "gateway" && m.Route != "direct") {
			return bad("model", *m)
		}
	}
	if p := e.Policy; p != nil {
		n++
		if (p.Operation != "add" && p.Operation != "remove" && p.Operation != "apply") || (p.Host != "" && !hostRe.MatchString(p.Host)) ||
			(p.BeforeDigest != "" && !digestRe.MatchString(p.BeforeDigest)) || (p.AfterDigest != "" && !digestRe.MatchString(p.AfterDigest)) {
			return bad("policy", *p)
		}
	}
	if l := e.Lifecycle; l != nil {
		n++
		switch l.Action {
		case "start", "stop", "suspend", "resume", "delete":
		default:
			return bad("lifecycle.action", l.Action)
		}
	}
	if n > 1 {
		return bad("payload", "more than one payload")
	}
	return nil
}

func (e Event) strings() []string {
	out := []string{e.Workload.Name, e.Workload.Namespace, e.Reason}
	if g := e.Egress; g != nil {
		out = append(out, g.Host, g.Protocol, g.Rule)
	}
	if c := e.Credential; c != nil {
		out = append(out, c.Binding, c.SecretKey, c.Host, c.Expose)
	}
	if m := e.Model; m != nil {
		out = append(out, m.Provider, m.Model)
	}
	if p := e.Policy; p != nil {
		out = append(out, p.Host)
	}
	return out
}

// secretPrefixes are well-known credential prefixes. Grammar checks already
// reject most secret shapes; this catches tokens that look like identifiers.
var secretPrefixes = []string{"sk-", "sk_", "ghp_", "gho_", "ghs_", "github_pat_", "xox", "akia", "asia", "eyj", "glpat-", "ya29.", "aiza", "bearer"}

func looksSecret(v string) bool {
	l := strings.ToLower(v)
	for _, p := range secretPrefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// Sink receives validated events.
type Sink interface {
	Emit(Event) error
}

// Emit stamps schema and time (when unset), validates, and forwards to sink.
// A nil sink drops the event. Invalid events are never forwarded.
func Emit(sink Sink, e Event) error {
	if e.Schema == "" {
		e.Schema = SchemaVersion
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if err := e.Validate(); err != nil {
		return err
	}
	if sink == nil {
		return nil
	}
	return sink.Emit(e)
}

// Memory is an in-memory Sink for tests and the CLI.
type Memory struct {
	mu     sync.Mutex
	events []Event
}

// Emit implements Sink.
func (m *Memory) Emit(e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

// Events returns a copy of recorded events.
func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

// JSONFields returns the sorted top-level JSON keys of the schema, used to
// pin the stable shape in tests.
func JSONFields() []string {
	b, _ := json.Marshal(Event{Egress: &Egress{}, Credential: &Credential{}, Model: &Model{}, Policy: &Policy{}, Lifecycle: &Lifecycle{}, Target: "x", Reason: "x"})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizeHost is used by producers that pass user hosts.
func normalizeHost(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }

// EgressDecision builds an egress decision event.
func EgressDecision(w Workload, target, host string, port int32, protocol string, allowed bool, reason, rule string) Event {
	o := OutcomeDeny
	if allowed {
		o = OutcomeAllow
	}
	return Event{Kind: KindEgressDecision, Outcome: o, Workload: w, Target: target, Reason: reason,
		Egress: &Egress{Host: normalizeHost(host), Port: port, Protocol: strings.ToLower(protocol), Rule: normalizeHost(rule)}}
}
