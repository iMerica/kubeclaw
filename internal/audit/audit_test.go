package audit

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var w = Workload{Namespace: "team-a", Name: "agent-1"}

func TestStableSchemaFields(t *testing.T) {
	want := []string{"credential", "egress", "kind", "lifecycle", "model", "outcome", "policy", "reason", "schema", "target", "time", "workload"}
	if got := JSONFields(); !reflect.DeepEqual(got, want) {
		t.Fatalf("schema drift: %v", got)
	}
	if SchemaVersion != "kubeclaw.ai/audit/v1" {
		t.Fatal("schema version changed")
	}
}

func TestGoldenEncoding(t *testing.T) {
	e := EgressDecision(w, "local", "API.GitHub.com.", 443, "HTTPS", false, "default-deny", "")
	e.Schema, e.Time = SchemaVersion, time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	const golden = `{"schema":"kubeclaw.ai/audit/v1","time":"2026-11-28T00:00:00Z","kind":"egress.decision","outcome":"deny","workload":{"namespace":"team-a","name":"agent-1"},"target":"local","reason":"default-deny","egress":{"host":"api.github.com","port":443,"protocol":"https"}}`
	if string(b) != golden {
		t.Fatalf("got %s", b)
	}
}

func TestEmitStampsAndValidates(t *testing.T) {
	var m Memory
	if err := Emit(&m, Event{Kind: KindLifecycle, Outcome: OutcomeApplied, Workload: w, Lifecycle: &Lifecycle{Action: "start"}}); err != nil {
		t.Fatal(err)
	}
	ev := m.Events()
	if len(ev) != 1 || ev[0].Schema != SchemaVersion || ev[0].Time.IsZero() {
		t.Fatalf("got %+v", ev)
	}
	if err := Emit(nil, Event{Kind: KindLifecycle, Outcome: OutcomeApplied, Workload: w, Lifecycle: &Lifecycle{Action: "start"}}); err != nil {
		t.Fatal(err)
	}
}

// Secret-shaped values cannot enter any string field.
func TestRedactedByConstruction(t *testing.T) {
	secrets := []string{"sk-proj-abc", "ghp_abcdef", "AKIAABCDEFGH", "eyJhbGciOi", "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "Bearer abc.def", "ghp_x y", "dG9rZW4=", "https://u:p@h/x", "a\nb", ""}
	base := func() Event {
		return Event{Schema: SchemaVersion, Time: time.Now(), Kind: KindCredentialDecision, Outcome: OutcomeAllow, Workload: w,
			Credential: &Credential{Binding: "openai", SecretKey: "api-key", Host: "api.openai.com", Expose: "mediated"}}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	set := map[string]func(*Event, string){
		"reason":     func(e *Event, s string) { e.Reason = s },
		"binding":    func(e *Event, s string) { e.Credential.Binding = s },
		"secretKey":  func(e *Event, s string) { e.Credential.SecretKey = s },
		"host":       func(e *Event, s string) { e.Credential.Host = s },
		"expose":     func(e *Event, s string) { e.Credential.Expose = s },
		"workload":   func(e *Event, s string) { e.Workload.Name = s },
		"namespace":  func(e *Event, s string) { e.Workload.Namespace = s },
		"target":     func(e *Event, s string) { e.Target = s },
		"modelName":  func(e *Event, s string) { e.Credential = nil; e.Model = &Model{Provider: "openai", Model: s, Route: "gateway"} },
		"policyHost": func(e *Event, s string) { e.Credential = nil; e.Policy = &Policy{Operation: "add", Host: s} },
		"digest":     func(e *Event, s string) { e.Credential = nil; e.Policy = &Policy{Operation: "apply", AfterDigest: s} },
	}
	for field, f := range set {
		for _, s := range secrets {
			if s == "" && (field == "reason" || field == "secretKey" || field == "host" || field == "expose" || field == "namespace" || field == "target" || field == "modelName" || field == "policyHost" || field == "digest") {
				continue // empty optional fields are allowed
			}
			e := base()
			f(&e, s)
			if err := e.Validate(); !errors.Is(err, ErrInvalidEvent) {
				t.Errorf("%s accepted secret-shaped %q", field, s)
			}
		}
	}
	var m Memory
	e := base()
	e.Reason = secrets[0]
	if err := Emit(&m, e); err == nil || len(m.Events()) != 0 {
		t.Fatal("invalid event forwarded")
	}
}

func TestNoValueField(t *testing.T) {
	b, _ := json.Marshal(Credential{})
	for _, k := range []string{"value", "secret\"", "token", "password"} {
		if strings.Contains(strings.ToLower(string(b)), k) {
			t.Fatalf("credential payload has %q field: %s", k, b)
		}
	}
}

func TestSinglePayloadAndClosedEnums(t *testing.T) {
	e := EgressDecision(w, "local", "a.b", 443, "https", true, "allow-rule", "a.b")
	e.Schema, e.Time = SchemaVersion, time.Now()
	e.Lifecycle = &Lifecycle{Action: "start"}
	if e.Validate() == nil {
		t.Fatal("two payloads accepted")
	}
	for _, bad := range []Event{
		{Schema: SchemaVersion, Time: time.Now(), Kind: "x", Outcome: OutcomeAllow, Workload: w},
		{Schema: SchemaVersion, Time: time.Now(), Kind: KindLifecycle, Outcome: "x", Workload: w},
		{Schema: "v0", Time: time.Now(), Kind: KindLifecycle, Outcome: OutcomeApplied, Workload: w},
		{Schema: SchemaVersion, Kind: KindLifecycle, Outcome: OutcomeApplied, Workload: w},
		{Schema: SchemaVersion, Time: time.Now(), Kind: KindLifecycle, Outcome: OutcomeApplied, Workload: w, Lifecycle: &Lifecycle{Action: "rm -rf"}},
		{Schema: SchemaVersion, Time: time.Now(), Kind: KindModelRouting, Outcome: OutcomeAllow, Workload: w, Model: &Model{Provider: "openai", Route: "sideways"}},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
