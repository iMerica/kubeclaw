package local

import (
	"context"
	"testing"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestStartDevSessionLayeredDiagnostics(t *testing.T) {
	ctx := context.Background()
	fb := conformance.NewFakeBackend(intent.TargetLocal)
	top := DefaultTopology("")

	desired := &intent.OpenClawIntent{
		Namespace:   "dev",
		Name:        "personal",
		Runtime:     intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:   intent.IsolationIntent{Level: "sandboxed"},
		Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
		Network:     intent.NetworkIntent{Default: "deny"},
		Persistence: intent.PersistenceIntent{Enabled: true},
	}

	st, err := StartDevSession(ctx, top, fb, desired, nil, 1)
	if err != nil || !st.Ready || !st.ControlPlaneOK || st.FailingLayer != "" {
		t.Fatalf("expected ready dev session, got st=%+v err=%v", st, err)
	}

	// Policy failure names "policy" layer.
	badPolicy := *desired
	badPolicy.Network.Default = "allow"
	stBad, err := StartDevSession(ctx, top, fb, &badPolicy, nil, 2)
	if err == nil || stBad.FailingLayer != "policy" || stBad.Remediation == "" {
		t.Fatalf("expected policy layer failure, got st=%+v err=%v", stBad, err)
	}

	// Control-plane topology failure names "oce-control-plane" layer.
	badTop := top
	badTop.AllowVanillaFallback = true
	stTop, err := StartDevSession(ctx, badTop, fb, desired, nil, 3)
	if err == nil || stTop.FailingLayer != "oce-control-plane" {
		t.Fatalf("expected oce-control-plane layer failure, got st=%+v err=%v", stTop, err)
	}
}
