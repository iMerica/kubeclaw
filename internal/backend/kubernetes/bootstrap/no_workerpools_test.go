package bootstrap

import "testing"

func TestGVisorPreflightNoWorkerPools(t *testing.T) {
	base := SubstrateControlPlaneStatus{GVisorSandboxConfigPresent: true, GVisorSandboxConfigName: GVisorSandboxConfigName}
	none := base
	none.NoWorkerPools = true
	if c := evaluateGVisorSandboxConfig(none); !c.Passed {
		t.Fatalf("fresh cluster with no WorkerPools must pass preflight: %+v", c)
	}
	if c := evaluateGVisorSandboxConfig(base); c.Passed {
		t.Fatal("existing WorkerPools with gvisor unresolved must fail closed")
	}
	missing := none
	missing.GVisorSandboxConfigPresent = false
	if c := evaluateGVisorSandboxConfig(missing); c.Passed {
		t.Fatal("missing SandboxConfig must fail closed even with no WorkerPools")
	}
}
