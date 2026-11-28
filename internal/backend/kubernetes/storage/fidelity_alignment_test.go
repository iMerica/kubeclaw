package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
)

// substrateResolve mirrors substrate/backend.go normalizeAndValidateConfig after
// ADR-016.1: empty/UNSPECIFIED always resolve to MEMORY. The test also checks
// observable substrate behavior (New rejection, SupportsSnapshots) so drift is caught.
func substrateResolve(f substrate.SnapshotFidelity, _ *bool) substrate.SnapshotFidelity {
	if f == "" || f == substrate.SnapshotFidelityUnspecified {
		return substrate.SnapshotFidelityMemory
	}
	return f
}

func TestSnapshotFidelityAlignsWithSubstrate(t *testing.T) {
	fids := []substrate.SnapshotFidelity{"", substrate.SnapshotFidelityUnspecified,
		substrate.SnapshotFidelityNone, substrate.SnapshotFidelityVolumes,
		substrate.SnapshotFidelityRootFS, substrate.SnapshotFidelityMemory}
	goldens := map[string]*bool{"nil": nil, "true": boolPtr(true), "false": boolPtr(false)}
	for _, f := range fids {
		for gn, g := range goldens {
			name := string(f) + "/golden=" + gn
			t.Run(name, func(t *testing.T) {
				want := substrateResolve(f, g)
				if got := ResolveConfigSnapshotFidelity(f, g); got != want {
					t.Fatalf("ResolveConfigSnapshotFidelity=%q want %q", got, want)
				}
				pol, perr := resolveSnapshotPolicy(Config{PreferredSnapshotFidelity: f, GoldenSnapshots: g})
				sb, serr := substrate.New(substrate.Config{PreferredSnapshotFidelity: f, GoldenSnapshots: g})
				// Both must accept/reject the same combos: NONE is refused by both (ADR-016.1).
				if (perr != nil) != (serr != nil) {
					t.Fatalf("accept/reject drift: storage=%v substrate=%v", perr, serr)
				}
				if perr != nil {
					if want != substrate.SnapshotFidelityNone || !errors.Is(perr, backend.ErrCapabilityUnsupported) {
						t.Fatalf("unexpected storage rejection: %v", perr)
					}
					return
				}
				if pol.PreferredFidelity != want {
					t.Fatalf("storage policy fidelity=%q want %q", pol.PreferredFidelity, want)
				}
				if serr != nil {
					t.Fatalf("substrate.New: %v", serr)
				}
				caps, err := sb.Capabilities(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if caps.Storage.SupportsSnapshots != pol.Enabled() {
					t.Fatalf("snapshots enabled drift: substrate=%v storage=%v", caps.Storage.SupportsSnapshots, pol.Enabled())
				}
			})
		}
	}
	// Fail-closed: hand-built policy without GoldenSnapshots context stays MEMORY.
	if EffectiveSnapshotFidelity("") != substrate.SnapshotFidelityMemory {
		t.Fatal("EffectiveSnapshotFidelity must stay fail-closed to MEMORY")
	}
}
