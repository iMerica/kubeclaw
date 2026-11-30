package production

import (
	"errors"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/oce"
)

func TestSnapshotInvalidationAndRevisionConvergence(t *testing.T) {
	id1 := oce.Identity{
		InstallationID: "inst-1",
		NamespaceID:    "tenant-a",
		AgentID:        "agent-1",
		RevisionID:     "rev-1111111111111111",
	}
	id2 := id1
	id2.RevisionID = "rev-2222222222222222"

	const img1 = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"
	const img2 = "ghcr.io/openclaw/openclaw:2026.7.0@sha256:0000000000000000000000000000000000000000000000000000000000000001"

	snap := SnapshotMetadata{
		SnapshotID:           "snap-1",
		RevisionID:           id1.RevisionID,
		CredentialGeneration: 1,
		ImageDigest:          img1,
		CreatedAt:            time.Now().UTC(),
	}

	// Matching revision, credential generation, and image digest can restore.
	if err := ValidateSnapshotRestore(snap, id1, 1, img1); err != nil {
		t.Fatalf("expected valid snapshot restore, got %v", err)
	}

	// Stale revision cannot restore.
	if err := ValidateSnapshotRestore(snap, id2, 1, img1); !errors.Is(err, ErrSnapshotInvalidated) {
		t.Fatalf("expected ErrSnapshotInvalidated for stale revision, got %v", err)
	}

	// Rotated/revoked credentials invalidate old snapshot.
	if err := ValidateSnapshotRestore(snap, id1, 2, img1); !errors.Is(err, ErrSnapshotInvalidated) {
		t.Fatalf("expected ErrSnapshotInvalidated for rotated credentials, got %v", err)
	}

	// Image upgrade invalidates old snapshot.
	if err := ValidateSnapshotRestore(snap, id1, 1, img2); !errors.Is(err, ErrSnapshotInvalidated) {
		t.Fatalf("expected ErrSnapshotInvalidated for upgraded image, got %v", err)
	}

	// Rollout over suspended revision invalidates old snapshot and preserves Tier 1/2 canonical volumes.
	plan, err := PlanRevisionRollout(id1, id2, true)
	if err != nil {
		t.Fatalf("PlanRevisionRollout: %v", err)
	}
	if !plan.InvalidateOldSnap || !plan.PreserveDurableTiers || len(plan.CanonicalVolumes) != 2 {
		t.Fatalf("unexpected rollout plan: %+v", plan)
	}
}
