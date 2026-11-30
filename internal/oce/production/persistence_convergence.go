package production

import (
	"errors"
	"fmt"
	"time"

	"github.com/iMerica/kubeclaw/internal/oce"
)

// ErrSnapshotInvalidated is returned when an activation snapshot cannot be
// restored because its revision, credential generation, or image digest is stale.
var ErrSnapshotInvalidated = errors.New("activation snapshot invalidated")

// SnapshotMetadata binds an Agent Substrate Tier 4 activation snapshot to the
// exact OCE revision, credential generation, and image digest that produced it.
type SnapshotMetadata struct {
	SnapshotID           string    `json:"snapshotId"`
	RevisionID           string    `json:"revisionId"`
	CredentialGeneration uint64    `json:"credentialGeneration"`
	ImageDigest          string    `json:"imageDigest"`
	CreatedAt            time.Time `json:"createdAt"`
}

// ValidateSnapshotRestore enforces that Tier 4 snapshots are activation
// optimizations only and can never resurrect revoked identity, rotated
// credentials, or incompatible images (ADR-011).
func ValidateSnapshotRestore(
	snap SnapshotMetadata,
	active oce.Identity,
	currentCredGen uint64,
	currentImageDigest string,
) error {
	if err := active.Validate(); err != nil {
		return err
	}
	if snap.RevisionID != active.RevisionID {
		return fmt.Errorf("%w: snapshot revision %q != active %q (cold-start against Tier 1/2 durable storage)", ErrSnapshotInvalidated, snap.RevisionID, active.RevisionID)
	}
	if snap.CredentialGeneration != currentCredGen {
		return fmt.Errorf("%w: snapshot credential generation %d != current %d (revoked/rotated credentials cannot be resurrected)", ErrSnapshotInvalidated, snap.CredentialGeneration, currentCredGen)
	}
	if snap.ImageDigest != currentImageDigest {
		return fmt.Errorf("%w: snapshot image %q != current %q (ADR-011)", ErrSnapshotInvalidated, snap.ImageDigest, currentImageDigest)
	}
	return nil
}

// RolloutPlan describes deterministic state convergence when rolling out a new
// OCE revision while an older revision is suspended or active.
type RolloutPlan struct {
	FromRevision         string
	ToRevision           string
	InvalidateOldSnap    bool
	PreserveDurableTiers bool
	CanonicalVolumes     []string
}

// PlanRevisionRollout produces a deterministic rollout/rollback state plan
// preserving ADR-011 canonical volume names across UpdateActor/replacement.
func PlanRevisionRollout(from, to oce.Identity, retainStorage bool) (RolloutPlan, error) {
	if err := from.Validate(); err != nil {
		return RolloutPlan{}, err
	}
	if err := to.Validate(); err != nil {
		return RolloutPlan{}, err
	}
	return RolloutPlan{
		FromRevision:         from.RevisionID,
		ToRevision:           to.RevisionID,
		InvalidateOldSnap:    from.RevisionID != to.RevisionID,
		PreserveDurableTiers: retainStorage,
		CanonicalVolumes:     []string{"workspace", "openclaw-state"},
	}, nil
}
