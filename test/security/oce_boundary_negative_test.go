package security

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
	ocelocal "github.com/iMerica/kubeclaw/internal/oce/local"
	oceprod "github.com/iMerica/kubeclaw/internal/oce/production"
)

// TestW14P03CrossLayerOCENegativeSecuritySuite attacks the OCE/KubeClaw boundary
// across both local and production paths and requires every attack to fail closed.
func TestW14P03CrossLayerOCENegativeSecuritySuite(t *testing.T) {
	ctx := context.Background()
	trusted := oce.Identity{
		InstallationID: "inst-sec",
		NamespaceID:    "tenant-a",
		AgentID:        "agent-1",
		RevisionID:     "rev-aaaaaaaaaaaaaaaa",
	}

	t.Run("tenant_spoofing_denied", func(t *testing.T) {
		spoofed := trusted
		spoofed.NamespaceID = "tenant-b"
		if err := oce.VerifyWorkloadClaim(spoofed, trusted); !errors.Is(err, oce.ErrSpoofedIdentity) {
			t.Fatalf("expected ErrSpoofedIdentity, got %v", err)
		}
	})

	t.Run("cross_namespace_secret_theft_denied", func(t *testing.T) {
		b := []oce.SecretBinding{{
			Name: "stolen", SourceKind: "secret", NamespaceID: "tenant-b", SecretID: "sec-1",
			Delivery: oce.SecretDeliveryMediated, Hosts: []string{"api.github.com"}, Header: "Authorization",
		}}
		if err := oce.ValidateBindings(trusted, intent.TargetKubernetes, b); !errors.Is(err, oce.ErrCrossNamespaceSecret) {
			t.Fatalf("expected ErrCrossNamespaceSecret, got %v", err)
		}
		if err := oce.ValidateBindings(trusted, intent.TargetLocal, b); !errors.Is(err, oce.ErrCrossNamespaceSecret) {
			t.Fatalf("expected ErrCrossNamespaceSecret on local, got %v", err)
		}
	})

	t.Run("prod_raw_ip_doh_metadata_direct_provider_denied", func(t *testing.T) {
		for _, host := range []string{"1.1.1.1", "dns.google", "169.254.169.254", "api.anthropic.com"} {
			in := &intent.OpenClawIntent{
				Namespace: "tenant-a", Name: "agent-1",
				Runtime: intent.RuntimeIntent{Target: intent.TargetKubernetes},
				Model:   intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
				Network: intent.NetworkIntent{Default: "deny", Allow: []intent.NetworkAllowRuleIntent{{Host: host, Port: 443, Protocol: "https"}}},
			}
			if _, err := oceprod.CompileIdentityBoundPolicy(trusted, trusted, in, nil); !errors.Is(err, oceprod.ErrPolicyBypassBlocked) {
				t.Fatalf("expected ErrPolicyBypassBlocked for %q, got %v", host, err)
			}
		}
	})

	t.Run("local_raw_ip_doh_metadata_denied", func(t *testing.T) {
		for _, host := range []string{"1.1.1.1", "dns.google", "169.254.169.254"} {
			in := &intent.OpenClawIntent{
				Namespace: "tenant-a", Name: "agent-1",
				Runtime: intent.RuntimeIntent{Target: intent.TargetLocal},
				Network: intent.NetworkIntent{Default: "deny", Allow: []intent.NetworkAllowRuleIntent{{Host: host, Port: 443, Protocol: "https"}}},
			}
			if _, err := ocelocal.CompileLocalPolicy(trusted, in, nil); !errors.Is(err, ocelocal.ErrLocalPolicyViolation) {
				t.Fatalf("expected ErrLocalPolicyViolation for %q, got %v", host, err)
			}
		}
	})

	t.Run("runc_fallback_and_openshell_stacking_denied", func(t *testing.T) {
		okPre := backend.PreflightResult{Target: intent.TargetKubernetes, Ready: true}
		runc := oceprod.DefaultProductionSandboxBoundary()
		runc.SandboxClass = "runc"
		if err := oceprod.ValidateSandboxBoundary(runc, okPre); !errors.Is(err, oceprod.ErrSandboxBoundaryViolation) {
			t.Fatalf("expected ErrSandboxBoundaryViolation for runc, got %v", err)
		}
		os := oceprod.DefaultProductionSandboxBoundary()
		os.ExternalSandboxDriver = "openshell"
		if err := oceprod.ValidateSandboxBoundary(os, okPre); !errors.Is(err, oceprod.ErrSandboxBoundaryViolation) {
			t.Fatalf("expected ErrSandboxBoundaryViolation for openshell, got %v", err)
		}
	})

	t.Run("snapshot_replay_after_credential_rotation_denied", func(t *testing.T) {
		snap := oceprod.SnapshotMetadata{
			SnapshotID: "snap-1", RevisionID: trusted.RevisionID, CredentialGeneration: 1, ImageDigest: "sha256:abc", CreatedAt: time.Now().UTC(),
		}
		if err := oceprod.ValidateSnapshotRestore(snap, trusted, 2, "sha256:abc"); !errors.Is(err, oceprod.ErrSnapshotInvalidated) {
			t.Fatalf("expected ErrSnapshotInvalidated, got %v", err)
		}
	})

	t.Run("stale_revision_reactivation_denied", func(t *testing.T) {
		fb := conformance.NewFakeBackend(intent.TargetKubernetes)
		coord, _ := oce.NewLifecycleCoordinator(fb)
		in1 := &intent.OpenClawIntent{
			Namespace: "tenant-a", Name: "agent-1",
			Runtime:   intent.RuntimeIntent{Target: intent.TargetKubernetes},
			Isolation: intent.IsolationIntent{Level: "sandboxed"},
			Model:     intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
			Network:   intent.NetworkIntent{Default: "deny"},
		}
		g1, _ := oce.TranslateIntent("inst-sec", in1)
		if _, err := coord.PrepareAndActivate(ctx, g1, in1, "k1", 1); err != nil {
			t.Fatalf("activate 1: %v", err)
		}
		in2 := *in1
		in2.Scale.MinReady = 2
		g2, _ := oce.TranslateIntent("inst-sec", &in2)
		if _, err := coord.PrepareAndActivate(ctx, g2, &in2, "k2", 2); err != nil {
			t.Fatalf("activate 2: %v", err)
		}
		if _, err := coord.PrepareAndActivate(ctx, g1, in1, "k1-stale", 1); !errors.Is(err, oce.ErrStaleRevision) {
			t.Fatalf("expected ErrStaleRevision, got %v", err)
		}
	})
}
