package local

import (
	"context"
	"fmt"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

// DevSessionStatus reports concise layered status for kubeclaw dev / status / doctor.
type DevSessionStatus struct {
	Ready          bool   `json:"ready"`
	ControlPlaneOK bool   `json:"controlPlaneOk"`
	RevisionID     string `json:"revisionId,omitempty"`
	SandboxName    string `json:"sandboxName,omitempty"`
	FailingLayer   string `json:"failingLayer,omitempty"` // "oce-control-plane" | "policy" | "docker-sandbox"
	Error          string `json:"error,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

// StartDevSession hides routine local OCE bootstrap behind one call while
// reporting exact failing layers for kubeclaw dev and doctor.
func StartDevSession(
	ctx context.Context,
	top Topology,
	b backend.Backend,
	desired *intent.OpenClawIntent,
	bindings []oce.SecretBinding,
	epoch uint64,
) (DevSessionStatus, error) {
	if err := top.Validate(); err != nil {
		return DevSessionStatus{
			FailingLayer: "oce-control-plane",
			Error:        err.Error(),
			Remediation:  "use DefaultTopology() with minimal-single-dev and kubeclaw-docker-sandbox",
		}, err
	}

	graph, err := oce.TranslateIntent("inst-local", desired)
	if err != nil {
		return DevSessionStatus{
			FailingLayer: "oce-control-plane",
			Error:        err.Error(),
			Remediation:  "fix invalid namespace or agent name in kubeclaw.yaml",
		}, err
	}

	if _, err := CompileLocalPolicy(graph.Revision.Identity, desired, bindings); err != nil {
		return DevSessionStatus{
			ControlPlaneOK: true,
			RevisionID:     graph.Revision.Identity.RevisionID,
			FailingLayer:   "policy",
			Error:          err.Error(),
			Remediation:    "ensure network.default is deny and remove forbidden hosts or raw secrets",
		}, err
	}

	drv, err := NewDockerSandboxComputeDriver(top, b)
	if err != nil {
		return DevSessionStatus{
			ControlPlaneOK: true,
			RevisionID:     graph.Revision.Identity.RevisionID,
			FailingLayer:   "docker-sandbox",
			Error:          err.Error(),
			Remediation:    "verify Docker Sandbox (sbx) is installed and healthy via kubeclaw doctor",
		}, err
	}

	rec, sbxName, err := drv.PrepareRevision(ctx, graph, desired, fmt.Sprintf("dev-%d", epoch), epoch)
	if err != nil {
		return DevSessionStatus{
			ControlPlaneOK: true,
			RevisionID:     graph.Revision.Identity.RevisionID,
			SandboxName:    sbxName,
			FailingLayer:   "docker-sandbox",
			Error:          err.Error(),
			Remediation:    "run kubeclaw doctor to inspect Docker Sandbox runtime and policy state",
		}, err
	}

	return DevSessionStatus{
		Ready:          rec.Phase == oce.RevisionPhaseActive,
		ControlPlaneOK: true,
		RevisionID:     rec.ActiveRevision,
		SandboxName:    sbxName,
	}, nil
}
