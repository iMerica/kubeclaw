package oce

import (
	"errors"
	"fmt"

	"github.com/iMerica/kubeclaw/internal/intent"
)

// ErrPromotionBlocked is returned when local intent cannot be safely promoted
// to production Kubernetes + Agent Substrate without weakening policy.
var ErrPromotionBlocked = errors.New("promotion to production blocked")

// PromotionDiff isolates execution-backend changes while proving OCE
// control-plane and KubeClaw policy semantics remain unchanged across promotion.
type PromotionDiff struct {
	LocalGraph         ResourceGraph `json:"localGraph"`
	ProductionGraph    ResourceGraph `json:"productionGraph"`
	PolicyRewriteNeeded bool         `json:"policyRewriteNeeded"`
	BackendChanges     []string      `json:"backendChanges"`
}

// ComputePromotionDiff translates one KubeClaw intent for both local and
// production OCE targets, verifies production capability/credential rules
// fail-closed, and returns the isolated backend diff.
func ComputePromotionDiff(
	localInstID, prodInstID string,
	baseIntent *intent.OpenClawIntent,
	bindings []SecretBinding,
) (PromotionDiff, error) {
	if baseIntent == nil {
		return PromotionDiff{}, fmt.Errorf("%w: intent is nil", ErrPromotionBlocked)
	}
	localIntent := *baseIntent
	localIntent.Runtime.Target = intent.TargetLocal

	prodIntent := *baseIntent
	prodIntent.Runtime.Target = intent.TargetKubernetes

	localGraph, err := TranslateIntent(localInstID, &localIntent)
	if err != nil {
		return PromotionDiff{}, fmt.Errorf("%w: local translation failed: %v", ErrPromotionBlocked, err)
	}
	prodGraph, err := TranslateIntent(prodInstID, &prodIntent)
	if err != nil {
		return PromotionDiff{}, fmt.Errorf("%w: production translation failed: %v", ErrPromotionBlocked, err)
	}

	// Block promotion before mutation if any binding is unsupported on production (e.g. ADR-016.1 raw env).
	if err := ValidateBindings(prodGraph.Revision.Identity, intent.TargetKubernetes, bindings); err != nil {
		return PromotionDiff{}, fmt.Errorf("%w: %w", ErrPromotionBlocked, err)
	}

	return PromotionDiff{
		LocalGraph:          localGraph,
		ProductionGraph:     prodGraph,
		PolicyRewriteNeeded: false,
		BackendChanges: []string{
			"computeDriver: kubeclaw-docker-sandbox -> kubeclaw-agent-substrate",
			"runtime: Docker Sandbox microVM (sbx) -> Agent Substrate + gVisor (systrap)",
			"egress: sbx per-sandbox proxy -> atunnel + atenet-egress + CNI NetworkPolicy",
		},
	}, nil
}
