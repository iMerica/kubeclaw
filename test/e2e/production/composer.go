// Package production is the W4-P10 production backend end-to-end gate. The composer lives in
// internal/backend/kubernetes/production (W6-P03); these aliases keep the gate unchanged.
package production

import prod "github.com/iMerica/kubeclaw/internal/backend/kubernetes/production"

type (
	ActorDirectory = prod.ActorDirectory
	StackConfig    = prod.StackConfig
	Stack          = prod.Stack
	UpResult       = prod.UpResult
)

var (
	NewActorDirectory = prod.NewActorDirectory
	NewStack          = prod.NewStack
)
