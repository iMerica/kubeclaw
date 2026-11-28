package local

import (
	"context"
	"sync"

	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// RecordingRunner wraps the real argv-only runner and records every command (argv only; stdin
// is never recorded) so tests can assert ordering and that no secret appears in argv. It never
// rewrites output: the run-1 PolicyShim and SecretListShim workarounds are removed (B1, B2 and
// B6a are fixed in the owning backends).
type RecordingRunner struct {
	Inner dockerruntime.CommandRunner

	mu   sync.Mutex
	Cmds [][]string
}

func (r *RecordingRunner) Run(ctx context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	r.mu.Lock()
	r.Cmds = append(r.Cmds, append([]string{spec.Bin}, spec.Args...))
	r.mu.Unlock()
	return r.Inner.Run(ctx, spec)
}

// Commands returns a copy of the recorded argv lists.
func (r *RecordingRunner) Commands() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.Cmds))
	copy(out, r.Cmds)
	return out
}
