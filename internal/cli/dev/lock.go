package dev

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// runLock is a per-workload advisory lock (flock). The kernel drops it when the holder exits,
// so a lock left by a crashed run is reclaimed automatically.
type runLock struct{ f *os.File }

func acquire(baseDir string, in *intent.OpenClawIntent) (*runLock, error) {
	name, err := dockerruntime.SandboxNameForRef(backend.WorkloadRefFromIntent(in))
	if err != nil {
		return nil, fail(ExitFailure, ErrInvalid(err), err)
	}
	path := filepath.Join(baseDir, name+".lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fail(ExitFailure, ErrLock(err), err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		b, _ := os.ReadFile(path)
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return nil, fail(ExitFailure, ErrAlreadyRunning(in.Name, pid), err)
		}
		return nil, fail(ExitFailure, ErrLock(err), err)
	}
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)
	}
	return &runLock{f: f}, nil
}

func (l *runLock) release() {
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
}
