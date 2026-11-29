package deploy

import (
	"encoding/json"
	"os"
	"sync"

	"github.com/iMerica/kubeclaw/internal/audit"
)

// fileSink appends audit events as JSON lines. audit.Emit validates events (no secret
// material) before they reach the sink.
type fileSink struct {
	mu   sync.Mutex
	path string
}

func (s *fileSink) Emit(e audit.Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}
