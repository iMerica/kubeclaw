package dev

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGatewayLogScrubsAndContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.log")
	w, err := openGatewayLog(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	token := "kc-gw-" + strings.Repeat("e", 64)
	input := token + "\n-----BEGIN PRIVATE KEY-----\nprivate-content\n-----END PRIVATE KEY-----\n" + strings.Repeat("x", 2<<20) + "\nlast\n"
	if _, err = io.WriteString(w, input); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, token) || strings.Contains(s, "private-content") || !strings.HasSuffix(s, "last\n") || !strings.Contains(s, MsgOversizeLogLine) {
		t.Fatalf("unsafe or incomplete log, bytes=%d", len(b))
	}
}
