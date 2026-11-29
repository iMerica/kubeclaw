// Package logtext redacts recognized secrets before diagnostics are displayed or persisted.
package logtext

import (
	"regexp"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend/docker/openclaw"
	doctor "github.com/iMerica/kubeclaw/internal/doctor/docker"
)

var gatewayToken = regexp.MustCompile(`\bkc-gw-[0-9a-fA-F]{64}\b`)

func Redact(s string, secrets ...string) string {
	return doctor.Redact(openclaw.RedactSecrets(gatewayToken.ReplaceAllString(s, doctor.RedactedValue)), secrets...)
}

// Stream also handles private keys split across log records.
type Stream struct{ privateKey bool }

func (s *Stream) Line(line string, secrets ...string) string {
	if s.privateKey || (strings.Contains(line, "-----BEGIN ") && strings.Contains(line, "PRIVATE KEY-----")) {
		s.privateKey = !(strings.Contains(line, "-----END ") && strings.Contains(line, "PRIVATE KEY-----"))
		return doctor.RedactedValue
	}
	return Redact(line, secrets...)
}
