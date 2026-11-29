package production

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/doctor/logtext"
)

func TestGatewayLogScopeAndResume(t *testing.T) {
	p := Placement{Atespace: "a", Actor: "one", WorkerPod: "worker"}
	line := func(space, actor, container, msg string) string {
		return "2026-11-28T10:11:12.123456Z " + `{"logging.googleapis.com/labels":{"ate.atespace":"` + space + `","ate.actor.name":"` + actor + `","ate.actor.container.name":"` + container + `"},"message":"` + msg + `"}` + "\n"
	}
	input := line("a", "one", "openclaw", "first") + line("a", "two", "openclaw", "neighbor") + line("a", "one", "_sandbox", "internal") + line("a", "one", "sidecar", "sidecar") + line("b", "one", "openclaw", "wrong") + line("a", "one", "openclaw", "sk-abcdefghijk")
	var cursor logCursor
	var scrub logtext.Stream
	var out bytes.Buffer
	for _, snapshot := range []string{input, input + line("a", "one", "openclaw", "next")} {
		if err := copyFiltered(strings.NewReader(snapshot), &out, p, &cursor, &scrub); err != nil {
			t.Fatal(err)
		}
	}
	if got := out.String(); !strings.HasPrefix(got, "first\n") || !strings.HasSuffix(got, "next\n") || strings.Count(got, "\n") != 3 || strings.Contains(got, "abcdefghijk") {
		t.Fatal(got)
	}
}
