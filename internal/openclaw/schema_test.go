package openclaw

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/intent"
)

// No JSON Schema library is in go.mod, so this is a focused structural validator over the
// keywords the pinned schema uses on the key paths KubeClaw renders: type, const, enum, pattern,
// minLength, minimum/maximum/exclusiveMinimum, properties, required, additionalProperties,
// propertyNames, items, anyOf and oneOf. Any $ref on a rendered path fails the check.

const pinnedSchemaPath = "testdata/openclaw-2026.6.10.schema.json"

const pinnedOpenClawImage = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"

func loadPinnedSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(pinnedSchemaPath)
	if err != nil {
		t.Fatalf("read pinned schema: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("parse pinned schema: %v", err)
	}
	return s
}

func schemaCheck(s map[string]any, v any, path string) error {
	if _, ok := s["$ref"]; ok {
		return fmt.Errorf("%s: $ref not supported by structural check", path)
	}
	if alts, ok := s["anyOf"].([]any); ok {
		if !anyAlt(alts, v, path) {
			return fmt.Errorf("%s: matches no anyOf alternative", path)
		}
	}
	if alts, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, a := range alts {
			if schemaCheck(a.(map[string]any), v, path) == nil {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("%s: matches %d oneOf alternatives", path, n)
		}
	}
	if c, ok := s["const"]; ok && fmt.Sprint(c) != fmt.Sprint(v) {
		return fmt.Errorf("%s: want const %v", path, c)
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if fmt.Sprint(x) == fmt.Sprint(v) {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s: not in enum", path)
		}
	}
	typ, _ := s["type"].(string)
	switch typ {
	case "":
	case "string":
		str, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: want string", path)
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(str) {
			return fmt.Errorf("%s: pattern %s", path, p)
		}
		if ml, ok := s["minLength"].(float64); ok && float64(len(str)) < ml {
			return fmt.Errorf("%s: minLength", path)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: want boolean", path)
		}
	case "integer", "number":
		n, ok := v.(float64)
		if !ok || (typ == "integer" && n != math.Trunc(n)) {
			return fmt.Errorf("%s: want %s", path, typ)
		}
		if m, ok := s["minimum"].(float64); ok && n < m {
			return fmt.Errorf("%s: minimum", path)
		}
		if m, ok := s["maximum"].(float64); ok && n > m {
			return fmt.Errorf("%s: maximum", path)
		}
		if m, ok := s["exclusiveMinimum"].(float64); ok && n <= m {
			return fmt.Errorf("%s: exclusiveMinimum", path)
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: want array", path)
		}
		if it, ok := s["items"].(map[string]any); ok {
			for i, x := range arr {
				if err := schemaCheck(it, x, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case "object":
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: want object", path)
		}
		props, _ := s["properties"].(map[string]any)
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, ok := obj[r.(string)]; !ok {
					return fmt.Errorf("%s: missing required %v", path, r)
				}
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cp := path + "." + k
			if pn, ok := s["propertyNames"].(map[string]any); ok {
				if err := schemaCheck(pn, k, cp+"(name)"); err != nil {
					return err
				}
			}
			if ps, ok := props[k].(map[string]any); ok {
				if err := schemaCheck(ps, obj[k], cp); err != nil {
					return err
				}
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				if !ap {
					return fmt.Errorf("%s: unknown key (additionalProperties false)", cp)
				}
			case map[string]any:
				if err := schemaCheck(ap, obj[k], cp); err != nil {
					return err
				}
			}
		}
	default:
		return fmt.Errorf("%s: unsupported type %q", path, typ)
	}
	return nil
}

func anyAlt(alts []any, v any, path string) bool {
	for _, a := range alts {
		if schemaCheck(a.(map[string]any), v, path) == nil {
			return true
		}
	}
	return false
}

const testCDPURL = "http://host.docker.internal:39443/s/kc-ph-AbCdEf0123456789/"

// renderVariants covers every key path the renderer emits.
func renderVariants(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	add := func(name string, in *intent.OpenClawIntent, opts RenderOptions) {
		r, err := Render(in, opts)
		if err != nil {
			t.Fatalf("%s: Render: %v", name, err)
		}
		out[name] = r.JSON
	}
	full := RenderOptions{
		ModelGatewayEndpoint: "http://host.docker.internal:18080",
		BrowserCDPURL:        testCDPURL,
		AllowedOrigins:       []string{"http://127.0.0.1:18789"},
	}
	add("gateway_full", baseIntent(), full)

	noTools := baseIntent()
	noTools.Tools = intent.ToolsIntent{}
	noTools.Model.AllowedModels = nil
	add("no_tools_no_allowlist", noTools, full)

	direct := baseIntent()
	direct.Model.Gateway.Required = false
	direct.Model.BaseURL = "https://api.anthropic.com"
	add("direct_baseurl", direct, RenderOptions{})

	bare := baseIntent()
	bare.Model = intent.ModelIntent{}
	bare.Scale.MaxSessions = 0
	add("no_model", bare, RenderOptions{})
	return out
}

// TestRenderedConfigMatchesPinnedSchema validates every rendered variant against the captured
// OpenClaw 2026.6.10 schema (W3-P07 B3).
func TestRenderedConfigMatchesPinnedSchema(t *testing.T) {
	schema := loadPinnedSchema(t)
	for name, raw := range renderVariants(t) {
		t.Run(name, func(t *testing.T) {
			var doc any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if err := schemaCheck(schema, doc, "$"); err != nil {
				t.Fatalf("rendered config violates pinned schema: %v\n%s", err, raw)
			}
		})
	}
}

// TestPinnedSchemaRejectsLegacyRender proves the structural check is not vacuous: the pre-B3
// shapes that OpenClaw rejected live are rejected here too.
func TestPinnedSchemaRejectsLegacyRender(t *testing.T) {
	schema := loadPinnedSchema(t)
	cases := map[string]string{
		"device_auth_mode":   `{"gateway":{"auth":{"mode":"device-ed25519"}}}`,
		"requireDeviceIdent": `{"gateway":{"auth":{"mode":"token","requireDeviceIdentity":true}}}`,
		"tokenEnvVar":        `{"gateway":{"auth":{"mode":"token","tokenEnvVar":"OPENCLAW_GATEWAY_TOKEN"}}}`,
		"gateway_protocol":   `{"gateway":{"protocol":4}}`,
		"gateway_host":       `{"gateway":{"host":"0.0.0.0"}}`,
		"secretref_extra":    `{"gateway":{"auth":{"token":{"source":"env","provider":"kubeclaw","id":"OPENCLAW_GATEWAY_TOKEN","x":1}}}}`,
		"models_provider":    `{"models":{"provider":"anthropic"}}`,
		"agents_name":        `{"agents":{"name":"x"}}`,
		"tools_shell":        `{"tools":{"shell":true}}`,
		"browser_broker":     `{"browser":{"brokerEndpoint":"http://x"}}`,
		"browser_brokerAuth": `{"browser":{"brokerAuth":{}}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatal(err)
			}
			if err := schemaCheck(schema, doc, "$"); err == nil {
				t.Fatalf("schema check accepted legacy shape %s", raw)
			}
		})
	}
}

// TestLiveOpenClawConfigValidate runs `openclaw config validate` from the pinned image on every
// rendered variant. Gated by KUBECLAW_LIVE_DOCKER=1.
func TestLiveOpenClawConfigValidate(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_DOCKER") != "1" {
		t.Skip("set KUBECLAW_LIVE_DOCKER=1 to run against the pinned OpenClaw image")
	}
	variants := renderVariants(t)
	// Negative control: the pre-B3 shape must be reported invalid, so a PASS is not vacuous.
	variants["negative_legacy_shape"] = []byte(`{"gateway":{"auth":{"mode":"device-ed25519"}},"tools":{"shell":true}}`)
	for name, raw := range variants {
		wantValid := name != "negative_legacy_shape"
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "openclaw.json")
			if err := os.WriteFile(cfg, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("docker", "run", "--rm", "--network", "none",
				"-v", dir+":/cfg:ro",
				"-e", "OPENCLAW_CONFIG_PATH=/cfg/openclaw.json",
				"-e", "OPENCLAW_GATEWAY_TOKEN=live-validate-dummy",
				"-e", "KUBECLAW_MODEL_GATEWAY_TOKEN=live-validate-dummy",
				"--entrypoint", "node", pinnedOpenClawImage, "/app/dist/index.js", "config", "validate", "--json")
			out, err := cmd.CombinedOutput()
			valid := err == nil && strings.Contains(strings.ReplaceAll(string(out), " ", ""), `"valid":true`)
			if valid != wantValid {
				t.Fatalf("openclaw config validate: valid=%v want %v (%v):\n%s\nconfig:\n%s", valid, wantValid, err, out, raw)
			}
		})
	}
}
