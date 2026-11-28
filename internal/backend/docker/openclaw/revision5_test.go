package openclaw

import (
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
)

const (
	testCDPCapability = "kc-ph-Cap0123456789abcdef"
	testCDPURL        = "http://host.docker.internal:51234/s/" + testCDPCapability + "/"
)

const testModelGW = "http://host.docker.internal:18080"

func testCDPURLFunc(backend.WorkloadRef) (string, error) { return testCDPURL, nil }

// Revision 5 B1, amended by ADR-015 / B3: the launcher renders the per-workload CDP URL it is
// given and fails closed when it cannot get one; there is no static default.
func TestRev5B1BrokerEndpointFailsClosed(t *testing.T) {
	in := testLocalIntent("ep")
	in.Tools.Browser = true

	got := ""
	l := New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir(), BrowserCDPURLFunc: func(ref backend.WorkloadRef) (string, error) {
		got = ref.Key()
		return testCDPURL, nil
	}})
	rendered, err := l.RenderConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Config.Browser.CDPURL != testCDPURL || got != backend.WorkloadRefFromIntent(in).Key() {
		t.Fatalf("cdpUrl mismatch (ref %q)", got)
	}

	// Browser disabled never consults the source.
	off := testLocalIntent("off")
	off.Tools.Browser = false
	l = New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir()})
	if r, err := l.RenderConfig(off); err != nil || strings.Contains(string(r.JSON), "cdpUrl") {
		t.Fatalf("browser-off render: %v", err)
	}
}

// ADR-015 / B3: every CDP URL that deviates from the exact contract fails closed, and neither the
// error nor the rendered status ever contains the capability.
func TestB3CDPURLContractNegative(t *testing.T) {
	in := testLocalIntent("cdp")
	in.Tools.Browser = true
	c := testCDPCapability
	cases := map[string]func(backend.WorkloadRef) (string, error){
		"nil source":           nil,
		"source error":         func(backend.WorkloadRef) (string, error) { return "", errors.New("leak " + testCDPURL) },
		"empty":                func(backend.WorkloadRef) (string, error) { return "", nil },
		"legacy bare endpoint": func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443", nil },
		"no trailing slash":    func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443/s/" + c, nil },
		"other host":           func(backend.WorkloadRef) (string, error) { return "http://evil.example:9443/s/" + c + "/", nil },
		"loopback host":        func(backend.WorkloadRef) (string, error) { return "http://127.0.0.1:9443/s/" + c + "/", nil },
		"localhost host":       func(backend.WorkloadRef) (string, error) { return "http://localhost:9443/s/" + c + "/", nil },
		"host case":            func(backend.WorkloadRef) (string, error) { return "http://HOST.docker.internal:9443/s/" + c + "/", nil },
		"host trailing dot": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal.:9443/s/" + c + "/", nil
		},
		"host suffix": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal.evil:9443/s/" + c + "/", nil
		},
		"raw cdp":   func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9222/s/" + c + "/", nil },
		"no port":   func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal/s/" + c + "/", nil },
		"port zero": func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:0/s/" + c + "/", nil },
		"port too big": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:65536/s/" + c + "/", nil
		},
		"leading zero": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:09443/s/" + c + "/", nil
		},
		"signed port": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:+9443/s/" + c + "/", nil
		},
		"userinfo": func(backend.WorkloadRef) (string, error) {
			return "http://u:p@host.docker.internal:9443/s/" + c + "/", nil
		},
		"https": func(backend.WorkloadRef) (string, error) {
			return "https://host.docker.internal:9443/s/" + c + "/", nil
		},
		"ws": func(backend.WorkloadRef) (string, error) { return "ws://host.docker.internal:9443/s/" + c + "/", nil },
		"query": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/" + c + "/?x=1", nil
		},
		"empty query": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/" + c + "/?", nil
		},
		"fragment": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/" + c + "/#x", nil
		},
		"extra path": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/" + c + "/json/new", nil
		},
		"other prefix": func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443/x/" + c + "/", nil },
		"double slash": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443//s/" + c + "/", nil
		},
		"traversal": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/../" + c + "/", nil
		},
		"encoded": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/kc-ph-%41bcdefgh/", nil
		},
		"non placeholder cap": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/secret-token-1234/", nil
		},
		"short cap": func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443/s/kc-ph-abc/", nil },
		"long cap": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/kc-ph-" + strings.Repeat("a", 65) + "/", nil
		},
		"cap bad char": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443/s/kc-ph-abc.def/", nil
		},
		"leading space":    func(backend.WorkloadRef) (string, error) { return " " + testCDPURL, nil },
		"trailing newline": func(backend.WorkloadRef) (string, error) { return testCDPURL + "\n", nil },
		"backslash": func(backend.WorkloadRef) (string, error) {
			return "http://host.docker.internal:9443\\s\\" + c + "\\", nil
		},
		"ipv6 literal":     func(backend.WorkloadRef) (string, error) { return "http://[::1]:9443/s/" + c + "/", nil },
		"legacy func only": nil,
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := Config{BaseDir: t.TempDir(), BrowserCDPURLFunc: fn}
			if name == "legacy func only" {
				cfg.BrowserBrokerEndpointFunc = func(backend.WorkloadRef) (string, error) { return "http://host.docker.internal:9443", nil }
			}
			l := New(cfg)
			_, err := l.RenderConfig(in)
			if err == nil {
				t.Fatal("rendered a non-contract CDP URL")
			}
			if strings.Contains(err.Error(), "kc-ph-") || strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("error leaked capability: %v", err)
			}
		})
	}
}

// ADR-015: the capability is exposed to doctor redaction, never to argv, and is redacted from text.
func TestB3CapabilitySecretHandling(t *testing.T) {
	ref := backend.WorkloadRefFromIntent(testLocalIntent("sec"))
	l := New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir(), BrowserCDPURLFunc: testCDPURLFunc})
	sec, err := l.DoctorSecrets(ref)
	if err != nil || len(sec) != 1 || sec[0] != testCDPCapability {
		t.Fatalf("DoctorSecrets = %v, %v", sec, err)
	}
	if s, err := New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir()}).DoctorSecrets(ref); err != nil || s != nil {
		t.Fatalf("no source: %v %v", s, err)
	}
	if _, err := New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir(), BrowserCDPURLFunc: func(backend.WorkloadRef) (string, error) {
		return "http://evil:1/s/kc-ph-zzzzzzzz/", nil
	}}).DoctorSecrets(ref); err == nil || strings.Contains(err.Error(), "kc-ph-") {
		t.Fatalf("invalid URL must fail without echo: %v", err)
	}

	if got := RedactSecrets("dial " + testCDPURL + " failed"); strings.Contains(got, testCDPCapability) {
		t.Fatalf("RedactSecrets kept capability: %q", got)
	}

	// The capability must never be passed as `-e` placeholder env (host-visible argv).
	l = New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir(), BrowserCDPURLFunc: testCDPURLFunc,
		GatewayPlaceholderEnvFunc: func(backend.WorkloadRef) (map[string]string, error) {
			return map[string]string{"KUBECLAW_BROWSER_BROKER_TOKEN": testCDPCapability}, nil
		}})
	if _, _, err := l.resolvePlaceholderEnv(ref); err == nil || strings.Contains(err.Error(), testCDPCapability) {
		t.Fatalf("capability in placeholder env not refused cleanly: %v", err)
	}
	l = New(Config{ModelGatewayEndpoint: testModelGW, BaseDir: t.TempDir(), BrowserCDPURLFunc: testCDPURLFunc,
		GatewayPlaceholderEnvFunc: func(backend.WorkloadRef) (map[string]string, error) {
			return map[string]string{"GITHUB_TOKEN": "kc-ph-other0000"}, nil
		}})
	if _, _, err := l.resolvePlaceholderEnv(ref); err != nil {
		t.Fatalf("unrelated placeholder refused: %v", err)
	}
}
