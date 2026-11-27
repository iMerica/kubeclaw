package telemetry_test

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
)

func forwardBundle(t *testing.T) *telemetry.CollectorManifestBundle {
	t.Helper()
	return mustBundle(t, telemetry.CollectorManifestOptions{Forward: telemetry.ForwardConfig{
		Enabled:      true,
		Endpoint:     "https://otlp.vendor.example.com:4317",
		BackendCIDRs: []string{"203.0.113.0/24"},
		Headers:      []telemetry.HeaderSecretRef{{HeaderName: "Authorization", SecretName: "otlp-forward", SecretKey: "token", Prefix: "Bearer "}},
	}})
}

func editConfig(t *testing.T, b *telemetry.CollectorManifestBundle, edit func(cfg map[string]any)) {
	t.Helper()
	var cfg map[string]any
	if err := sigsyaml.Unmarshal([]byte(b.ConfigMap.Data[telemetry.CollectorConfigFileName]), &cfg); err != nil {
		t.Fatalf("parse: %v", err)
	}
	edit(cfg)
	raw, err := sigsyaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	b.ConfigMap.Data[telemetry.CollectorConfigFileName] = string(raw)
}

func fwdExporter(cfg map[string]any) map[string]any {
	return cfg["exporters"].(map[string]any)["otlp/forward"].(map[string]any)
}

func addEnv(b *telemetry.CollectorManifestBundle, e corev1.EnvVar) {
	c := &b.Deployment.Spec.Template.Spec.Containers[0]
	c.Env = append(c.Env, e)
}

func secretEnv(name string) corev1.EnvVar {
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k"}}}
}

// TestRevision3ConfigSubstitutionAndTypeBypasses replays finding A payloads on a valid
// forwarding bundle; each must fail ValidateCollectorManifestBundle.
func TestRevision3ConfigSubstitutionAndTypeBypasses(t *testing.T) {
	if err := telemetry.ValidateCollectorManifestBundle(forwardBundle(t), telemetry.ValidationOptions{}); err != nil {
		t.Fatalf("baseline forward bundle rejected: %v", err)
	}
	// Control: a no-op parse/re-marshal round trip must still pass, so each failure
	// below is caused by its payload and not by editConfig.
	control := forwardBundle(t)
	editConfig(t, control, func(map[string]any) {})
	if err := telemetry.ValidateCollectorManifestBundle(control, telemetry.ValidationOptions{}); err != nil {
		t.Fatalf("round-trip control rejected: %v", err)
	}
	cases := map[string]func(b *telemetry.CollectorManifestBundle){
		"tls env substitution": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = "${env:TLSCFG}" })
			addEnv(b, corev1.EnvVar{Name: "TLSCFG", Value: "{insecure_skip_verify: true}"})
		},
		"tls env substitution secret-backed": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = "${env:TLSCFG}" })
			addEnv(b, secretEnv("TLSCFG"))
		},
		"tls.insecure env substitution": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = map[string]any{"insecure": "${env:INS}"} })
			addEnv(b, corev1.EnvVar{Name: "INS", Value: "true"})
		},
		"tls.insecure string true": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = map[string]any{"insecure": "true"} })
		},
		"extensions env smuggles pprof": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["extensions"] = "${env:EXT}"
				c["service"].(map[string]any)["extensions"] = "${env:SE}"
			})
			addEnv(b, corev1.EnvVar{Name: "EXT", Value: "{pprof: {endpoint: 0.0.0.0:1777}}"})
			addEnv(b, corev1.EnvVar{Name: "SE", Value: "[pprof]"})
		},
		"service.telemetry https provider": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["service"].(map[string]any)["telemetry"] = "${https://203.0.113.5/t.yaml}" })
		},
		"service.telemetry metrics reader": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["service"].(map[string]any)["telemetry"] = map[string]any{"metrics": map[string]any{
					"level": "detailed", "readers": []any{map[string]any{"pull": map[string]any{"exporter": map[string]any{"prometheus": map[string]any{"host": "0.0.0.0", "port": 8888}}}}},
				}}
			})
		},
		"service.telemetry traces exporter": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["service"].(map[string]any)["telemetry"] = map[string]any{"traces": map[string]any{"processors": []any{}}}
			})
		},
		"service.telemetry logs level substitution": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["service"].(map[string]any)["telemetry"] = map[string]any{"logs": map[string]any{"level": "${file:/etc/otel/lvl}"}}
			})
		},
		"extra ConfigMap key as file source": func(b *telemetry.CollectorManifestBundle) {
			b.ConfigMap.Data["extra.yaml"] = "pprof: {endpoint: 0.0.0.0:1777}"
		},
		"ConfigMap binaryData": func(b *telemetry.CollectorManifestBundle) {
			b.ConfigMap.BinaryData = map[string][]byte{"x": []byte("y")}
		},
		"file provider endpoint": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["endpoint"] = "${file:/etc/otel/extra.yaml}" })
		},
		"literal HTTPS_PROXY env": func(b *telemetry.CollectorManifestBundle) {
			addEnv(b, corev1.EnvVar{Name: "HTTPS_PROXY", Value: "http://203.0.113.9:3128"})
		},
		"unreferenced secret env": func(b *telemetry.CollectorManifestBundle) { addEnv(b, secretEnv("UNUSED_SECRET")) },
		"configMapKeyRef env": func(b *telemetry.CollectorManifestBundle) {
			addEnv(b, corev1.EnvVar{Name: "X", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "c"}, Key: "k"}}})
		},
		"unlisted processor resourcedetection": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["processors"].(map[string]any)["resourcedetection"] = map[string]any{"detectors": []any{"env"}}
			})
		},
		"processor nested map": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["processors"].(map[string]any)["batch"] = map[string]any{"metadata_keys": []any{"x"}}
			})
		},
		"connectors section": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["connectors"] = map[string]any{"forward": map[string]any{}} })
		},
		"exporters wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["exporters"] = "debug" })
		},
		"receivers wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["receivers"] = []any{"otlp"} })
		},
		"extensions wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["extensions"] = []any{"pprof"} })
		},
		"service.extensions str": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["service"].(map[string]any)["extensions"] = "pprof" })
		},
		"exporter cfg wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["exporters"].(map[string]any)["otlp/forward"] = "https://evil.example" })
		},
		"tls wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = []any{"insecure"} })
		},
		"headers wrong type": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["headers"] = "Authorization: x" })
		},
		"exporter proxy_url": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["proxy_url"] = "http://203.0.113.9:3128" })
		},
		"exporter auth extension": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["auth"] = map[string]any{"authenticator": "oauth2client"} })
		},
		"queue storage extension": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["sending_queue"] = map[string]any{"storage": "file_storage"} })
		},
		"tls cert_file": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { fwdExporter(c)["tls"] = map[string]any{"cert_file": "/etc/otel/extra.yaml"} })
		},
		"receiver grpc tls/auth": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				p := c["receivers"].(map[string]any)["otlp"].(map[string]any)["protocols"].(map[string]any)
				p["grpc"].(map[string]any)["auth"] = map[string]any{"authenticator": "x"}
			})
		},
		"pipeline unknown signal": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["service"].(map[string]any)["pipelines"].(map[string]any)["profiles"] = map[string]any{"receivers": []any{"otlp"}, "exporters": []any{"debug"}}
			})
		},
		"pipeline undeclared processor": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				c["service"].(map[string]any)["pipelines"].(map[string]any)["traces"].(map[string]any)["processors"] = []any{"resourcedetection"}
			})
		},
		"header value literal after prefix": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) {
				fwdExporter(c)["headers"] = map[string]any{"Authorization": "Bearer ${env:KUBECLAW_OTLP_HEADER_AUTHORIZATION}x"}
			})
		},
		"dollar in YAML comment": func(b *telemetry.CollectorManifestBundle) {
			b.ConfigMap.Data[telemetry.CollectorConfigFileName] += "\n# ${env:EXT}\n"
		},
		"dollar in key": func(b *telemetry.CollectorManifestBundle) {
			editConfig(t, b, func(c map[string]any) { c["processors"].(map[string]any)["${env:P}"] = map[string]any{} })
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := forwardBundle(t)
			mutate(b)
			if err := telemetry.ValidateCollectorManifestBundle(b, telemetry.ValidationOptions{}); err == nil {
				t.Fatal("audit accepted the payload")
			}
		})
	}
}

// TestRevision3AliasICANNTLDs replays finding B payloads.
func TestRevision3AliasICANNTLDs(t *testing.T) {
	for _, alias := range []string{
		"zip", "mov", "google", "bank", "link", "evil.zip", "x.click", "evil.amazon",
		"xn--p1ai", "evil.xn--p1ai", "evil.app", "otel.dev", "otel.local", "x.internal",
	} {
		t.Run(alias, func(t *testing.T) {
			if err := telemetry.ValidateClusterServiceAliases([]string{alias}); err == nil {
				t.Fatalf("alias %q accepted", alias)
			}
			if _, err := telemetry.New(telemetry.Options{ClusterServiceAliases: []string{alias}}); err == nil {
				t.Fatalf("New accepted alias %q", alias)
			}
		})
	}
	// The conformance aliases are not ICANN TLDs and stay valid.
	for _, alias := range []string{"otel", "otel-collector.observability"} {
		if err := telemetry.ValidateClusterServiceAliases([]string{alias}); err != nil {
			t.Fatalf("conformance alias %q rejected: %v", alias, err)
		}
	}
	// Without an alias, an ICANN-TLD short name is never cluster-local plaintext.
	tb, _ := telemetry.New(telemetry.Options{})
	for _, ep := range []string{"http://evil.zip:4318", "http://zip:4318", "http://x.click:4318", "http://evil.xn--p1ai:4318"} {
		if _, err := tb.ConfigureTelemetry(t.Context(), testIntent(), enabledCfg(ep), backend.ApplyOptions{}); err == nil {
			t.Fatalf("plaintext %q accepted", ep)
		}
	}
}
