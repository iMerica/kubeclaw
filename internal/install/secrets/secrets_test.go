package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestBootstrapSourcesLogsAndRefOnlyPersistence(t *testing.T) {
	const (
		envSecret   = "sk-ant-canary-env-987654321"
		stdinSecret = "ghp_canary_stdin_123456789"
	)

	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pre-existing", Namespace: "kubeclaw-system"},
		Data:       map[string][]byte{"token": []byte("existing-canary-value")},
	})

	var logBuf bytes.Buffer
	b := NewBootstrapper(client, &logBuf)
	b.lookupEnv = func(k string) (string, bool) {
		if k == "TEST_ANTHROPIC_KEY" {
			return envSecret, true
		}
		return "", false
	}

	res, err := b.Bootstrap(context.Background(), []SecretInput{
		{
			RefName:    "anthropic",
			Namespace:  "kubeclaw-model-gateway",
			SecretName: "anthropic-api-key",
			Key:        "api-key",
			Source:     SourceEnv,
			EnvVar:     "TEST_ANTHROPIC_KEY",
		},
		{
			RefName:    "github",
			Namespace:  "kubeclaw-system",
			SecretName: "github-token",
			Key:        "token",
			Source:     SourceStdin,
			Reader:     strings.NewReader(stdinSecret + "\n"),
		},
		{
			RefName:    "gateway-auth",
			Namespace:  "kubeclaw-system",
			SecretName: "gateway-auth-token",
			Key:        "token",
			Source:     SourceGenerated,
		},
		{
			RefName:    "existing-ref",
			Namespace:  "kubeclaw-system",
			SecretName: "pre-existing",
			Key:        "token",
			Source:     SourceExisting,
		},
	})
	if err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}
	if len(res.Refs) != 4 {
		t.Fatalf("expected 4 refs, got %d", len(res.Refs))
	}

	// Verify Secrets were written to Kubernetes with expected values.
	secAnt, err := client.CoreV1().Secrets("kubeclaw-model-gateway").Get(context.Background(), "anthropic-api-key", metav1.GetOptions{})
	if err != nil || string(secAnt.Data["api-key"]) != envSecret {
		t.Fatalf("unexpected anthropic secret: err=%v", err)
	}
	secGH, err := client.CoreV1().Secrets("kubeclaw-system").Get(context.Background(), "github-token", metav1.GetOptions{})
	if err != nil || string(secGH.Data["token"]) != stdinSecret {
		t.Fatalf("unexpected github secret: err=%v", err)
	}
	secGen, err := client.CoreV1().Secrets("kubeclaw-system").Get(context.Background(), "gateway-auth-token", metav1.GetOptions{})
	if err != nil || len(secGen.Data["token"]) != 64 {
		t.Fatalf("expected 64-hex generated token, err=%v len=%d", err, len(secGen.Data["token"]))
	}
	generatedVal := string(secGen.Data["token"])

	// Acceptance: logs must never contain any secret value.
	logs := logBuf.String()
	for _, secret := range []string{envSecret, stdinSecret, generatedVal, "existing-canary-value"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log output leaked secret material")
		}
	}

	// Acceptance: persisted config result contains only references, never values.
	persisted, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal BootstrapResult: %v", err)
	}
	for _, secret := range []string{envSecret, stdinSecret, generatedVal, "existing-canary-value"} {
		if strings.Contains(string(persisted), secret) {
			t.Fatalf("persisted BootstrapResult leaked secret material")
		}
	}
}

func TestRejectsChangemeAndInvalidInputs(t *testing.T) {
	client := fake.NewSimpleClientset()
	b := NewBootstrapper(client, nil)
	b.lookupEnv = func(k string) (string, bool) {
		switch k {
		case "BAD_CHANGEME":
			return "changeme", true
		case "BAD_SK":
			return "sk-changeme", true
		default:
			return "", false
		}
	}

	if _, err := b.Bootstrap(context.Background(), []SecretInput{{
		RefName: "gw", Namespace: "ns", SecretName: "s", Key: "k", Source: SourceEnv, EnvVar: "BAD_CHANGEME",
	}}); !errors.Is(err, ErrInsecureDefault) {
		t.Fatalf("expected ErrInsecureDefault for changeme, got %v", err)
	}

	if _, err := b.Bootstrap(context.Background(), []SecretInput{{
		RefName: "gw", Namespace: "ns", SecretName: "s", Key: "k", Source: SourceEnv, EnvVar: "BAD_SK",
	}}); !errors.Is(err, ErrInsecureDefault) {
		t.Fatalf("expected ErrInsecureDefault for sk-changeme, got %v", err)
	}

	if _, err := b.Bootstrap(context.Background(), []SecretInput{{
		RefName: "missing", Namespace: "ns", SecretName: "nope", Key: "k", Source: SourceExisting,
	}}); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
}

// TestProcessInspectionDoesNotRevealSecrets verifies that running secret
// bootstrap in a subprocess passes zero secret values in process argv.
func TestProcessInspectionDoesNotRevealSecrets(t *testing.T) {
	const canary = "sk-proc-inspect-canary-xyz987"
	if os.Getenv("KUBECLAW_SECRET_HELPER_MODE") == "1" {
		// Inspect own argv to prove secret never entered command-line args.
		for _, arg := range os.Args {
			if strings.Contains(arg, canary) {
				t.Fatalf("secret canary found in os.Args")
			}
		}
		client := fake.NewSimpleClientset()
		var logBuf bytes.Buffer
		b := NewBootstrapper(client, &logBuf)
		_, err := b.Bootstrap(context.Background(), []SecretInput{{
			RefName:    "anthropic",
			Namespace:  "kubeclaw-model-gateway",
			SecretName: "anthropic-api-key",
			Key:        "api-key",
			Source:     SourceStdin,
			Reader:     os.Stdin,
		}})
		if err != nil {
			t.Fatalf("helper bootstrap failed: %v", err)
		}
		if strings.Contains(logBuf.String(), canary) {
			t.Fatalf("secret canary leaked in helper logs")
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessInspectionDoesNotRevealSecrets$")
	cmd.Env = append(os.Environ(), "KUBECLAW_SECRET_HELPER_MODE=1")
	cmd.Stdin = strings.NewReader(canary + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, string(out))
	}
	if strings.Contains(string(out), canary) {
		t.Fatalf("secret canary leaked in subprocess output")
	}
	for _, arg := range cmd.Args {
		if strings.Contains(arg, canary) {
			t.Fatalf("secret canary present in subprocess argv")
		}
	}
}
