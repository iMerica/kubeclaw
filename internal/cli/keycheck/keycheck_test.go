package keycheck

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

type staticResolver map[string][]byte

func (s staticResolver) Resolve(_ context.Context, q dockercred.SecretQuery) ([]byte, error) {
	v, ok := s[q.SecretName+"/"+q.SecretKey]
	if !ok {
		return nil, http.ErrNoCookie
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func openaiIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Model: intent.ModelIntent{Provider: intent.ModelProviderOpenAI, Model: "gpt-4o-mini"},
		Credentials: []intent.CredentialIntent{{
			Name:       "openai",
			Env:        coreopenclaw.DefaultModelGatewayTokenEnvVar,
			SecretName: "openai",
			SecretKey:  "api-key",
		}},
	}
}

func TestCheckValidInvalidAndMissing(t *testing.T) {
	const fakeKey = "sk-test-super-secret-value"

	t.Run("missing", func(t *testing.T) {
		res := Check(context.Background(), openaiIntent(), Options{Resolver: staticResolver{}})
		if res.Status != StatusMissing {
			t.Fatalf("got %s, want missing", res.Status)
		}
		if !strings.Contains(res.Remediation, "OPENAI_API_KEY") {
			t.Fatalf("remediation missing env hint: %q", res.Remediation)
		}
	})

	t.Run("valid", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			code := http.StatusUnauthorized
			if r.URL.Path == "/v1/models" && r.Header.Get("Authorization") == "Bearer "+fakeKey {
				code = http.StatusOK
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})}

		res := Check(context.Background(), openaiIntent(), Options{
			Client:   client,
			Resolver: staticResolver{"openai/api-key": []byte(fakeKey)},
		})
		if res.Status != StatusValid {
			t.Fatalf("got %+v, want valid", res)
		}
	})

	t.Run("unauthorized_no_secret_leak", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})}

		res := Check(context.Background(), openaiIntent(), Options{
			Client:   client,
			Resolver: staticResolver{"openai/api-key": []byte(fakeKey)},
		})
		if res.Status != StatusInvalid {
			t.Fatalf("got %+v, want invalid", res)
		}
		if strings.Contains(res.Message, fakeKey) || strings.Contains(res.Remediation, fakeKey) {
			t.Fatalf("secret leaked in result: %+v", res)
		}
		if !strings.Contains(res.Message, "401") {
			t.Fatalf("expected 401 in message: %q", res.Message)
		}
	})
}
