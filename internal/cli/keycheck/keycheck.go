// Package keycheck verifies configured model provider API keys against the
// provider's lightweight auth endpoint without ever logging or returning the key.
package keycheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

// Status describes the outcome of a provider API key check.
type Status string

const (
	StatusSkipped     Status = "skipped"
	StatusValid       Status = "valid"
	StatusMissing     Status = "missing"
	StatusInvalid     Status = "invalid"
	StatusRateLimited Status = "rate_limited"
	StatusUnreachable Status = "unreachable"
)

// Result is the sanitized outcome of checking a model provider API key.
// It never contains secret material.
type Result struct {
	Status      Status
	Provider    string
	Message     string
	Remediation string
}

// Options configures Check.
type Options struct {
	Client   *http.Client
	Resolver dockercred.SecretResolver
	Endpoint string
}

var defaultEndpoints = map[intent.ModelProvider]string{
	intent.ModelProviderOpenAI:    "https://api.openai.com/v1",
	intent.ModelProviderAnthropic: "https://api.anthropic.com/v1",
}

// Check validates the model provider API key configured in in.
// It skips silently when the provider is not OpenAI/Anthropic or has no matching
// credential reference.
func Check(ctx context.Context, in *intent.OpenClawIntent, opts Options) Result {
	if in == nil {
		return Result{Status: StatusSkipped}
	}
	provider := in.Model.Provider
	if provider != intent.ModelProviderOpenAI && provider != intent.ModelProviderAnthropic {
		return Result{Status: StatusSkipped}
	}

	cred, ok := findModelCredential(in, provider)
	if !ok {
		return Result{Status: StatusSkipped}
	}

	envHint := providerEnvHint(provider)
	resolver := opts.Resolver
	if resolver == nil {
		resolver = dockercred.EnvResolver{}
	}
	secret, err := resolver.Resolve(ctx, dockercred.SecretQuery{
		CredentialName: cred.Name,
		Provider:       cred.Provider,
		SecretName:     cred.SecretName,
		SecretKey:      cred.SecretKey,
	})
	if err != nil || len(secret) == 0 {
		return Result{
			Status:      StatusMissing,
			Provider:    string(provider),
			Message:     fmt.Sprintf("API key for %q is not set.", provider),
			Remediation: fmt.Sprintf("Export %s in your shell and rerun.", envHint),
		}
	}
	defer wipe(secret)

	endpoint := strings.TrimRight(strings.TrimSpace(opts.Endpoint), "/")
	if endpoint == "" {
		endpoint = defaultEndpoints[provider]
	}
	if endpoint == "" {
		return Result{Status: StatusSkipped}
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint+"/models", nil)
	if err != nil {
		return Result{
			Status:   StatusUnreachable,
			Provider: string(provider),
			Message:  fmt.Sprintf("Could not build key check request for %q.", provider),
		}
	}
	switch provider {
	case intent.ModelProviderOpenAI:
		req.Header.Set("Authorization", "Bearer "+string(secret))
	case intent.ModelProviderAnthropic:
		req.Header.Set("x-api-key", string(secret))
		req.Header.Set("anthropic-version", "2023-06-01")
	}

	resp, err := client.Do(req)
	if err != nil {
		return Result{
			Status:      StatusUnreachable,
			Provider:    string(provider),
			Message:     fmt.Sprintf("Could not reach %s to verify the API key.", provider),
			Remediation: "Check your internet connection or provider endpoint.",
		}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return Result{
			Status:   StatusValid,
			Provider: string(provider),
			Message:  fmt.Sprintf("API key for %q is valid.", provider),
		}
	case resp.StatusCode == http.StatusUnauthorized:
		return Result{
			Status:      StatusInvalid,
			Provider:    string(provider),
			Message:     fmt.Sprintf("API key for %q was rejected (HTTP 401 Unauthorized — invalid or expired).", provider),
			Remediation: fmt.Sprintf("Update %s with a valid key and rerun.", envHint),
		}
	case resp.StatusCode == http.StatusForbidden:
		return Result{
			Status:      StatusInvalid,
			Provider:    string(provider),
			Message:     fmt.Sprintf("API key for %q was forbidden (HTTP 403 — check key permissions or billing).", provider),
			Remediation: fmt.Sprintf("Verify permissions/billing for %s and rerun.", envHint),
		}
	case resp.StatusCode == http.StatusTooManyRequests:
		return Result{
			Status:      StatusRateLimited,
			Provider:    string(provider),
			Message:     fmt.Sprintf("API key for %q authenticated, but the provider returned HTTP 429 (rate limit or quota exceeded).", provider),
			Remediation: fmt.Sprintf("Check quota/billing for %s.", provider),
		}
	default:
		return Result{
			Status:   StatusUnreachable,
			Provider: string(provider),
			Message:  fmt.Sprintf("Provider %q returned HTTP %d during key verification.", provider, resp.StatusCode),
		}
	}
}

func findModelCredential(in *intent.OpenClawIntent, provider intent.ModelProvider) (intent.CredentialIntent, bool) {
	for _, c := range in.Credentials {
		if c.Env == coreopenclaw.DefaultModelGatewayTokenEnvVar {
			return c, true
		}
	}
	for _, c := range in.Credentials {
		if strings.EqualFold(c.Name, string(provider)) {
			return c, true
		}
	}
	return intent.CredentialIntent{}, false
}

func providerEnvHint(provider intent.ModelProvider) string {
	switch provider {
	case intent.ModelProviderOpenAI:
		return "OPENAI_API_KEY"
	case intent.ModelProviderAnthropic:
		return "ANTHROPIC_API_KEY"
	default:
		return strings.ToUpper(string(provider)) + "_API_KEY"
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
