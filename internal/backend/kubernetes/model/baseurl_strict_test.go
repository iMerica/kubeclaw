package model

import "testing"

// Review fix (non-blocking 2): provider baseUrl defense in depth.
func TestReview_ProviderBaseURLStrict(t *testing.T) {
	for _, bad := range []string{
		"https://api.example.com:0/v1", "https://api.example.com:99999/v1", "https://api.example.com:0443/v1",
		"https://api.example.com/v1?x=1", "https://api.example.com/v1#f",
		"https://localhost/v1", "https://a.localhost/v1", "https://metadata.google.internal/v1",
		"https://169.254.169.254/v1", "https://127.0.0.1/v1", "https://[::1]/v1", "https://10.0.0.1/v1",
		"https://[fe80::1%25eth0]/v1", "https://0.0.0.0/v1", "https://[::ffff:127.0.0.1]/v1",
	} {
		if err := ValidateProviderBaseURL(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"https://api.example.com/v1", "https://api.example.com:8443/v1", "https://xn--fsqu00a.xn--0zwm56d/v1"} {
		if err := ValidateProviderBaseURL(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
}
