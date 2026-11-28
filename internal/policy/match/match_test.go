package match

import "testing"

func TestRule(t *testing.T) {
	cases := []struct {
		host, pattern string
		want          bool
	}{
		{"api.github.com", "api.github.com", true},
		{"API.GitHub.com.", "api.github.com", true},
		{"a.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false},
		{"a.b.example.com", "*.example.com", false},
		{"evil-example.com", "*.example.com", false},
		{"*.example.com", "*.example.com", true},
		{"*.example.com", "*.com", false},
		{"", "*.example.com", false},
		{"a.example.com", "", false},
	}
	for _, c := range cases {
		if got := Rule(c.host, c.pattern); got != c.want {
			t.Errorf("Rule(%q,%q)=%v want %v", c.host, c.pattern, got, c.want)
		}
	}
}

func TestCoversIsWiderThanRule(t *testing.T) {
	cases := []struct {
		pattern, target string
		want            bool
	}{
		{"*", "api.openai.com", true},
		{"**", "api.openai.com", true},
		{"*.openai.com", "api.openai.com", true},
		{"*.com", "api.openai.com", true},
		{"**.openai.com", "openai.com", true},
		{"*.openai.com", "openai.com", false},
		{"api.openai.com.", "API.openai.com", true},
		{"openai.com", "api.openai.com", false},
		{"*.anthropic.com", "api.openai.com", false},
	}
	for _, c := range cases {
		if got := Covers(c.pattern, c.target); got != c.want {
			t.Errorf("Covers(%q,%q)=%v want %v", c.pattern, c.target, got, c.want)
		}
	}
}

func TestCoversVertex(t *testing.T) {
	for p, want := range map[string]bool{
		"us-central1-aiplatform.googleapis.com": true,
		"*-aiplatform.googleapis.com":           true,
		"*.googleapis.com":                      true,
		"**.com":                                true,
		"aiplatform.googleapis.com":             true,
		"a.b-aiplatform.googleapis.com":         false,
		"storage.googleapis.com":                false,
	} {
		if got := CoversVertex(p); got != want {
			t.Errorf("CoversVertex(%q)=%v want %v", p, got, want)
		}
	}
}
