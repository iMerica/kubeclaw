package docker

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

type rule struct {
	re   *regexp.Regexp
	repl string
}

const r_ = RedactedValue

var redactRules = []rule{
	// PEM private keys (multi-line).
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`), r_},
	// URL userinfo.
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`), "${1}" + r_ + "@"},
	// Authorization / Cookie headers (whole value to end of line).
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|cookie|set-cookie)("?\s*[=:]\s*)[^\r\n"]+`), "${1}${2}" + r_},
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`), r_},
	// key=value / "key": "value" with sensitive key names (incl. bearer:, signature, credential).
	{regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|apikey|auth|bearer|signature|credentials?|session|cookie|private[_-]?key|passphrase)[a-z0-9_.-]*)((?:\\?["'])?\s*[=:]\s*)(\\?"(?:\\.|[^"\\])*\\?"|'(?:\\.|[^'\\])*'|[^\s,;&"'}]+)`), "${1}${2}" + r_},
	// Sensitive URL query params (also catches X-Amz-Signature / X-Amz-Credential).
	{regexp.MustCompile(`(?i)([?&][a-z0-9_.-]*(?:token|key|sig|signature|credential|secret|password)[a-z0-9_.-]*=)[^&\s]+`), "${1}" + r_},
	{regexp.MustCompile(`\bkc-ph-[A-Za-z0-9_-]+`), r_},
	{regexp.MustCompile(`\b(?:sk|rk)-[A-Za-z0-9_-]{6,}`), r_},
	{regexp.MustCompile(`\b(?:ghp|gho|ghs|ghu|github_pat|glpat|xox[abpr]|tskey)[-_][A-Za-z0-9_-]{6,}`), r_},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), r_},
}

type redactor struct{ secrets []string }

func secretForms(sec string) []string {
	b := []byte(sec)
	forms := []string{sec, url.QueryEscape(sec), url.PathEscape(sec),
		base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b)}
	// Longest first so a padded form is replaced before its raw prefix.
	for i := range forms {
		for j := i + 1; j < len(forms); j++ {
			if len(forms[j]) > len(forms[i]) {
				forms[i], forms[j] = forms[j], forms[i]
			}
		}
	}
	return forms
}

func (r *redactor) redact(s string) string {
	for _, sec := range r.secrets {
		if len(sec) < 4 {
			continue
		}
		for _, f := range secretForms(sec) {
			s = strings.ReplaceAll(s, f, r_)
		}
	}
	for _, rl := range redactRules {
		s = rl.re.ReplaceAllString(s, rl.repl)
	}
	return s
}

// Redact scrubs bearer headers, tokens, keys and the given exact secrets from s.
func Redact(s string, secrets ...string) string { return (&redactor{secrets: secrets}).redact(s) }
