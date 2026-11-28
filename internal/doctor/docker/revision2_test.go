package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// One subtest per reviewer payload; each asserts the secret part is gone.
func TestRevision2RedactPayloads(t *testing.T) {
	cases := []struct{ name, in, secret string }{
		{"F1 json token", `{"token": "abc123secret"}`, "abc123secret"},
		{"F1 json api_key", `{"api_key":"abc123secret"}`, "abc123secret"},
		{"F2 url userinfo", "https://user:hunter2pass@host/x", "hunter2pass"},
		{"F3 pem private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nzzzz\n-----END RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA"},
		{"F3 pem openssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaA"},
		{"F4 cookie header", "Cookie: session=sessval12345; other=x", "sessval12345"},
		{"F4 bearer colon", "bearer: abc", "abc"},
		{"F4 amz signature", "https://b.s3/x?X-Amz-Signature=deadbeefsig&X-Amz-Credential=AKIDCRED", "deadbeefsig"},
		{"F4 amz credential", "https://b.s3/x?X-Amz-Signature=deadbeefsig&X-Amz-Credential=AKIDCRED", "AKIDCRED"},
		{"R3 single-quoted key", `{'token': 'abc123secret'}`, "abc123secret"},
		{"R3 escaped json", `{\"token\":\"abc123secret\"}`, "abc123secret"},
		{"R3 json private_key", `{"private_key":"abc123secret"}`, "abc123secret"},
		{"R3 private_key kv", "private_key=abc123secret", "abc123secret"},
		{"R3 passphrase", "passphrase=abc123secret", "abc123secret"},
		{"R3 escaped quote in value", `"password" : "a\"bc123secret"`, "bc123secret"},
		{"R3 userinfo user only", "https://abc123secret@host/x", "abc123secret"},
		{"R3 userinfo empty user", "redis://:abc123secret@h", "abc123secret"},
		{"R3 truncated pem", "-----BEGIN PRIVATE KEY-----\nMIIEabc123secret", "abc123secret"},
		{"F4 aws key id", "id AKIAIOSFODNN7EXAMPLE used", "AKIAIOSFODNN7EXAMPLE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Redact(c.in)
			if strings.Contains(got, c.secret) || !strings.Contains(got, RedactedValue) {
				t.Fatalf("Redact(%q) = %q", c.in, got)
			}
		})
	}
}

func TestRevision2ExactSecretEncodedForms(t *testing.T) {
	sec := "p@ss/w+rd?=x1"
	forms := map[string]string{
		"raw":        sec,
		"query":      url.QueryEscape(sec),
		"path":       url.PathEscape(sec),
		"b64 std":    base64.StdEncoding.EncodeToString([]byte(sec)),
		"b64 rawstd": base64.RawStdEncoding.EncodeToString([]byte(sec)),
		"b64 url":    base64.URLEncoding.EncodeToString([]byte(sec)),
		"b64 rawurl": base64.RawURLEncoding.EncodeToString([]byte(sec)),
	}
	for name, f := range forms {
		t.Run(name, func(t *testing.T) {
			if got := Redact("v "+f+" end", sec); strings.Contains(got, f) {
				t.Fatalf("form %q not scrubbed: %q", f, got)
			}
		})
	}
}

func TestRevision2DetailKeysRedacted(t *testing.T) {
	d := healthy()
	d.Identity = fakeIDs{"token=" + realToken: "x", "kc-ph-keyleak01": "y"}
	r := d.Runtime.(fakeRuntime)
	r.pre.Checks[0].Name = "auth Bearer " + realToken
	d.Runtime = r
	rep := d.Diagnose(context.Background(), ref, Options{Advanced: true})
	for _, c := range rep.Checks {
		for k := range c.Details {
			if strings.Contains(k, realToken) || strings.Contains(k, "kc-ph-keyleak01") {
				t.Fatalf("detail key leaks: %q", k)
			}
		}
	}
	if out := render(t, rep); strings.Contains(out, realToken) || strings.Contains(out, "kc-ph-keyleak01") {
		t.Fatalf("render leaks key:\n%s", out)
	}
}

func TestRevision2RenderRequiresDiagnose(t *testing.T) {
	forged := Report{Workload: "w", Overall: HealthHealthy, Advanced: true,
		Checks: []Check{{ID: "x", Title: "t", Health: HealthHealthy, Details: map[string]string{"leak": "sbx-raw-detail"}}}}
	var b bytes.Buffer
	if err := Render(&b, forged); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "sbx-raw-detail") {
		t.Fatalf("hand-built report printed details:\n%s", b.String())
	}
}
