package bootstrap

import (
	"slices"
	"testing"
)

// Review fix: alias cycles, alias bombs and multi-document values must fail closed, never crash.
func TestReview_DNSFamilyAliasCycleAndMultiDoc(t *testing.T) {
	cases := map[string]string{
		"self_alias":   "a: &x [*x]\n",
		"mutual_alias": "a: &x {b: &y [*x, *y]}\n",
		"alias_bomb":   "a: &a [dns_lookup_family, x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n",
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			got := dnsLookupFamilies(map[string]string{"envoy.yaml": v})
			if !slices.Contains(got, DNSLookupFamilyUnparsable) {
				t.Fatalf("got %v, want %q", got, DNSLookupFamilyUnparsable)
			}
		})
	}
	t.Run("multi_doc_later_ALL", func(t *testing.T) {
		got := dnsLookupFamilies(map[string]string{"envoy.yaml": "a: {dns_lookup_family: V4_ONLY}\n---\nb: {dns_lookup_family: ALL}\n"})
		if !slices.Contains(got, "ALL") {
			t.Fatalf("later document hidden: %v", got)
		}
	})
	t.Run("plain_anchor_ok", func(t *testing.T) {
		got := dnsLookupFamilies(map[string]string{"envoy.yaml": "a: &a {dns_lookup_family: V4_ONLY}\nb: *a\n"})
		if slices.Contains(got, DNSLookupFamilyUnparsable) || len(got) != 2 {
			t.Fatalf("got %v", got)
		}
	})
}
