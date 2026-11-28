package production

import (
	"context"
	"testing"
)

func TestBlockedConnCodeFailsClosed(t *testing.T) {
	orig := hostReaches
	defer func() { hostReaches = orig }()
	ctx := context.Background()
	for _, tc := range []struct {
		code, host string
		port       int
		reach, want bool
	}{
		{"ENOTFOUND", "example.org", 443, false, true},
		{"ENOTFOUND", "1.1.1.1", 443, false, false},
		{"EHOSTUNREACH", "169.254.169.254", 80, false, true},
		{"ECONNREFUSED", "1.1.1.1", 443, true, false},
		{"ECONNRESET", "1.1.1.1", 443, true, true},
		{"ECONNRESET", "1.1.1.1", 443, false, false},
		{"ECONNRESET", "example.org", 443, true, false},
		{"ETIMEDOUT", "1.1.1.1", 443, false, false},
		{"EPROTO", "1.1.1.1", 443, true, false},
	} {
		r := tc.reach
		hostReaches = func(context.Context, string, int) bool { return r }
		if got := blockedConnCode(ctx, tc.code, tc.host, tc.port); got != tc.want {
			t.Errorf("%s %s:%d reach=%v: got %v want %v", tc.code, tc.host, tc.port, tc.reach, got, tc.want)
		}
	}
}
