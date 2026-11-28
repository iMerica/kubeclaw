package network

import (
	"context"
	"net/netip"
	"os"
	"testing"
)

// publicFakeResolver answers every name with a public TEST-NET-3 address so package
// tests never touch real DNS.
type publicFakeResolver struct{}

func (publicFakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
}

func TestMain(m *testing.M) {
	defaultHostResolver = publicFakeResolver{}
	os.Exit(m.Run())
}
