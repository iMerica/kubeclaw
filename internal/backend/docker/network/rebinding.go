package network

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// HostResolver resolves a hostname to its A/AAAA answers on the host (ADR-015 part 3).
// *net.Resolver satisfies it.
type HostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DefaultResolveTimeout bounds each host-side lookup when ctx has no earlier deadline.
const DefaultResolveTimeout = 5 * time.Second

// DNSRebindingLimitation is the capability limitation reported per ADR-015.
const DNSRebindingLimitation = "DNS rebinding after policy apply is not enforced by the local runtime: allowed names are resolved on the host once at apply time; later DNS changes, and subdomains of wildcard rules, are not checked (track upstream with sbx)"

// defaultHostResolver is used when Config.Resolver is nil. Package tests replace it.
var defaultHostResolver HostResolver = net.DefaultResolver

// rebindingBlockedPrefixes are destination ranges an allowed name must never resolve to.
var rebindingBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // unspecified / "this network"
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local / cloud metadata
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC1918
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918 (includes Docker Desktop 192.168.65.0/24)
	netip.MustParsePrefix("192.168.65.0/24"), // Docker Desktop host-gateway (explicit)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix (embeds any IPv4, incl. loopback/metadata)
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("2002::/16"),      // 6to4 (embeds IPv4)
	netip.MustParsePrefix("2001::/32"),      // Teredo (embeds IPv4)
	netip.MustParsePrefix("::/96"),          // unspecified, loopback and deprecated IPv4-compatible forms
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"), // ULA
	netip.MustParsePrefix("ff00::/8"), // IPv6 multicast
}

// privateCIDRPrefixes are additionally blocked in opted-in EnableCIDRs rules.
var privateCIDRPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.168.65.0/24"),
	netip.MustParsePrefix("::ffff:10.0.0.0/104"),
	netip.MustParsePrefix("::ffff:172.16.0.0/108"),
	netip.MustParsePrefix("::ffff:192.168.0.0/112"),
}

// isRebindingBlockedAddr reports whether addr (or its IPv4-mapped/compatible form) is forbidden.
func isRebindingBlockedAddr(addr netip.Addr) (bool, netip.Prefix) {
	a := addr.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	for _, p := range rebindingBlockedPrefixes {
		if p.Contains(a) {
			return true, p
		}
	}
	return false, netip.Prefix{}
}

// rebindingCheckName returns the name to resolve for a user allow host; wildcard rules
// resolve their apex (subdomains are not checked, see DNSRebindingLimitation).
func rebindingCheckName(host string) string {
	return strings.TrimPrefix(host, "*.")
}

// checkDNSRebinding resolves every user-allowed name on the host and fails closed if any
// answer is forbidden, the lookup errors, or the answer is empty. The internal broker
// rule is never in names (it is added by compileBrokerRule, not from spec.network.allow).
func (b *Backend) checkDNSRebinding(ctx context.Context, names []string) error {
	res := b.cfg.Resolver
	if res == nil {
		res = defaultHostResolver
	}
	for _, name := range names {
		lctx, cancel := context.WithTimeout(ctx, DefaultResolveTimeout)
		addrs, err := res.LookupNetIP(lctx, "ip", name)
		cancel()
		if err != nil {
			return rebindingErr(name, fmt.Sprintf("host-side resolution failed: %v", err))
		}
		if len(addrs) == 0 {
			return rebindingErr(name, "host-side resolution returned no A/AAAA answers")
		}
		for _, a := range addrs {
			if blocked, p := isRebindingBlockedAddr(a); blocked {
				return rebindingErr(name, fmt.Sprintf("resolves to %s in forbidden range %s", a, p))
			}
		}
	}
	return nil
}

func rebindingErr(name, detail string) error {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("spec.network.allow: host %q refused by DNS-rebinding check (ADR-015): %s", name, detail),
		"allow only names that resolve to public addresses; loopback, link-local, private, CGNAT, ULA, multicast, 198.18/15 and host-gateway ranges are forbidden",
		backend.ErrPolicyViolation,
	)
}

func dedupSorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
