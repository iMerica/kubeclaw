package credential

import (
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
)

// buildContribution converts the credential-owned replaceHeaders values of a compiled
// binding into the typed contribution consumed by the network backend, which is the
// single writer of the per-workload EgressPolicy (W4-P10). Rule shape (hosts, ports,
// protocols) stays network-owned; only CredentialURI values are contributed.
func buildContribution(ref backend.WorkloadRef, generation int64, p EgressPolicy) network.CredentialContribution {
	out := network.CredentialContribution{Ref: ref, Generation: generation}
	add := func(proto string, hosts []string, ports *Ports, defPort int32, eff *HttpRuleEffects) {
		if eff == nil {
			return
		}
		nums := []int32{defPort}
		if ports != nil && len(ports.Numbers) > 0 {
			nums = ports.Numbers
		}
		for _, h := range hosts {
			for _, port := range nums {
				for _, rh := range eff.ReplaceHeaders {
					out.Headers = append(out.Headers, network.ContributedHeader{
						Slot:          network.CredentialSlot{Protocol: proto, Host: h, Port: port, Header: rh.Header, Prefix: rh.Prefix},
						CredentialURI: rh.CredentialURI,
					})
				}
			}
		}
	}
	for _, r := range p.Rules {
		if r.HTTPS != nil {
			add(network.ProtocolHTTPS, r.HTTPS.Hostnames, r.HTTPS.Ports, network.DefaultHTTPSPort, r.HTTPS.Effects)
		}
		if r.HTTP != nil {
			add(network.ProtocolHTTP, r.HTTP.Hostnames, r.HTTP.Ports, network.DefaultHTTPPort, r.HTTP.Effects)
		}
	}
	return out
}
