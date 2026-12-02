package cloudnet

import (
	"net/netip"
	"strconv"
	"strings"
)

func (g analysisRows) privateNAT(p *TracePath, gw, sw Resource, src netip.Addr) {
	var best []Resource
	bits := -1
	unresolved := false
	for _, r := range candidates(g, gw.Ref, "snat-rule") {
		if !g.hasParent(r, gw.Ref, "nat_gateway_id") {
			continue
		}
		if fq(r, "network_interface_id") != "" {
			unresolved = true
			continue
		}
		n := -1
		if cidr, err := netip.ParsePrefix(fq(r, "source_cidr")); err == nil && cidr.Contains(src) {
			n = cidr.Bits()
		}
		if fq(r, "source_vswitch_id") == sw.Ref.ID {
			switchCIDR := fq(sw, "cidr_block")
			if src.Is6() {
				switchCIDR = fq(sw, "ipv6_cidr")
			}
			if cidr, err := netip.ParsePrefix(switchCIDR); err == nil && cidr.Bits() > n {
				n = cidr.Bits()
			}
		}
		if n < 0 || n < bits {
			continue
		}
		if n > bits {
			best = nil
			bits = n
		}
		best = append(best, r)
	}
	for _, r := range best {
		p.step(r, "matching SNAT configuration translates source to "+fq(r, "snat_ip"))
	}
	if unresolved || len(best) != 1 || !g.complete(gw.Ref, "snat-rule") {
		p.gap("effective SNAT mapping requires complete and unambiguous selector evidence")
		return
	}
	p.gap("SNAT is configured; runtime translation, return state and the network beyond the gateway are unobserved")
}

func (g analysisRows) dnat(p *TracePath, vpc ResourceRef, dst netip.Addr, proto string, port int) (netip.Addr, bool) {
	var rules []Resource
	for _, r := range candidates(g, vpc, "dnat-rule") {
		ip, err := netip.ParseAddr(fq(r, "external_ip"))
		if err != nil || ip.Unmap() != dst {
			continue
		}
		gw, ok := g.resources[scopedRef(vpc, "nat-gateway", fq(r, "nat_gateway_id"))]
		if !ok || !g.hasParent(gw, vpc, "vpc_id") {
			continue
		}
		rp, pt := strings.ToLower(fq(r, "ip_protocol")), fq(r, "external_port")
		if rp != proto && rp != "any" && rp != "all" {
			continue
		}
		if pt != strconv.Itoa(port) && !strings.EqualFold(pt, "any") && pt != "-1/-1" {
			continue
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return netip.Addr{}, false
	}
	for _, r := range rules {
		p.step(r, "matching DNAT to "+fq(r, "internal_ip")+":"+fq(r, "internal_port"))
	}
	if len(rules) != 1 || !g.complete(vpc, "dnat-rule") {
		p.gap("DNAT mapping is ambiguous or incomplete")
		return netip.Addr{}, true
	}
	internal, err := netip.ParseAddr(fq(rules[0], "internal_ip"))
	if err != nil {
		p.gap("DNAT target address is unavailable")
		return netip.Addr{}, true
	}
	vs := g.switches(vpc, internal.Unmap())
	if len(vs) == 1 {
		p.step(vs[0], "translated destination is in this vSwitch")
	}
	p.gap("DNAT rule observed; ingress, boundary controls, and runtime session are unverified")
	return internal.Unmap(), true
}
