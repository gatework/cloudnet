package cloudnet

import (
	"net/netip"
	"slices"
	"strings"
)

// Subnet contains the IPv4 and IPv6 prefixes assigned to one subdivision of a
// network. Network may refer to a global object while Ref is regional or zonal.
type Subnet struct {
	Ref      ResourceRef    `json:"ref"`
	Network  ResourceRef    `json:"network"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Contains checks membership within one exact network namespace.
func (s Subnet) Contains(network ResourceRef, address netip.Addr) bool {
	if s.Network != network || !address.IsValid() {
		return false
	}
	for _, prefix := range s.Prefixes {
		if prefix.Contains(address.Unmap()) {
			return true
		}
	}
	return false
}

// RouteDestination is the address-selection part of an observed route. Table
// can identify a route table or the network for providers with network-wide
// routes. A provider resolves a prefix list into Prefixes or marks it unresolved.
type RouteDestination struct {
	Ref        ResourceRef    `json:"ref"`
	Table      ResourceRef    `json:"table"`
	Prefixes   []netip.Prefix `json:"prefixes"`
	Unresolved bool           `json:"unresolved,omitempty"`
}

// RouteMatch contains the longest-prefix candidates and whether unresolved routes remain.
type RouteMatch struct {
	Candidates []ResourceRef `json:"candidates"`
	Unresolved bool          `json:"unresolved"`
}

// LongestPrefixRoutes returns every longest CIDR match inside the selected
// table. The caller supplies routes applicable to the flow under its provider's
// policy and checks collection coverage, priority and next-hop selection.
func LongestPrefixRoutes(table ResourceRef, destination netip.Addr, routes []RouteDestination) RouteMatch {
	out := RouteMatch{Candidates: []ResourceRef{}}
	bits := -1
	for _, r := range routes {
		if r.Table != table {
			continue
		}
		if r.Unresolved || len(r.Prefixes) == 0 {
			out.Unresolved = true
		}
		best := -1
		for _, p := range r.Prefixes {
			if !p.IsValid() {
				out.Unresolved = true
				continue
			}
			if p.Contains(destination.Unmap()) && p.Bits() > best {
				best = p.Bits()
			}
		}
		if best < 0 || best < bits {
			continue
		}
		if best > bits {
			out.Candidates = out.Candidates[:0]
			bits = best
		}
		out.Candidates = append(out.Candidates, r.Ref)
	}
	slices.SortFunc(out.Candidates, func(a, b ResourceRef) int { return strings.Compare(a.Key(), b.Key()) })
	out.Candidates = slices.Compact(out.Candidates)
	return out
}
