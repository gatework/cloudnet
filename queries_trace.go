package cloudnet

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Flow describes an IPv4 or IPv6 tuple in the source VPC's address space.
// Port is the destination port. No active packets are sent.
type Flow struct {
	Account     string `json:"account"`
	Region      string `json:"region"`
	VPC         string `json:"vpc"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
}
type TraceStep struct {
	Ref    ResourceRef `json:"ref"`
	Detail string      `json:"detail"`
}
type TracePath struct {
	Status string      `json:"status"`
	Steps  []TraceStep `json:"steps"`
	Gaps   []string    `json:"gaps"`
}
type TraceResult struct {
	Forward TracePath `json:"forward"`
	Reverse TracePath `json:"reverse"`
	Verdict string    `json:"verdict"`
}

func (p *TracePath) step(r Resource, message string) {
	p.Steps = append(p.Steps, TraceStep{r.Ref, message})
}
func (p *TracePath) gap(message string)  { p.Status = "unknown"; p.Gaps = append(p.Gaps, message) }
func (p *TracePath) stop(message string) { p.Status = "blocked"; p.Gaps = append(p.Gaps, message) }
func scopedRef(base ResourceRef, kind, id string) ResourceRef {
	base.Kind = kind
	base.ID = id
	return base
}
func sameRegion(a, b ResourceRef) bool {
	return a.Provider == b.Provider && a.Partition == b.Partition && a.Account == b.Account && a.Project == b.Project && a.Region == b.Region && a.Zone == b.Zone
}
func candidates(g analysisRows, base ResourceRef, kind string) []Resource {
	var out []Resource
	for k, r := range g.resources {
		if sameRegion(k, base) && k.Kind == kind {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Resource) int { return strings.Compare(a.Ref.ID, b.Ref.ID) })
	return out
}
func fq(r Resource, key string) string { return fieldString(r.Fields[key]) }
func active(r Resource) bool {
	switch strings.ToLower(r.State) {
	case "available", "active", "attached", "associated":
		return true
	}
	return false
}
func (g analysisRows) complete(b ResourceRef, kind string) bool {
	return g.status(scopedRef(b, kind, "")) == "complete"
}
func (g analysisRows) hasParent(r Resource, par ResourceRef, key string) bool {
	if sameRegion(r.Ref, par) && fq(r, key) != "" {
		return fq(r, key) == par.ID
	}
	for _, e := range g.outgoing[r.Ref] {
		if e.To == par && (e.Kind == "belongs-to" || e.Kind == "member-of" || e.Kind == "attached-to") {
			return true
		}
	}
	return false
}
func (g analysisRows) switches(vpc ResourceRef, addr netip.Addr) []Resource {
	var out []Resource
	for _, r := range candidates(g, vpc, "vswitch") {
		if !g.hasParent(r, vpc, "vpc_id") {
			continue
		}
		sub := Subnet{Ref: r.Ref, Network: vpc}
		for _, field := range []string{"cidr_block", "ipv6_cidr"} {
			if prefix, e := netip.ParsePrefix(fq(r, field)); e == nil {
				sub.Prefixes = append(sub.Prefixes, prefix)
			}
		}
		if sub.Contains(vpc, addr) {
			out = append(out, r)
		}
	}
	return out
}
func (g analysisRows) effectiveTable(sw Resource, vpc ResourceRef) (Resource, bool) {
	ids := map[string]bool{}
	if id := fq(sw, "route_table_id"); id != "" {
		ids[id] = true
	}
	for _, e := range g.outgoing[sw.Ref] {
		if e.Kind == "uses-route-table" && sameRegion(e.To, sw.Ref) && e.To.Kind == "route-table" {
			ids[e.To.ID] = true
		}
	}
	for _, r := range candidates(g, vpc, "route-table") {
		if !g.hasParent(r, vpc, "vpc_id") {
			continue
		}
		for _, v := range stringsFrom(r.Fields["vswitch_ids"]) {
			if v == sw.Ref.ID {
				ids[r.Ref.ID] = true
			}
		}
	}
	if len(ids) != 1 {
		return Resource{}, false
	}
	for id := range ids {
		r, ok := g.resources[scopedRef(sw.Ref, "route-table", id)]
		if ok && g.hasParent(r, vpc, "vpc_id") {
			return r, true
		}
	}
	return Resource{}, false
}
func stringsFrom(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []string:
		return a
	case []any:
		result := make([]string, 0, len(a))
		for _, x := range a {
			result = append(result, fieldString(x))
		}
		return result
	}
	return nil
}
func hopObjects(v any) []map[string]any {
	switch v := v.(type) {
	case []map[string]any:
		return v
	case []any:
		res := make([]map[string]any, 0, len(v))
		for _, raw := range v {
			if m, ok := raw.(map[string]any); ok {
				res = append(res, m)
			} else {
				return nil
			}
		}
		return res
	}
	return nil
}

// route selects one active longest-prefix match only under complete evidence.
// Prefix-list destinations and equal-prefix alternatives require corroboration.
func (g analysisRows) route(p *TracePath, table Resource, kind string, dst netip.Addr) (Resource, bool) {
	var entries []RouteDestination
	for _, rt := range candidates(g, table.Ref, kind) {
		if !g.hasParent(rt, table.Ref, "route_table_id") {
			continue
		}
		cidr, err := netip.ParsePrefix(fq(rt, "destination_cidr_block"))
		entry := RouteDestination{Ref: rt.Ref, Table: table.Ref, Unresolved: err != nil || fq(rt, "prefix_list_id") != ""}
		if err == nil {
			entry.Prefixes = []netip.Prefix{cidr}
		}
		entries = append(entries, entry)
	}
	choice := LongestPrefixRoutes(table.Ref, dst, entries)
	var matches []Resource
	for _, ref := range choice.Candidates {
		matches = append(matches, g.resources[ref])
	}
	for _, r := range matches {
		p.step(r, "longest observed route "+fq(r, "destination_cidr_block"))
	}
	switch {
	case !g.complete(table.Ref, kind):
		p.gap("route collection is incomplete: " + kind)
	case choice.Unresolved:
		p.gap("destination prefix list or non-CIDR route is unresolved")
	case len(matches) == 0:
		p.stop("complete table has no matching route")
	case len(matches) > 1:
		p.gap("multiple equal-prefix routes need provider selection evidence")
	case !active(matches[0]):
		p.gap("route is not confirmed active")
	default:
		return matches[0], true
	}
	return Resource{}, false
}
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

func (g analysisRows) transit(p *TracePath, fromVPC ResourceRef, hop string, dst netip.Addr) (ResourceRef, bool) {
	var ingress []Resource
	for key, attachment := range g.resources {
		if key.Provider != fromVPC.Provider || key.Kind != "tr-vpc-attachment" || key.ID != hop {
			continue
		}
		if active(attachment) && attachmentVPC(attachment) == fromVPC {
			ingress = append(ingress, attachment)
		}
	}
	if len(ingress) != 1 {
		p.gap("ingress transit attachment or its active VPC binding is unconfirmed")
		return ResourceRef{}, false
	}
	in := ingress[0]
	p.step(in, "transit router ingress")
	var tables []Resource
	for _, a := range candidates(g, in.Ref, "tr-association") {
		if fq(a, "transit_router_attachment_id") != in.Ref.ID || !active(a) {
			continue
		}
		t, ok := g.resources[scopedRef(in.Ref, "tr-route-table", fq(a, "transit_router_route_table_id"))]
		if !ok || fq(t, "transit_router_id") != fq(in, "transit_router_id") {
			continue
		}
		tables = append(tables, t)
		p.step(a, "ingress association")
	}
	if len(tables) != 1 || !g.complete(in.Ref, "tr-association") {
		p.gap("effective transit table association is unconfirmed")
		return ResourceRef{}, false
	}
	t := tables[0]
	p.step(t, "associated transit table")
	rt, ok := g.route(p, t, "tr-route-entry", dst)
	if !ok {
		return ResourceRef{}, false
	}
	if strings.EqualFold(fq(rt, "next_hop_type"), "BlackHole") {
		p.stop("active transit blackhole route")
		return ResourceRef{}, false
	}
	out, ok := g.resources[scopedRef(in.Ref, "tr-vpc-attachment", fq(rt, "next_hop_id"))]
	if !strings.EqualFold(fq(rt, "next_hop_type"), "Attachment") || !ok || !active(out) || fq(out, "transit_router_id") != fq(in, "transit_router_id") {
		p.gap("egress attachment, peer path or status is unconfirmed")
		return ResourceRef{}, false
	}
	p.step(out, "transit router egress")
	dest := attachmentVPC(out)
	if dest.ID == "" {
		p.gap("egress VPC identity is missing")
		return ResourceRef{}, false
	}
	return dest, true
}

func attachmentVPC(attachment Resource) ResourceRef {
	dest := scopedRef(attachment.Ref, "vpc", fq(attachment, "vpc_id"))
	if owner := fq(attachment, "vpc_owner_id"); owner != "" {
		dest.Account = owner
	}
	if region := fq(attachment, "vpc_region_id"); region != "" {
		dest.Region = region
	}
	return dest
}

func (g analysisRows) path(vpc ResourceRef, src, dst netip.Addr) (TracePath, ResourceRef) {
	p := TracePath{Status: "unknown", Steps: []TraceStep{}, Gaps: []string{}}
	sw := g.switches(vpc, src)
	if len(sw) != 1 || !g.complete(vpc, "vswitch") {
		p.gap("source vSwitch is unconfirmed in the specified VPC")
		return p, ResourceRef{}
	}
	p.step(sw[0], "source vSwitch "+src.String())
	t, ok := g.effectiveTable(sw[0], vpc)
	if !ok {
		p.gap("source vSwitch's associated route table is unknown or ambiguous")
		return p, ResourceRef{}
	}
	p.step(t, "source vSwitch route table")
	rt, ok := g.route(&p, t, "route-entry", dst)
	if !ok {
		return p, ResourceRef{}
	}
	hops := hopObjects(rt.Fields["next_hops"])
	if len(hops) > 1 {
		p.gap("multiple next hops require forwarding selection evidence")
		return p, ResourceRef{}
	}
	dest := vpc
	var hopType, hopID string
	if len(hops) == 1 {
		hopType = fieldString(hops[0]["NextHopType"])
		hopID = fieldString(hops[0]["NextHopId"])
	}
	switch strings.ToLower(hopType) {
	case "local", "":
		if hopType == "" {
			prefix := fq(rt, "destination_cidr_block")
			foundLocal := false
			for _, sw := range g.switches(vpc, dst) {
				if fq(sw, "cidr_block") == prefix || fq(sw, "ipv6_cidr") == prefix {
					foundLocal = true
				}
			}
			if !strings.EqualFold(fq(rt, "type"), "System") || !foundLocal || len(hops) != 0 {
				p.gap("route does not identify a local or supported next hop")
				return p, ResourceRef{}
			}
		}
	case "natgateway":
		gw, ok := g.resources[scopedRef(vpc, "nat-gateway", hopID)]
		if !ok || !g.hasParent(gw, vpc, "vpc_id") {
			p.gap("NAT gateway is unresolved")
			return p, ResourceRef{}
		}
		p.step(gw, "route forwards to NAT gateway")
		g.privateNAT(&p, gw, sw[0], src)
		return p, ResourceRef{}
	case "attachment":
		dest, ok = g.transit(&p, vpc, hopID, dst)
		if !ok {
			return p, ResourceRef{}
		}
	default:
		p.gap("next hop requires additional evidence: " + hopType)
		return p, ResourceRef{}
	}
	vs := g.switches(dest, dst)
	if len(vs) != 1 || !g.complete(dest, "vswitch") {
		p.gap("destination vSwitch is unconfirmed")
		return p, dest
	}
	p.step(vs[0], "destination vSwitch contains "+dst.String())
	p.Status = "configured"
	return p, dest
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

// ValidateTuple checks the caller-supplied flow before resolving its account and region.
func (f Flow) ValidateTuple() error {
	_, _, _, err := f.tuple()
	return err
}

func (f Flow) tuple() (netip.Addr, netip.Addr, string, error) {
	if strings.TrimSpace(f.VPC) == "" {
		return netip.Addr{}, netip.Addr{}, "", errors.New("flow requires a source VPC")
	}
	src, e := netip.ParseAddr(f.Source)
	if e != nil {
		return netip.Addr{}, netip.Addr{}, "", fmt.Errorf("source: %w", e)
	}
	dst, e := netip.ParseAddr(f.Destination)
	if e != nil {
		return netip.Addr{}, netip.Addr{}, "", fmt.Errorf("destination: %w", e)
	}
	src, dst = src.Unmap(), dst.Unmap()
	if src.Zone() != "" || dst.Zone() != "" || src.BitLen() != dst.BitLen() || f.Port < 0 || f.Port > 65535 {
		return netip.Addr{}, netip.Addr{}, "", errors.New("invalid address family, zone or port")
	}
	proto := strings.ToLower(f.Protocol)
	switch proto {
	case "tcp", "udp":
		if f.Port == 0 {
			return netip.Addr{}, netip.Addr{}, "", errors.New("TCP or UDP requires a positive destination port")
		}
	case "icmp", "icmpv6", "all", "":
		if f.Port != 0 || proto == "icmpv6" && !src.Is6() || proto == "icmp" && !src.Is4() {
			return netip.Addr{}, netip.Addr{}, "", errors.New("invalid port or address family for this flow protocol")
		}
	default:
		return netip.Addr{}, netip.Addr{}, "", errors.New("unsupported flow protocol")
	}
	return src, dst, proto, nil
}

// Trace explains control-plane routing in each direction. Security policy,
// flow logs and endpoint reachability require independent evidence.
func Trace(s Snapshot, f Flow) (TraceResult, error) {
	if f.Account == "" || f.Region == "" {
		return TraceResult{}, errors.New("flow requires account and region")
	}
	src, dst, proto, err := f.tuple()
	if err != nil {
		return TraceResult{}, err
	}
	base := ResourceRef{Provider: "aliyun", Account: f.Account, Region: f.Region, Kind: "vpc", ID: f.VPC}
	g := indexSnapshot(s)
	forward, far := g.path(base, src, dst)
	reverseSrc := dst
	if len(g.switches(base, src)) == 0 {
		translated, matched := g.dnat(&forward, base, dst, proto, f.Port)
		if matched && translated.IsValid() {
			reverseSrc = translated
			far = base
		}
	}
	var reverse TracePath
	if far.ID == "" {
		reverse.gap("destination forwarding domain was not established, so the return path is unknown")
	} else {
		reverse, _ = g.path(far, reverseSrc, src)
	}
	verdict := "unknown"
	if forward.Status == "blocked" || reverse.Status == "blocked" {
		verdict = "blocked"
	} else if forward.Status == "configured" && reverse.Status == "configured" {
		verdict = "routing-configured"
	}
	return TraceResult{Forward: forward, Reverse: reverse, Verdict: verdict}, nil
}
