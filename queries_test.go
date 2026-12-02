package cloudnet

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func fixtureRef(kind, id string) ResourceRef {
	return ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: kind, ID: id}
}
func fixtureResource(kind, id string, f map[string]any) Resource {
	return Resource{Ref: fixtureRef(kind, id), State: "Available", Fields: f}
}
func routeFixture() Snapshot {
	return Snapshot{Resources: []Resource{
		fixtureResource("vswitch", "left", map[string]any{"vpc_id": "one", "cidr_block": "10.0.1.0/24", "route_table_id": "left-rt"}),
		fixtureResource("vswitch", "right", map[string]any{"vpc_id": "one", "cidr_block": "10.0.2.0/24", "route_table_id": "right-rt"}),
		fixtureResource("route-table", "left-rt", map[string]any{"vpc_id": "one"}),
		fixtureResource("route-table", "right-rt", map[string]any{"vpc_id": "one"}),
		fixtureResource("route-entry", "local-right", map[string]any{"type": "System", "route_table_id": "left-rt", "destination_cidr_block": "10.0.2.0/24"}),
	}, Coverage: []Coverage{{Account: "a", Region: "r", Kind: "vswitch", Status: "complete"}, {Account: "a", Region: "r", Kind: "route-entry", Status: "complete"}}}
}

func TestTraceScopeAsymmetryAndIncompleteEvidence(t *testing.T) {
	s := routeFixture()
	other := fixtureResource("route-entry", "foreign", map[string]any{"route_table_id": "right-rt", "destination_cidr_block": "10.0.1.0/24", "type": "System"})
	other.Ref.Account = "another"
	s.Resources = append(s.Resources, other)
	f := Flow{Account: "a", Region: "r", VPC: "one", Source: "10.0.1.3", Destination: "10.0.2.9", Protocol: "tcp", Port: 443}
	r, err := Trace(s, f)
	if err != nil || r.Forward.Status != "configured" || r.Reverse.Status != "blocked" {
		t.Fatal(r, err)
	}
	s.Coverage[1].Status = "partial"
	r, err = Trace(s, f)
	if err != nil || r.Verdict != "unknown" {
		t.Fatal(r, err)
	}
	s.Coverage[1].Status = "complete"
	s.Resources = append(s.Resources, fixtureResource("route-entry", "unresolved-prefix", map[string]any{"route_table_id": "left-rt", "prefix_list_id": "pl"}))
	r, err = Trace(s, f)
	if err != nil || r.Forward.Status != "unknown" {
		t.Fatal(r, err)
	}
}
func TestImpactCycleAndFindingIdentity(t *testing.T) {
	a, b, c := fixtureRef("vpc", "a"), fixtureRef("vswitch", "b"), fixtureRef("eni", "c")
	s := Snapshot{Relations: []Relation{{From: b, To: a, Kind: "member-of"}, {From: c, To: b, Kind: "member-of"}, {From: a, To: c, Kind: "linked"}}}
	items := Impact(s, a)
	if len(items) != 2 || items[0].Ref != b || items[1].Ref != c || items[1].Depth != 2 {
		t.Fatal(items)
	}
	s.Coverage = []Coverage{{Account: "a", Region: "r", Kind: "vpc", Status: "complete"}}
	check1 := Check(s)
	if len(check1) != 1 || check1[0].Code != "reference_target_missing" {
		t.Fatal(check1)
	}
	slices.Reverse(s.Relations)
	check2 := Check(s)
	if len(check2) != 1 || check2[0].ID != check1[0].ID {
		t.Fatal(check2)
	}
	s.Coverage[0].Status = "denied"
	check3 := Check(s)
	if len(check3) != 1 || check3[0].Code != "collection_incomplete" {
		t.Fatal(check3)
	}
}

func TestTraceNATAndTransit(t *testing.T) {
	s := routeFixture()
	s.Resources = append(s.Resources,
		fixtureResource("route-entry", "external", map[string]any{"destination_cidr_block": "0.0.0.0/0", "route_table_id": "left-rt", "next_hops": []any{map[string]any{"NextHopType": "NatGateway", "NextHopId": "ng"}}}),
		fixtureResource("nat-gateway", "ng", map[string]any{"vpc_id": "one"}),
		fixtureResource("snat-rule", "sn", map[string]any{"nat_gateway_id": "ng", "source_cidr": "10.0.1.0/24", "snat_ip": "192.0.2.2"}),
	)
	s.Coverage = append(s.Coverage, Coverage{Account: "a", Region: "r", Kind: "snat-rule", Status: "complete"})
	f := Flow{Account: "a", Region: "r", VPC: "one", Source: "10.0.1.3", Destination: "198.51.100.1", Protocol: "tcp", Port: 443}
	r, err := Trace(s, f)
	if err != nil || r.Verdict != "unknown" || !slices.ContainsFunc(r.Forward.Steps, func(x TraceStep) bool { return x.Ref.Kind == "snat-rule" }) {
		t.Fatal(r, err)
	}
	s.Resources = append(s.Resources, fixtureResource("route-entry", "tr", map[string]any{"destination_cidr_block": "198.51.100.0/24", "route_table_id": "left-rt", "next_hops": []any{map[string]any{"NextHopType": "Attachment", "NextHopId": "in"}}}),
		fixtureResource("tr-vpc-attachment", "in", map[string]any{"vpc_id": "one", "transit_router_id": "tr"}),
		fixtureResource("tr-route-table", "trt", map[string]any{"transit_router_id": "tr"}),
		fixtureResource("tr-association", "assoc", map[string]any{"transit_router_route_table_id": "trt", "transit_router_attachment_id": "in"}),
		fixtureResource("tr-route-entry", "drop", map[string]any{"route_table_id": "trt", "destination_cidr_block": "198.51.100.0/24", "next_hop_type": "BlackHole"}),
	)
	for _, kind := range []string{"tr-association", "tr-route-entry"} {
		s.Coverage = append(s.Coverage, Coverage{Account: "a", Region: "r", Kind: kind, Status: "complete"})
	}
	r, err = Trace(s, f)
	if err != nil || r.Forward.Status != "blocked" || r.Verdict != "blocked" {
		t.Fatal(r, err)
	}
}

func TestCheckClosureRequiresComparablePositiveEvidence(t *testing.T) {
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	sub := fixtureResource("vswitch", "sub", map[string]any{"available_ip_address_count": 0})
	cert := fixtureResource("certificate", "cert", map[string]any{"NotAfter": "2026-10-03T00:00:00Z"})
	health := fixtureResource("alb-listener-health", "listener", map[string]any{"ServerGroupInfos": []any{map[string]any{"HealthCheckEnabled": "on", "NonNormalServers": []any{map[string]any{"ServerId": "ecs"}}}}})
	before := Snapshot{At: at, Resources: []Resource{sub, cert, health}}
	for _, r := range before.Resources {
		before.Coverage = append(before.Coverage, Coverage{Account: "a", Region: "r", Kind: r.Ref.Kind, Status: "complete"})
	}
	after := Snapshot{At: at.Add(time.Hour), Coverage: slices.Clone(before.Coverage), Resources: []Resource{
		fixtureResource("vswitch", "sub", map[string]any{}),
		fixtureResource("certificate", "cert", map[string]any{"NotAfter": "2027-03-03T00:00:00Z"}),
		fixtureResource("alb-listener-health", "listener", map[string]any{"ServerGroupInfos": []any{map[string]any{"HealthCheckEnabled": "on"}}}),
	}}
	after.Coverage[1].Status = "partial"
	results, err := CompareChecks(before, after)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range results {
		if x.Status != "unverified" {
			t.Fatal(x)
		}
	}
	after.Coverage[1].Status = "complete"
	after.Resources[0].Fields["available_ip_address_count"] = 4
	after.Resources[2].Fields["ServerGroupInfos"] = []any{map[string]any{"HealthCheckEnabled": "on", "NonNormalServers": []any{}}}
	results, err = CompareChecks(before, after)
	if err != nil || len(results) != 3 {
		t.Fatal(results, err)
	}
	for _, x := range results {
		if x.Status != "resolved" {
			t.Fatal(x)
		}
	}
	after.Resources[0] = sub
	after.Resources = append(after.Resources, fixtureResource("vswitch", "new", map[string]any{"available_ip_address_count": 0}))
	results, err = CompareChecks(before, after)
	if err != nil {
		t.Fatal(err)
	}
	var current, newCount int
	for _, x := range results {
		if x.Status == "still_open" {
			current++
		}
		if x.Status == "new" {
			newCount++
		}
	}
	if current != 1 || newCount != 1 {
		t.Fatal(results)
	}
}

func TestTypedPrefixSelectionRespectsGlobalNetworkAndTableScope(t *testing.T) {
	global := ResourceRef{Provider: "gcp", Project: "p", Kind: "network", ID: "v"}
	regional := ResourceRef{Provider: "gcp", Project: "p", Region: "r", Kind: "subnet", ID: "s"}
	sub := Subnet{Ref: regional, Network: global, Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}}
	other := global
	other.Project = "other"
	addr := netip.MustParseAddr("2001:db8::2")
	if !sub.Contains(global, addr) || sub.Contains(other, addr) {
		t.Fatal(sub)
	}
	entries := []RouteDestination{{Ref: regional, Table: global, Prefixes: []netip.Prefix{netip.MustParsePrefix("::/0")}}, {Ref: other, Table: other, Unresolved: true}}
	match := LongestPrefixRoutes(global, addr, entries)
	if match.Unresolved || len(match.Candidates) != 1 || match.Candidates[0] != regional {
		t.Fatal(match)
	}
}
