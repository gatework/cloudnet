package aliyun

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

type networkFixture func(product, region, method string, args map[string]any) (map[string]any, error)

func (f networkFixture) Call(_ context.Context, product, _, region, method string, args map[string]any) (map[string]any, error) {
	return f(product, region, method, args)
}

func TestNetworkCrossAccountAttachmentProjection(t *testing.T) {
	p := newProvider(nil, networkSpecs())
	s := p.byKind["tr-vpc-attachment"]
	_, rels, err := p.project(s, "hub", "cn-hangzhou", nil, map[string]any{
		"TransitRouterAttachmentId": "att-1", "VpcOwnerId": "spoke", "VpcRegionId": "cn-shanghai", "VpcId": "vpc-1", "TransitRouterId": "tr-1", "CenId": "cen-1",
		"ZoneMappings": []any{map[string]any{"VSwitchId": "vsw-2", "ZoneId": "cn-shanghai-b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []cn.ResourceRef{{Provider: "aliyun", Account: "spoke", Region: "cn-shanghai", Kind: "vpc", ID: "vpc-1"},
		{Provider: "aliyun", Account: "spoke", Region: "cn-shanghai", Kind: "vswitch", ID: "vsw-2"}, {Provider: "aliyun", Account: "hub", Kind: "cen", ID: "cen-1"}}
	for _, ref := range want {
		if !slices.ContainsFunc(rels, func(e cn.Relation) bool { return e.To == ref }) {
			t.Errorf("missing %+v in %+v", ref, rels)
		}
	}
}

func TestFirewallRulesReadBothDirectionsAndNumberedPages(t *testing.T) {
	var requests []string
	p := New(networkFixture(func(product, region, method string, args map[string]any) (map[string]any, error) {
		if method != "DescribeControlPolicy" || product != "cloudfw" || region != "" {
			t.Fatalf("unexpected %s %s %s", method, product, region)
		}
		direction := scalar(args["IpVersion"]) + scalar(args["Direction"])
		page := scalar(args["CurrentPage"])
		requests = append(requests, direction+page)
		return map[string]any{"TotalCount": "2", "Policys": []any{map[string]any{"AclUuid": direction + page, "Description": "test", "Direction": direction, "Release": "true", "Order": json.Number(page)}}}, nil
	}))
	snap, err := p.Discover(t.Context(), "account", nil, []string{"internet-firewall-rule"})
	if err != nil || len(snap.Coverage) != 1 || snap.Coverage[0].Status != "complete" || len(snap.Resources) != 8 {
		t.Fatalf("%+v, %v", snap, err)
	}
	if !slices.Equal(requests, []string{"4in1", "4in2", "4out1", "4out2", "6in1", "6in2", "6out1", "6out2"}) {
		t.Fatal(requests)
	}
}

func TestNATFirewallBlocksConflictingDNATAndIncompletePages(t *testing.T) {
	for _, badPage := range []bool{false, true} {
		var called []string
		p := New(networkFixture(func(_, _, method string, args map[string]any) (map[string]any, error) {
			called = append(called, method)
			switch method {
			case "DescribeNatGateways":
				return map[string]any{"TotalCount": 1, "NatGateways": map[string]any{"NatGateway": []any{map[string]any{
					"NatGatewayId": "ngw", "NetworkType": "internet", "VpcId": "vpc", "IpLists": map[string]any{"IpList": []any{map[string]any{"AllocationId": "eip-1"}}},
				}}}}, nil
			case "DescribeForwardTableEntries":
				if badPage {
					return nil, errors.New("forbidden")
				}
				return map[string]any{"TotalCount": 1, "ForwardTableEntries": map[string]any{"ForwardTableEntry": []any{map[string]any{"ForwardEntryId": "dnat-42", "NatGatewayId": "ngw"}}}}, nil
			default:
				t.Fatalf("unexpected %s", method)
				return nil, nil
			}
		}))
		c := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Kind: "nat-firewall", Account: "net", Region: "cn-hangzhou", ID: "new"}, Action: "create", Parameters: map[string]any{"NatGatewayId": "ngw", "VpcId": "vpc", "VswitchAuto": "false", "VswitchId": "vsw"}}
		s, a, err := p.action(c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = networkGuard(t.Context(), p, c, s, a, nil)
		want := "dnat-42"
		if badPage {
			want = "forbidden"
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v want %s", err, want)
		}
		if len(called) != 2 {
			t.Fatal(called)
		}
	}
}

func TestNetworkGuardProtectsManagedRouteAndAddressIdentity(t *testing.T) {
	p := New(nil)
	for _, c := range []cn.Change{
		{Action: "delete", Target: cn.ResourceRef{Provider: "aliyun", Kind: "route-entry", Account: "a", Region: "r", ID: "route"}},
		{Action: "delete", Target: cn.ResourceRef{Provider: "aliyun", Kind: "nat-ip-cidr", Account: "a", Region: "r", ID: "cidr-id"}, Parameters: map[string]any{"NatGatewayId": "ngw", "NatIpCidr": "10.0.1.0/24"}},
	} {
		s, a, err := p.action(c)
		if err != nil {
			t.Fatal(err)
		}
		row := cn.Resource{Ref: c.Target, Fields: map[string]any{"type": "Custom", "service_type": "TR", "nat_ip_cidr": "10.0.0.0/24", "nat_gateway_id": "ngw"}}
		if _, err = networkGuard(t.Context(), p, c, s, a, &row); err == nil {
			t.Fatal("guard accepted unsafe change", c)
		}
	}
}

func TestNATFirewallPrecheckRejectsStaleObservation(t *testing.T) {
	c := cn.Change{Action: "precheck-firewall", Target: cn.ResourceRef{Provider: "aliyun", Kind: "nat-gateway", Account: "a", Region: "r", ID: "ngw"}, Parameters: map[string]any{"VpcId": "vpc"}}
	r := cn.Resource{Ref: c.Target, Fields: map[string]any{"vpc_id": "vpc"}}
	received := time.Unix(1700000000, 0)
	for _, test := range []struct {
		stamp, status string
		want          bool
	}{{"1699999999", "passed", false}, {"1700000000", "passed", false}, {"1700000002", "running", false}, {"1700000002", "passed", true}} {
		p := New(networkFixture(func(product, region, method string, args map[string]any) (map[string]any, error) {
			if product != "cloudfw" || region != "r" || method != "DescribeNatFirewallPrecheckDetail" || args["NatGatewayId"] != "ngw" {
				t.Fatal(product, region, method, args)
			}
			return map[string]any{"IsFound": true, "PrecheckDetail": map[string]any{"RegionNo": "r", "PrecheckTimestamp": test.stamp, "PrecheckStatus": test.status}}, nil
		}))
		s, a, err := p.action(c)
		if err != nil || s.Product != "cloudfw" || a.TargetParam != "NatGatewayId" {
			t.Fatal(s.Product, a, err)
		}
		handled, verified, err := networkObserved(t.Context(), p, c, cn.CloudResult{ResourceID: "42", SubmittedAt: received}, &r)
		if err != nil || !handled || verified != test.want {
			t.Fatalf("%+v: handled=%v verified=%v err=%v", test, handled, verified, err)
		}
	}
}

func TestNetworkAttachmentVerifiesZoneSetAndReadyState(t *testing.T) {
	want := []any{map[string]any{"ZoneId": "a", "VSwitchId": "va"}, map[string]any{"ZoneId": "b", "VSwitchId": "vb"}}
	have := []any{map[string]any{"ZoneId": "b", "VSwitchId": "vb", "NetworkInterfaceId": "eb"}, map[string]any{"ZoneId": "a", "VSwitchId": "va", "NetworkInterfaceId": "ea"}}
	c := cn.Change{Target: cn.ResourceRef{Kind: "tr-vpc-attachment"}, Action: "create", Parameters: map[string]any{"ZoneMappings": want}}
	for _, tc := range []struct {
		state string
		zones []any
		want  bool
	}{
		{"Attached", have, true}, {"Attaching", have, false}, {"Attached", have[:1], false}, {"Attached", []any{have[0], have[0]}, false},
	} {
		r := cn.Resource{State: tc.state, Fields: map[string]any{"zone_mappings": tc.zones}}
		handled, ok, err := networkObserved(t.Context(), nil, c, cn.CloudResult{}, &r)
		if !handled || ok != tc.want || err != nil {
			t.Fatalf("%+v: handled=%v verified=%v err=%v", tc, handled, ok, err)
		}
	}
}

func TestNetworkNATRouteSelection(t *testing.T) {
	route := map[string]any{"DestinationCidr": "0.0.0.0/0", "NextHopId": "ngw", "NextHopType": "NatGateway", "RouteTableId": "vtb-1"}
	other := map[string]any{"DestinationCidr": "0.0.0.0/0", "NextHopId": "ngw", "NextHopType": "NatGateway", "RouteTableId": "vtb-2"}
	c := cn.Change{Target: cn.ResourceRef{Kind: "nat-firewall", Region: "cn-hangzhou"}, Action: "switch", Parameters: map[string]any{"Switch": "open", "NatRouteEntryList": []any{route}}}
	for _, tc := range []struct {
		routes []any
		status string
		want   bool
	}{{[]any{other, route}, "diverted", true}, {[]any{other, route}, "diverting", false}, {[]any{other}, "diverted", false}, {nil, "diverted", false}} {
		p := New(networkFixture(func(_, region, method string, params map[string]any) (map[string]any, error) {
			if method != "DescribeSecurityProxyResources" || params["NatGatewayId"] != "ngw" {
				t.Fatal(method, params)
			}
			seen := clone(route)
			seen["DivertStatus"] = tc.status
			gw := map[string]any{"NatGatewayId": "ngw", "NatRouteEntryList": []any{seen}}
			net := map[string]any{"VpcId": "vpc", "NatGateways": []any{gw}}
			return map[string]any{"ResourceList": []any{map[string]any{"RegionNo": region, "VpcList": []any{net}}}}, nil
		}))
		r := cn.Resource{State: "normal", Fields: map[string]any{"nat_route_entry_list": tc.routes, "vpc_id": "vpc", "nat_gateway_id": "ngw"}}
		_, ok, err := networkObserved(t.Context(), p, c, cn.CloudResult{}, &r)
		if ok != tc.want || err != nil {
			t.Fatalf("%+v: verified=%v err=%v", tc, ok, err)
		}
	}
	c.Parameters["RouteAction"] = "divert"
	if err := validateNATSwitch(c.Target, c.Parameters); err == nil {
		t.Fatal("both switch and increment accepted")
	}
}

func TestNetworkRequestedIPv6AndNATBillingAreObserved(t *testing.T) {
	p := newProvider(nil, networkSpecs())
	for _, tc := range []struct {
		kind   string
		fields map[string]string
	}{
		{"vpc", map[string]string{"EnableIpv6": "ipv6_enabled"}},
		{"nat-gateway", map[string]string{"NatIp": "nat_private_ip", "VSwitchId": "vswitch_id", "InternetChargeType": "internet_charge_type"}},
		{"eip", map[string]string{"ISP": "isp"}},
		{"tr-peer-attachment", map[string]string{"CenBandwidthPackageId": "bandwidth_package_id"}},
	} {
		c := cn.Change{Target: cn.ResourceRef{Kind: tc.kind, Provider: "aliyun", Account: "a", Region: "cn-hangzhou", ID: "new"}, Action: "create"}
		spec, a, err := p.action(c)
		if err != nil {
			t.Fatal(err)
		}
		for param, field := range tc.fields {
			if a.Match[param] != field || spec.Fields[field] == "" {
				t.Fatalf("%s.%s lacks readback", tc.kind, param)
			}
		}
	}
	want := map[string]any{"IPv6CidrBlock": "2001:db8:1::/64", "IpVersion": "IPV6"}
	vpc := cn.Change{Target: cn.ResourceRef{Kind: "vpc"}, Action: "add-cidr", Parameters: want}
	observed := cn.Resource{Fields: map[string]any{"ipv6_cidrs": []any{map[string]any{"Ipv6CidrBlock": "2001:db8:1::/64"}}}}
	if err := validateNetworkCIDR(vpc.Target, want); err != nil {
		t.Fatal(err)
	}
	_, ok, _ := networkObserved(t.Context(), p, vpc, cn.CloudResult{}, &observed)
	if !ok {
		t.Fatal("IPv6 prefix not verified")
	}
	if err := validateNetworkCIDR(vpc.Target, map[string]any{"IpVersion": "IPV6"}); err == nil {
		t.Fatal("accepted auto-assigned CIDR with no readback identifier")
	}
}

func TestNetworkFirewallDetailRequiresConvergedFields(t *testing.T) {
	c := cn.Change{Target: cn.ResourceRef{Kind: "vpc-firewall", Account: "a", Region: "cn-hangzhou"}, Action: "create", Parameters: map[string]any{"FirewallVpcId": "vpc-1", "FirewallServiceZones": []any{"z-2", "z-1"}}}
	r := cn.Resource{Ref: cn.ResourceRef{Kind: "vpc-firewall", ID: "vfw-1"}}
	p := New(networkFixture(func(_, _, method string, params map[string]any) (map[string]any, error) {
		if method != "DescribeTrFirewallsV2Detail" || params["FirewallId"] != "vfw-1" {
			t.Fatalf("%s %v", method, params)
		}
		return map[string]any{"FirewallId": "vfw-1", "FirewallStatus": "Ready", "FirewallEniVpcId": "vpc-1", "FirewallServiceZones": []any{"z-1", "z-2"}}, nil
	}))
	_, verified, err := networkObserved(t.Context(), p, c, cn.CloudResult{}, &r)
	if !verified || err != nil {
		t.Fatal(verified, err)
	}
	c.Parameters["FirewallVpcId"] = "vpc-wrong"
	_, verified, err = networkObserved(t.Context(), p, c, cn.CloudResult{RequestID: "accepted"}, &r)
	if verified || err != nil {
		t.Fatal(verified, err)
	}
}

func TestNetworkAddressBookChecksNotesAndOperation(t *testing.T) {
	r := cn.Resource{Name: "db", Fields: map[string]any{"address_notes": []any{map[string]any{"Address": "192.0.2.0/24", "Note": "lab"}, map[string]any{"Address": "192.0.3.0/24", "Note": "other"}}}}
	for _, tc := range []struct {
		mode, list string
		want       bool
	}{{"Append", "192.0.2.0/24 lab", true}, {"Append", "192.0.2.0/24 wrong", false}, {"Cover", "192.0.2.0/24 lab", false}, {"Delete", "192.0.3.0/24", false}, {"Delete", "192.0.4.0/24", true}} {
		c := cn.Change{Parameters: map[string]any{"ModifyMode": tc.mode, "GroupName": "db", "AddressList": tc.list}}
		if got := networkAddressBook(c, &r); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestNetworkECMPReadbackChecksExactMemberWeights(t *testing.T) {
	c := cn.Change{Parameters: map[string]any{"NextHopList": []any{map[string]any{"NextHopId": "ri-1", "Weight": 1}, map[string]any{"NextHopId": "ri-2", "Weight": 2}}}}
	r := cn.Resource{Fields: map[string]any{"next_hops": []any{map[string]any{"NextHopId": "ri-2", "Weight": 2}, map[string]any{"NextHopId": "ri-1", "Weight": 1}}}}
	if !networkRouteCreated(c, &r) {
		t.Fatal("equivalent ECMP members not observed")
	}
	r.Fields["next_hops"].([]any)[0].(map[string]any)["Weight"] = 1
	if networkRouteCreated(c, &r) {
		t.Fatal("different weight certified")
	}
}
