package aliyun

import (
	"net/url"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func networkInputs(fields string) []string { return strings.Fields(fields) }

func networkSpecs() []Spec {
	specs := append(vpcNetworkSpecs(), cbnNetworkSpecs()...)
	specs = append(specs, cloudfwNetworkSpecs()...)
	for i := range specs {
		s := &specs[i]
		switch s.Kind {
		case "internet-firewall-asset":
			s.Variants = []map[string]any{{"IpVersion": "4"}, {"IpVersion": "6"}}
		case "internet-firewall-rule":
			s.Variants = []map[string]any{{"IpVersion": "4", "Direction": "in"}, {"IpVersion": "4", "Direction": "out"}, {"IpVersion": "6", "Direction": "in"}, {"IpVersion": "6", "Direction": "out"}}
		case "nat-firewall-rule", "vpc-firewall-rule", "vpc-firewall-diversion":
			s.Project = networkFirewallScope
		case "nat-gateway":
			s.Actions = append(s.Actions, Action{Name: "precheck-firewall", Product: "cloudfw", Method: "CreateNatFirewallPreCheck", Mode: "task", TargetParam: "NatGatewayId", RegionParam: "RegionNo", ResultID: "PreCheckId", Inputs: []string{"VpcId"}})
		case "nat-ip", "nat-ip-cidr":
			s.ParentApplies = func(r cn.Resource) bool { return strings.EqualFold(scalar(r.Fields["network_type"]), "intranet") }
		case "basic-cen-route":
			s.ParentParam = ""
			s.ParentApplies = func(r cn.Resource) bool { return strings.EqualFold(scalar(r.Fields["type"]), "Basic") }
			s.ParentQuery = func(r cn.Resource) map[string]any { return map[string]any{"CenId": scalar(r.Fields["cen_id"])} }
		case "tr-route-table":
			s.ParentApplies = func(r cn.Resource) bool { return strings.EqualFold(scalar(r.Fields["type"]), "Enterprise") }
		}
		for j := range s.Actions {
			a := &s.Actions[j]
			if a.Validate == nil {
				a.Validate = networkTaskValidation(s.Kind, a.Name)
			}
			switch {
			case s.Kind == "vpc-firewall" && a.Name == "create":
				a.Validate = validateTransitFirewallCreate
			case s.Kind == "vpc-firewall-diversion" && a.Name == "create":
				a.Validate = validateTransitFirewallPolicy
			case s.Kind == "route-entry" && a.Name == "create":
				a.Validate = validateNetworkHops
			case s.Kind == "vpc" && (a.Name == "add-cidr" || a.Name == "remove-cidr"):
				a.Validate = validateNetworkCIDR
			case s.Kind == "firewall-address-book" && a.Name == "change-addresses":
				a.Validate = validateNetworkBook
			case s.Kind == "nat-firewall" && a.Name == "create":
				a.Validate = validateNATCreation
			case s.Kind == "internet-firewall-asset":
				a.TargetQuery = func(ref cn.ResourceRef) (map[string]any, error) {
					return map[string]any{"IpaddrList": []string{ref.ID}}, nil
				}
			case s.Kind == "basic-cen-firewall" && a.Name == "delete":
				a.TargetQuery = func(ref cn.ResourceRef) (map[string]any, error) {
					return map[string]any{"VpcFirewallIdList": []string{ref.ID}}, nil
				}
			}
		}
	}
	return specs
}

func networkRelation(from cn.ResourceRef, kind, id, account, region, relation string) []cn.Relation {
	if id == "" {
		return nil
	}
	to := from
	to.Kind = kind
	to.ID = id
	if account != "" {
		to.Account = account
	}
	if region != "" {
		to.Region = region
	}
	return []cn.Relation{{From: from, To: to, Kind: relation}}
}

func networkHopKind(t string) string {
	switch strings.ToLower(t) {
	case "natgateway", "ngw":
		return "nat-gateway"
	case "networkinterface", "eni":
		return "network-interface"
	case "instance", "ecsinstance", "ecs":
		return "compute-instance"
	case "routerinterface":
		return "router-interface"
	case "cen", "ceninstance":
		return "cen"
	case "vpn", "vpngateway":
		return "vpn-gateway"
	case "havip":
		return "high-availability-ip"
	case "transitrouter":
		return "transit-router"
	case "attachment":
		return "tr-vpc-attachment"
	case "ipv4gateway":
		return "ipv4-gateway"
	case "ipv6gateway":
		return "ipv6-gateway"
	case "gatewayendpoint":
		return "gateway-endpoint"
	case "ecr":
		return "express-connect-router"
	case "slbinstance", "slb":
		return "clb"
	case "alb", "albinstance":
		return "alb"
	case "nlb", "nlbinstance":
		return "nlb"
	default:
		return ""
	}
}

func networkRouteHops(r *cn.Resource, parent *cn.Resource, row map[string]any) []cn.Relation {
	hops, _ := r.Fields["next_hops"].([]any)
	var result []cn.Relation
	for _, h := range hops {
		m, _ := h.(map[string]any)
		k := networkHopKind(scalar(m["NextHopType"]))
		if k == "" {
			continue
		}
		rels := networkRelation(r.Ref, k, scalar(m["NextHopId"]), "", scalar(m["NextHopRegionId"]), "next-hop")
		if k == "cen" && len(rels) > 0 {
			rels[0].To.Region = ""
		}
		result = append(result, rels...)
	}
	return result
}

func networkEIPTarget(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	kind := networkHopKind(scalar(r.Fields["instance_type"]))
	if kind == "" {
		return nil
	}
	return networkRelation(r.Ref, kind, scalar(r.Fields["instance_id"]), "", scalar(r.Fields["instance_region_id"]), "bound-to")
}

func networkAttachedVPC(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	owner, region := scalar(r.Fields["vpc_owner_id"]), scalar(r.Fields["vpc_region_id"])
	rels := networkRelation(r.Ref, "vpc", scalar(r.Fields["vpc_id"]), owner, region, "connects")
	zones, _ := r.Fields["zone_mappings"].([]any)
	for _, z := range zones {
		m, _ := z.(map[string]any)
		rels = append(rels, networkRelation(r.Ref, "vswitch", scalar(m["VSwitchId"]), owner, region, "uses-vswitch")...)
	}
	return rels
}

func networkAttachedPeer(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	return networkRelation(r.Ref, "transit-router", scalar(r.Fields["peer_transit_router_id"]), scalar(r.Fields["peer_transit_router_owner_id"]), scalar(r.Fields["peer_transit_router_region_id"]), "connects")
}

func networkTRBinding(r *cn.Resource, parent *cn.Resource, _ map[string]any) []cn.Relation {
	if parent == nil {
		return nil
	}
	var kind string
	switch strings.ToLower(scalar(r.Fields["resource_type"])) {
	case "vpc":
		kind = "tr-vpc-attachment"
	case "peering", "peer", "tr", "transitrouter":
		kind = "tr-peer-attachment"
	case "vbr":
		kind = "tr-vbr-attachment"
	case "vpn":
		kind = "tr-vpn-attachment"
	default:
		return nil
	}
	attachment := r.Ref
	attachment.Kind = kind
	attachment.ID = scalar(r.Fields["transit_router_attachment_id"])
	relation := "uses-route-table"
	if r.Ref.Kind == "tr-propagation" {
		relation = "propagates-to"
	}
	return []cn.Relation{{From: attachment, To: parent.Ref, Kind: relation}, {From: r.Ref, To: attachment, Kind: "belongs-to-attachment"}}
}

func networkTRRoute(r *cn.Resource, parent *cn.Resource, row map[string]any) []cn.Relation {
	if parent == nil {
		return nil
	}
	r.Fields["route_table_id"] = parent.Ref.ID
	if r.Ref.ID == "" {
		// Learned routes do not necessarily have a managed route-entry ID.
		if cidr := scalar(r.Fields["destination_cidr_block"]); cidr != "" {
			r.Ref.ID = "learned:" + ids(map[string]any{"table": parent.Ref.ID, "prefix": cidr, "origin": withDefault(scalar(row["TransitRouterRouteEntryOriginResourceId"]), "-"), "hop": withDefault(scalar(r.Fields["next_hop_id"]), "-")}, "table,prefix,origin,hop")
		}
	}
	return nil
}

func networkNATGroup(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	return networkRelation(r.Ref, "nat-gateway", r.Ref.ID, "", scalar(r.Fields["region_no"]), "protects")
}

func networkNATFirewall(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	owner := scalar(r.Fields["member_uid"])
	var result []cn.Relation
	for _, l := range []struct{ key, kind, edge string }{
		{"nat_gateway_id", "nat-gateway", "protects"}, {"vpc_id", "vpc", "member-of"},
		{"proxy_network_interface_id", "network-interface", "diverts-to"},
		{"proxy_route_table_id", "route-table", "manages"}, {"proxy_vswitch_id", "vswitch", "manages"},
	} {
		result = append(result, networkRelation(r.Ref, l.kind, scalar(r.Fields[l.key]), owner, r.Ref.Region, l.edge)...)
	}
	return result
}

func networkVPCGrant(r *cn.Resource, parent *cn.Resource, _ map[string]any) []cn.Relation {
	if parent != nil {
		r.Ref.ID = url.QueryEscape(parent.Ref.ID) + "|" + r.Ref.ID
		r.Fields["vpc_id"] = parent.Ref.ID
	}
	cen := r.Ref
	cen.Region = ""
	cen.Kind = "cen"
	cen.ID = scalar(r.Fields["cen_instance_id"])
	cen.Account = scalar(r.Fields["cen_owner_id"])
	if cen.ID != "" && cen.Account != "" {
		return []cn.Relation{{From: r.Ref, To: cen, Kind: "grants-to"}}
	}
	return nil
}

func networkCENGrant(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	return networkRelation(r.Ref, "vpc", scalar(r.Fields["child_instance_id"]), scalar(r.Fields["child_instance_owner_id"]), scalar(r.Fields["child_instance_region_id"]), "authorizes")
}

func networkBasicRoute(r *cn.Resource, parent *cn.Resource, _ map[string]any) []cn.Relation {
	if parent == nil {
		return nil
	}
	// Basic TR route entries lack native IDs. Bind a route to its TR and source;
	// equal prefixes from different sources are separate observations.
	r.Ref.ID = ids(map[string]any{"tr": parent.Ref.ID, "prefix": r.Fields["destination_cidr_block"], "type": r.Fields["type"], "hop": withDefault(scalar(r.Fields["next_hop_instance_id"]), "-")}, "tr,prefix,type,hop")
	r.Fields["transit_router_id"] = parent.Ref.ID
	return nil
}

func networkHybridAttachment(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
	prefix, kind := "vbr", "vbr"
	if r.Ref.Kind == "tr-vpn-attachment" {
		prefix, kind = "vpn", "vpn-connection"
	}
	return networkRelation(r.Ref, kind, scalar(r.Fields[prefix+"_id"]), scalar(r.Fields[prefix+"_owner_id"]), scalar(r.Fields[prefix+"_region_id"]), "connects")
}
