package aliyun

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

// networkList issues a scoped, fully paginated read. The caller checks the error
// before using any rows, so a failed page never establishes absence.
func networkList(ctx context.Context, p *Provider, ref cn.ResourceRef, kind string, filters map[string]any) ([]cn.Resource, error) {
	s := p.byKind[kind]
	s.Defaults = clone(s.Defaults)
	maps.Copy(s.Defaults, filters)
	var rows []cn.Resource
	err := p.read(ctx, s, ref.Account, ref.Region, nil, func(r cn.Resource, _ []cn.Relation) error { rows = append(rows, r); return nil })
	sort.Slice(rows, func(i, j int) bool { return rows[i].Ref.ID < rows[j].Ref.ID })
	return rows, err
}

func requireNoNetworkRows(ctx context.Context, p *Provider, ref cn.ResourceRef, kind string, filters map[string]any, skip func(cn.Resource) bool) error {
	rows, err := networkList(ctx, p, ref, kind, filters)
	if err != nil {
		return fmt.Errorf("cannot verify %s dependencies: %w", kind, err)
	}
	var blocked []string
	for _, r := range rows {
		if skip == nil || !skip(r) {
			blocked = append(blocked, r.Ref.ID)
		}
	}
	if len(blocked) > 0 {
		return fmt.Errorf("%s %s still references %s: %s", ref.Kind, ref.ID, kind, strings.Join(blocked, ", "))
	}
	return nil
}

func networkGuard(ctx context.Context, p *Provider, c cn.Change, s Spec, a Action, r *cn.Resource) (guardEvidence, error) {
	if s.Product != "vpc" && s.Product != "cbn" && s.Product != "cloudfw" {
		return guardEvidence{}, nil
	}
	if r != nil {
		if err := validateNetworkTarget(ctx, p, c, s, a, r); err != nil {
			return guardEvidence{}, err
		}
	}
	if s.Kind == "tr-vpc-attachment" && a.Mode == "create" {
		return guardAttachmentGrant(ctx, p, c)
	}

	if s.Kind == "nat-firewall" && (c.Action == "create" || c.Action == "switch" && strings.EqualFold(scalar(c.Parameters["Switch"]), "open")) {
		return guardNATFirewallRoutes(ctx, p, c, r)
	}
	return guardEvidence{}, nil
}

func validateNetworkTarget(ctx context.Context, p *Provider, c cn.Change, s Spec, a Action, r *cn.Resource) error {
	if err := validateNetworkIdentity(c, s, r); err != nil {
		return err
	}
	if err := validateNetworkProtection(s, a, r); err != nil {
		return err
	}
	// Scope parameters required by some write APIs must name the observed
	// container, regardless of who supplied the native ID.
	for parameter, field := range map[string]string{"RouteTableId": "route_table_id", "SnatTableId": "snat_table_id", "ForwardTableId": "forward_table_id", "NatGatewayId": "nat_gateway_id", "TransitRouterRouteTableId": "route_table_id", "CenId": "cen_id", "Direction": "direction", "InstanceId": "instance_id"} {
		given := scalar(c.Parameters[parameter])
		actual := scalar(r.Fields[field])
		if given != "" && actual != "" && given != actual && !(s.Kind == "eip" && c.Action == "associate") {
			return fmt.Errorf("%s does not match the observed %s", parameter, r.Ref.Kind)
		}
	}
	if a.Mode == "delete" {
		if err := networkDeleteDependencies(ctx, p, r); err != nil {
			return err
		}
	}
	return nil
}

func validateNetworkIdentity(c cn.Change, s Spec, r *cn.Resource) error {
	if s.Kind == "vpc-firewall-rule" && c.Action == "reorder" && c.Parameters["OldOrder"] != nil && !equivalent(c.Parameters["OldOrder"], r.Fields["order"]) {
		return errors.New("OldOrder does not match the observed policy priority")
	}
	if s.Kind == "internet-firewall-asset" && c.Parameters["IpVersion"] != nil && !equivalent(c.Parameters["IpVersion"], r.Fields["ip_version"]) {
		return errors.New("IpVersion does not match the selected asset")
	}
	if s.Kind == "eip" && c.Action == "disassociate" {
		for param, key := range map[string]string{"InstanceId": "instance_id", "InstanceType": "instance_type", "PrivateIpAddress": "private_ip_address"} {
			if v, ok := c.Parameters[param]; ok && !equivalent(v, r.Fields[key]) {
				return fmt.Errorf("%s differs from the existing EIP attachment", param)
			}
		}
	}
	if s.Kind == "nat-ip-cidr" && c.Action != "create" {
		if scalar(c.Parameters["NatGatewayId"]) == "" || scalar(c.Parameters["NatGatewayId"]) != scalar(r.Fields["nat_gateway_id"]) ||
			scalar(c.Parameters["NatIpCidr"]) == "" || scalar(c.Parameters["NatIpCidr"]) != scalar(r.Fields["nat_ip_cidr"]) {
			return errors.New("expected the observed NatGatewayId and NatIpCidr for the selected address block")
		}
	}
	if s.Kind == "nat-gateway" && c.Action == "precheck-firewall" {
		if scalar(c.Parameters["VpcId"]) == "" || scalar(c.Parameters["VpcId"]) != scalar(r.Fields["vpc_id"]) {
			return errors.New("VpcId must identify the NAT gateway's VPC")
		}
	}
	return nil
}

func validateNetworkProtection(s Spec, a Action, r *cn.Resource) error {
	if a.Mode == "delete" && (scalar(r.Fields["deletion_protection"]) == "true" || scalar(r.Fields["is_default"]) == "true" && (s.Kind == "nat-ip" || s.Kind == "nat-ip-cidr")) {
		return errors.New("resource has deletion protection or is a provider-managed default")
	}
	if s.Kind == "route-entry" && (scalar(r.Fields["type"]) != "Custom" || scalar(r.Fields["service_type"]) != "") {
		return errors.New("route entry must be custom and user-managed")
	}
	if s.Kind == "tr-route-entry" && (strings.HasPrefix(r.Ref.ID, "learned:") || !strings.EqualFold(scalar(r.Fields["route_type"]), "Static")) {
		return errors.New("only user-defined static transit routes can be changed")
	}
	if s.Kind == "route-table" && a.Mode == "delete" && strings.EqualFold(scalar(r.Fields["route_table_type"]), "System") {
		return errors.New("system route tables cannot be deleted")
	}
	if s.Kind == "tr-route-table" && a.Mode == "delete" && strings.EqualFold(scalar(r.Fields["transit_router_route_table_type"]), "System") {
		return errors.New("system transit route tables cannot be deleted")
	}
	if s.Kind == "nat-firewall" && a.Mode == "delete" && !strings.EqualFold(r.State, "closed") {
		return errors.New("close and verify the NAT firewall before deletion")
	}
	if s.Kind == "firewall-address-book" && a.Mode == "delete" && scalar(r.Fields["reference_count"]) != "" && scalar(r.Fields["reference_count"]) != "0" {
		return errors.New("firewall policies still reference the address book")
	}
	if s.Kind == "eip" && a.Mode == "delete" && scalar(r.Fields["instance_id"]) != "" {
		return fmt.Errorf("EIP remains bound to %s", r.Fields["instance_id"])
	}
	return nil
}

func guardAttachmentGrant(ctx context.Context, p *Provider, c cn.Change) (guardEvidence, error) {
	owner := scalar(c.Parameters["VpcOwnerId"])
	if owner != "" && owner != c.Target.Account {
		router := c.Target
		router.Kind = "transit-router"
		router.ID = scalar(c.Parameters["TransitRouterId"])
		tr, found, err := p.lookup(ctx, router)
		if err != nil {
			return guardEvidence{}, err
		}
		if !found {
			return guardEvidence{}, errors.New("transit router not visible in target account")
		}
		grantRef := c.Target
		grantRef.Region = ""
		cen := scalar(tr.Fields["cen_id"])
		vpc := scalar(c.Parameters["VpcId"])
		grants, err := networkList(ctx, p, grantRef, "cen-vpc-grant", map[string]any{"CenId": cen, "ChildInstanceId": vpc, "ChildInstanceOwnerId": owner})
		if err != nil {
			return guardEvidence{}, err
		}
		for _, grant := range grants {
			if scalar(grant.Fields["cen_id"]) == cen && scalar(grant.Fields["child_instance_id"]) == vpc && scalar(grant.Fields["child_instance_owner_id"]) == owner {
				return guardEvidence{grant}, nil
			}
		}
		return guardEvidence{}, errors.New("cross-account VPC grant to the target CEN has not been observed")
	}
	return guardEvidence{}, nil
}

func guardNATFirewallRoutes(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (guardEvidence, error) {
	target := scalar(c.Parameters["NatGatewayId"])
	vpc := scalar(c.Parameters["VpcId"])
	if r != nil {
		target = scalar(r.Fields["nat_gateway_id"])
		vpc = scalar(r.Fields["vpc_id"])
	}
	e, err := checkNATFirewall(ctx, p, c.Target, target, vpc)
	if err != nil {
		return guardEvidence{}, err
	}
	if routes := c.Parameters["NatRouteEntryList"]; routes != nil {
		// The set of selected defaults must belong to this NAT gateway at plan
		// and apply. Checking only that some table points at it is insufficient.
		valid := make([]map[string]any, 0, len(e.RouteTables))
		for _, id := range e.RouteTables {
			valid = append(valid, map[string]any{"RouteTableId": id, "DestinationCidr": "0.0.0.0/0", "NextHopType": "NatGateway", "NextHopId": target})
		}
		if !networkSetObserved(routes, valid, true, false, natRouteFields...) {
			return guardEvidence{}, errors.New("selected routes must be observed IPv4 default routes to this NAT gateway")
		}
	}
	return guardEvidence{e}, nil
}

func networkDeleteDependencies(ctx context.Context, p *Provider, r *cn.Resource) error {
	ref := r.Ref
	check := func(kind, key string) error {
		return requireNoNetworkRows(ctx, p, ref, kind, map[string]any{key: ref.ID}, nil)
	}
	switch ref.Kind {
	case "vpc":
		if err := check("vswitch", "VpcId"); err != nil {
			return err
		}
		if err := check("nat-gateway", "VpcId"); err != nil {
			return err
		}
		if err := check("tr-vpc-attachment", "VpcId"); err != nil {
			return err
		}
		return requireNoNetworkRows(ctx, p, ref, "route-table", map[string]any{"VpcId": ref.ID}, func(t cn.Resource) bool { return strings.EqualFold(scalar(t.Fields["route_table_type"]), "System") })
	case "route-table":
		return check("vswitch", "RouteTableId")
	case "nat-gateway":
		if err := check("snat-rule", "NatGatewayId"); err != nil {
			return err
		}
		if err := check("dnat-rule", "NatGatewayId"); err != nil {
			return err
		}
		return check("eip", "AssociatedInstanceId")
	case "cen":
		// CBN accepts a CEN alone to enumerate all of its regional routers.
		s := p.byKind["transit-router"]
		s.RegionParam = ""
		s.Defaults = map[string]any{"CenId": ref.ID}
		var ids []string
		if err := p.read(ctx, s, ref.Account, "", nil, func(row cn.Resource, _ []cn.Relation) error { ids = append(ids, row.Ref.ID); return nil }); err != nil {
			return err
		}
		if len(ids) > 0 {
			return fmt.Errorf("CEN still contains transit routers: %s", strings.Join(ids, ", "))
		}
	case "transit-router":
		if err := check("tr-vpc-attachment", "TransitRouterId"); err != nil {
			return err
		}
		return check("tr-peer-attachment", "TransitRouterId")
	case "tr-route-table":
		if err := check("tr-association", "TransitRouterRouteTableId"); err != nil {
			return err
		}
		return check("tr-propagation", "TransitRouterRouteTableId")
	}
	return nil
}

type networkFirewallEvidence struct {
	Gateway, VPC                   string
	EIPs, SourceRules, RouteTables []string
}

func checkNATFirewall(ctx context.Context, p *Provider, ref cn.ResourceRef, gateway, vpc string) (*networkFirewallEvidence, error) {
	if gateway == "" || vpc == "" {
		return nil, errors.New("opening a NAT firewall requires a known NAT gateway and VPC")
	}
	rows, err := networkList(ctx, p, ref, "nat-gateway", map[string]any{"NatGatewayId": gateway})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].Ref.ID != gateway {
		return nil, errors.New("NAT gateway not found in this account and region")
	}
	gw := rows[0]
	if !strings.EqualFold(scalar(gw.Fields["network_type"]), "internet") || scalar(gw.Fields["vpc_id"]) != vpc {
		return nil, errors.New("NAT firewall requires an Internet NAT gateway in its target VPC")
	}
	e := networkFirewallEvidence{Gateway: gateway, VPC: vpc}
	addresses, _ := gw.Fields["ip_bindings"].([]any)
	for _, entry := range addresses {
		m, _ := entry.(map[string]any)
		if id := scalar(m["AllocationId"]); id != "" {
			e.EIPs = append(e.EIPs, id)
		}
	}
	if len(e.EIPs) < 1 || len(e.EIPs) > 20 {
		return nil, fmt.Errorf("NAT firewall needs 1–20 EIPs; found %d", len(e.EIPs))
	}
	filter := map[string]any{"NatGatewayId": gateway}
	if err = requireNoNetworkRows(ctx, p, ref, "dnat-rule", filter, nil); err != nil {
		return nil, err
	}
	snat, err := networkList(ctx, p, ref, "snat-rule", filter)
	if err != nil {
		return nil, err
	}
	for _, r := range snat {
		e.SourceRules = append(e.SourceRules, r.Ref.ID)
	}
	if len(e.SourceRules) == 0 {
		return nil, errors.New("NAT firewall requires existing SNAT rules")
	}
	tables, err := networkList(ctx, p, ref, "route-table", map[string]any{"VpcId": vpc})
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		routes, err := networkList(ctx, p, ref, "route-entry", map[string]any{"RouteTableId": t.Ref.ID, "DestinationCidrBlock": "0.0.0.0/0"})
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			if scalar(r.Fields["destination_cidr_block"]) == "0.0.0.0/0" && hasNetworkHop(&r, gateway, "NatGateway") {
				e.RouteTables = append(e.RouteTables, t.Ref.ID)
				break
			}
		}
	}
	if len(e.RouteTables) == 0 {
		return nil, errors.New("no IPv4 default route in this VPC forwards to the requested NAT gateway")
	}
	sort.Strings(e.EIPs)
	return &e, nil
}

func hasNetworkHop(r *cn.Resource, id, kind string) bool {
	hops, _ := r.Fields["next_hops"].([]any)
	for _, v := range hops {
		h, _ := v.(map[string]any)
		if scalar(h["NextHopId"]) == id && (kind == "" || strings.EqualFold(scalar(h["NextHopType"]), kind)) && scalar(h["Enabled"]) != "0" {
			return true
		}
	}
	return false
}

var natRouteFields = []string{"RouteTableId", "DestinationCidr", "NextHopType", "NextHopId"}

func validateNATSwitch(_ cn.ResourceRef, params map[string]any) error {
	sw := scalar(params["Switch"])
	increment := scalar(params["RouteAction"])
	switch {
	case increment != "":
		if sw != "" || increment != "divert" && increment != "undivert" {
			return errors.New("RouteAction requires divert or undivert, and is mutually exclusive with Switch")
		}
		if keys, ok := networkRows(params["NatRouteEntryList"], natRouteFields...); !ok || len(keys) == 0 {
			return errors.New("an incremental NAT switch requires a complete route selection")
		}
	case sw != "open" && sw != "close":
		return errors.New("NAT firewall Switch requires open or close")
	}
	return nil
}

// networkRows identifies each requested table/zone independently of list order
// and fields added by the cloud (for example a newly created interface ID).
func networkRows(v any, fields ...string) (map[string]bool, bool) {
	var rows []map[string]any
	switch list := v.(type) {
	case []map[string]any:
		rows = list
	case []any:
		for _, item := range list {
			row, ok := item.(map[string]any)
			if !ok {
				return nil, false
			}
			rows = append(rows, row)
		}
	default:
		return nil, false
	}
	keys := make(map[string]bool, len(rows))
	for _, row := range rows {
		parts := make([]string, 0, len(fields))
		for _, field := range fields {
			value := scalar(row[field])
			if value == "" || strings.ContainsRune(value, 0) {
				return nil, false
			}
			parts = append(parts, value)
		}
		k := strings.Join(parts, "\x00")
		if keys[k] {
			return nil, false
		}
		keys[k] = true
	}
	return keys, true
}

func networkSetObserved(given, observed any, present, exact bool, fields ...string) bool {
	want, ok := networkRows(given, fields...)
	if !ok || len(want) == 0 {
		return false
	}
	got, ok := networkRows(observed, fields...)
	if !ok || exact && len(want) != len(got) {
		return false
	}
	for key := range want {
		if got[key] != present {
			return false
		}
	}
	return true
}

func networkObserved(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	if r == nil {
		return false, false, nil
	}
	switch c.Target.Kind {
	case "nat-gateway":
		return observeGatewayPrecheck(ctx, p, c, result)
	case "tr-vpc-attachment":
		return observeRouterAttachment(c, r)
	case "route-table":
		return observeRouteTable(ctx, p, c)
	case "route-entry":
		if c.Action == "create" {
			return true, networkRouteCreated(c, r), nil
		}
		if c.Action == "change-next-hop" {
			return true, hasNetworkHop(r, scalar(c.Parameters["NewNextHopId"]), scalar(c.Parameters["NewNextHopType"])), nil
		}
	case "vpc":
		return observeVPCChange(ctx, p, c, r)
	case "eip":
		if c.Action == "disassociate" {
			return true, strings.EqualFold(r.State, "Available") && scalar(r.Fields["instance_id"]) == "", nil
		}
	case "internet-firewall-asset":
		if c.Action == "enable" || c.Action == "disable" {
			return true, (c.Action == "enable" && r.State == "open") || (c.Action == "disable" && r.State == "closed"), nil
		}
	case "vpc-firewall-diversion":
		return observeFirewallDiversion(c, r)
	case "vpc-firewall-rule":
		if c.Action == "reorder" {
			return true, equivalent(c.Parameters["NewOrder"], r.Fields["order"]), nil
		}
	case "cen-route-policy":
		return observeCENRoutePolicy(c, r)
	case "basic-cen-firewall", "vpc-firewall":
		return observeVPCFirewall(ctx, p, c, r)
	case "firewall-address-book":
		if c.Action == "change-addresses" || c.Action == "create" && c.Parameters["AddressList"] != nil {
			return true, networkAddressBook(c, r), nil
		}
	case "nat-firewall":
		return observeNATFirewall(ctx, p, c, r)
	case "tr-route-table":
		return observeTransitTable(ctx, p, c)
	}
	return false, false, nil
}

func observeCENRoutePolicy(c cn.Change, r *cn.Resource) (bool, bool, error) {
	if c.Action == "create" {
		for key, field := range map[string]string{"DestinationCidrBlocks": "destination_cidrs", "SourceInstanceIds": "source_instances"} {
			if v, ok := c.Parameters[key]; ok && !sameNetworkSet(v, r.Fields[field]) {
				return true, false, nil
			}
		}
		return true, true, nil
	}
	return false, false, nil
}

func observeVPCFirewall(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, bool, error) {
	if c.Action == "create" {
		ok, err := networkFirewallDetails(ctx, p, c, r)
		return true, ok, err
	}
	if c.Target.Kind == "basic-cen-firewall" && c.Action == "switch" {
		sw := scalar(c.Parameters["FirewallSwitch"])
		return true, sw == "open" && r.State == "opened" || sw == "close" && r.State == "closed", nil
	}
	return false, false, nil
}

func observeGatewayPrecheck(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult) (bool, bool, error) {
	if c.Action == "precheck-firewall" {
		if result.ResourceID == "" || result.SubmittedAt.IsZero() {
			return true, false, nil
		}
		body, err := p.caller.Call(ctx, "cloudfw", c.Target.Account, c.Target.Region, "DescribeNatFirewallPrecheckDetail", map[string]any{"NatGatewayId": c.Target.ID, "RegionNo": c.Target.Region})
		if err != nil {
			return true, false, err
		}
		if scalar(body["IsFound"]) != "true" {
			return true, false, nil
		}
		d, _ := body["PrecheckDetail"].(map[string]any)
		if !precheckAfter(scalar(d["PrecheckTimestamp"]), result.SubmittedAt.Unix()) || scalar(d["RegionNo"]) != c.Target.Region {
			return true, false, nil
		}
		switch scalar(d["PrecheckStatus"]) {
		case "passed":
			return true, true, nil
		case "failed":
			return true, false, errors.New("cloud NAT firewall precheck failed")
		default:
			return true, false, nil
		}
	}
	return false, false, nil
}

func observeRouterAttachment(c cn.Change, r *cn.Resource) (bool, bool, error) {
	zoneFields := []string{"ZoneId", "VSwitchId"}
	switch c.Action {
	case "create":
		return true, r.State == "Attached" && networkSetObserved(c.Parameters["ZoneMappings"], r.Fields["zone_mappings"], true, true, zoneFields...), nil
	case "change-zones":
		add, remove := c.Parameters["AddZoneMappings"], c.Parameters["RemoveZoneMappings"]
		verified := r.State == "Attached" && (add != nil || remove != nil)
		if add != nil {
			verified = verified && networkSetObserved(add, r.Fields["zone_mappings"], true, false, zoneFields...)
		}
		if remove != nil {
			verified = verified && networkSetObserved(remove, r.Fields["zone_mappings"], false, false, zoneFields...)
		}
		return true, verified, nil
	}
	return false, false, nil
}

func observeRouteTable(ctx context.Context, p *Provider, c cn.Change) (bool, bool, error) {
	if c.Action == "associate" || c.Action == "disassociate" {
		id := scalar(c.Parameters["VSwitchId"])
		if id == "" {
			return true, false, nil
		}
		rows, err := networkList(ctx, p, c.Target, "vswitch", map[string]any{"VSwitchId": id})
		if err != nil {
			return true, false, err
		}
		if len(rows) != 1 || rows[0].Ref.ID != id {
			return true, false, nil
		}
		table := scalar(rows[0].Fields["route_table_id"])
		return true, table != "" && (table == c.Target.ID) == (c.Action == "associate"), nil
	}
	return false, false, nil
}

func observeVPCChange(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, bool, error) {
	if c.Action == "grant-cen" || c.Action == "revoke-cen" {
		id, owner := scalar(c.Parameters["CenId"]), scalar(c.Parameters["CenOwnerId"])
		if id == "" || owner == "" || !strings.EqualFold(scalar(c.Parameters["InstanceType"]), "VPC") {
			return true, false, errors.New("VPC grant requires a CEN ID, owner and VPC instance type")
		}
		grants, err := networkList(ctx, p, c.Target, "vpc-cen-grant", map[string]any{"InstanceId": c.Target.ID})
		if err != nil {
			return true, false, err
		}
		granted := slices.ContainsFunc(grants, func(g cn.Resource) bool {
			return scalar(g.Fields["cen_owner_id"]) == owner && scalar(g.Fields["cen_instance_id"]) == id
		})
		return true, granted == (c.Action == "grant-cen"), nil
	}

	if c.Action == "add-cidr" || c.Action == "remove-cidr" {
		want := scalar(c.Parameters["SecondaryCidrBlock"])
		var blocks []string
		if want != "" {
			var ok bool
			blocks, ok = networkListStrings(r.Fields["secondary_cidrs"])
			if !ok {
				return true, false, nil
			}
		} else {
			want = scalar(c.Parameters["IPv6CidrBlock"])
			rows, ok := r.Fields["ipv6_cidrs"].([]any)
			if !ok {
				return true, false, nil
			}
			for _, row := range rows {
				m, ok := row.(map[string]any)
				if !ok || scalar(m["Ipv6CidrBlock"]) == "" {
					return true, false, nil
				}
				blocks = append(blocks, scalar(m["Ipv6CidrBlock"]))
			}
		}
		return true, slices.Contains(blocks, want) == (c.Action == "add-cidr"), nil
	}
	return false, false, nil
}

func observeFirewallDiversion(c cn.Change, r *cn.Resource) (bool, bool, error) {
	if c.Action == "create" || c.Action == "update" {
		for param, key := range map[string]string{"SrcCandidateList": "src_candidate_list", "DestCandidateList": "dest_candidate_list"} {
			if v, given := c.Parameters[param]; given {
				want, ok := networkRows(v, "CandidateId", "CandidateType")
				if !ok {
					return true, false, nil
				}
				have, ok := networkRows(r.Fields[key], "CandidateId", "CandidateType")
				if !ok || len(want) != len(have) {
					return true, false, nil
				}
				for member := range want {
					if !have[member] {
						return true, false, nil
					}
				}
			}
		}
		return true, true, nil
	}
	return false, false, nil
}

func observeNATFirewall(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, bool, error) {
	if c.Action == "create" {
		ok, err := networkNATCreated(ctx, p, c, r)
		return true, ok, err
	}
	if c.Action == "switch" {
		sw := scalar(c.Parameters["Switch"])
		if sw == "close" && r.State != "closed" || sw != "close" && r.State != "normal" {
			return true, false, nil
		}
		action := scalar(c.Parameters["RouteAction"])
		if routes := c.Parameters["NatRouteEntryList"]; routes != nil {
			status := "diverted"
			if action == "undivert" || sw == "close" {
				status = "undiverted"
			}
			if status == "diverted" && !networkSetObserved(routes, r.Fields["nat_route_entry_list"], true, false, natRouteFields...) {
				return true, false, nil
			}
			ok, err := networkDiversionObserved(ctx, p, c, r, routes, status)
			return true, ok, err
		}
		return true, sw == "open" || sw == "close", nil
	}
	return false, false, nil
}

func observeTransitTable(ctx context.Context, p *Provider, c cn.Change) (bool, bool, error) {
	var kind string
	enabled := false
	switch c.Action {
	case "associate", "replace-association":
		kind = "tr-association"
		enabled = true
	case "disassociate":
		kind = "tr-association"
	case "enable-propagation":
		kind = "tr-propagation"
		enabled = true
	case "disable-propagation":
		kind = "tr-propagation"
	default:
		return false, false, nil
	}
	id := scalar(c.Parameters["TransitRouterAttachmentId"])
	if id == "" {
		return true, false, nil
	}
	rows, err := networkList(ctx, p, c.Target, kind, map[string]any{"TransitRouterRouteTableId": c.Target.ID, "TransitRouterAttachmentId": id})
	if err != nil {
		return true, false, err
	}
	for _, row := range rows {
		if scalar(row.Fields["transit_router_attachment_id"]) == id && scalar(row.Fields["transit_router_route_table_id"]) == c.Target.ID {
			return true, enabled && (strings.EqualFold(row.State, "Active") || strings.EqualFold(row.State, "Associated")), nil
		}
	}
	return true, !enabled, nil
}

// networkLocks accounts for write collisions between different resource kinds,
// notably a NAT firewall rewrite racing a NAT rule or VPC route change.
func networkLocks(c cn.Change) []cn.ResourceRef {
	add := func(kind, id string) cn.ResourceRef { ref := c.Target; ref.Kind, ref.ID = kind, id; return ref }
	var refs []cn.ResourceRef
	switch c.Target.Kind {
	case "nat-gateway", "eip", "snat-rule", "dnat-rule", "nat-firewall", "route-table", "route-entry", "nat-ip", "nat-ip-cidr":
		// A rule/route identifier alone cannot identify its NAT gateway. Use one
		// writer for this routing domain until the account exposes every parent.
		refs = append(refs, add("nat-gateway", "@routing-changes"))
	case "internet-firewall-rule", "nat-firewall-rule", "vpc-firewall-rule":
		container := scalar(c.Parameters["VpcFirewallId"])
		if container == "" {
			container = scalar(c.Parameters["NatGatewayId"])
		}
		if container == "" {
			container = "@rules"
		}
		refs = append(refs, add(c.Target.Kind, "@order/"+container))
	}
	if vsw := scalar(c.Parameters["VSwitchId"]); vsw != "" {
		refs = append(refs, add("vswitch", vsw))
	}
	if g := scalar(c.Parameters["NatGatewayId"]); g != "" && c.Target.Region != "" {
		refs = append(refs, add("nat-gateway", g))
	}
	if r := scalar(c.Parameters["TransitRouterId"]); r != "" {
		refs = append(refs, add("transit-router", r))
	}
	return refs
}

func precheckAfter(timestamp string, submitted int64) bool {
	stamp, err := strconv.ParseInt(timestamp, 10, 64)
	return err == nil && stamp > submitted
}
