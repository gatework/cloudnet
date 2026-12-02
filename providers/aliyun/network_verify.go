package aliyun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	cn "github.com/gatework/cloudnet"
)

// These identities come from the typed list request scope. The corresponding
// rule payload does not repeat its scope, but the list response is scoped to it.
func networkFirewallScope(r *cn.Resource, parent *cn.Resource, _ map[string]any) []cn.Relation {
	switch r.Ref.Kind {
	case "nat-firewall-rule":
		r.Fields["direction"] = "out"
	case "vpc-firewall-rule":
		if parent != nil {
			r.Fields["vpc_firewall_id"] = parent.Ref.ID
		}
	case "vpc-firewall-diversion":
		if parent != nil {
			r.Fields["firewall_id"] = parent.Ref.ID
		}
	}
	return nil
}

func validateNetworkCIDR(_ cn.ResourceRef, m map[string]any) error {
	v4, v6 := scalar(m["SecondaryCidrBlock"]), scalar(m["IPv6CidrBlock"])
	if (v4 == "") == (v6 == "") {
		return errors.New("supply exactly one explicit IPv4 or IPv6 CIDR for independent readback")
	}
	version, raw := "IPV4", v4
	if v6 != "" {
		version, raw = "IPV6", v6
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4() != (version == "IPV4") {
		return errors.New("CIDR must be a network prefix in the selected IP family")
	}
	if x := scalar(m["IpVersion"]); x != "" && x != version {
		return errors.New("IpVersion does not match the requested prefix")
	}
	return nil
}

func validateNATCreation(_ cn.ResourceRef, m map[string]any) error {
	// A CIDR or existing switch gives an independently identifiable endpoint.
	auto, cidr, id := scalar(m["VswitchAuto"]), scalar(m["VswitchCidr"]), scalar(m["VswitchId"])
	switch auto {
	case "", "true":
		if cidr == "" || id != "" {
			return errors.New("automatic NAT firewall switch selection requires VswitchCidr and no VswitchId")
		}
	case "false":
		if id == "" || cidr != "" {
			return errors.New("manual NAT firewall switch selection requires VswitchId and no VswitchCidr")
		}
	default:
		return errors.New("VswitchAuto requires true or false")
	}
	if sw := scalar(m["FirewallSwitch"]); sw != "" && sw != "open" && sw != "close" {
		return errors.New("FirewallSwitch requires open or close")
	}
	return nil
}

func networkListStrings(v any) ([]string, bool) {
	switch a := v.(type) {
	case []string:
		return slices.Clone(a), true
	case []any:
		s := make([]string, 0, len(a))
		for _, x := range a {
			val := scalar(x)
			if val == "" {
				return nil, false
			}
			s = append(s, val)
		}
		return s, true
	default:
		return nil, false
	}
}

func sameNetworkSet(a, b any) bool {
	left, ok := networkListStrings(a)
	if !ok {
		return false
	}
	right, ok := networkListStrings(b)
	if !ok {
		return false
	}
	slices.Sort(left)
	slices.Sort(right)
	return slices.Equal(left, right)
}

func networkFieldMatches(got, want any) bool {
	if _, ok := networkListStrings(want); ok {
		return sameNetworkSet(got, want)
	}
	return equivalent(got, want)
}

func networkRouteCreated(c cn.Change, r *cn.Resource) bool {
	given := c.Parameters
	if entries, ok := given["NextHopList"]; ok {
		want, ok := networkRows(entries, "NextHopId")
		if !ok || len(want) == 0 {
			return false
		}
		got, ok := networkRows(r.Fields["next_hops"], "NextHopId")
		if !ok || len(want) != len(got) {
			return false
		}
		// Compare every supplied next-hop attribute to the same member, allowing
		// the control plane to populate omitted type or weight defaults.
		requestRows := objectsOf(entries)
		if input, ok := entries.([]map[string]any); ok {
			requestRows = input
		}
		seen := objectsOf(r.Fields["next_hops"])
		for _, w := range requestRows {
			if !slices.ContainsFunc(seen, func(h map[string]any) bool {
				for _, key := range []string{"NextHopId", "NextHopType", "Weight"} {
					if value, ok := w[key]; ok && !equivalent(h[key], value) {
						return false
					}
				}
				return true
			}) {
				return false
			}
		}
		return true
	}
	want := scalar(given["NextHopId"])
	return want != "" && len(objectsOf(r.Fields["next_hops"])) == 1 && hasNetworkHop(r, want, scalar(given["NextHopType"]))
}

func networkAddressBook(c cn.Change, r *cn.Resource) bool {
	if v, ok := c.Parameters["GroupName"]; ok && !equivalent(r.Name, v) {
		return false
	}
	if v, ok := c.Parameters["Description"]; ok && !equivalent(r.Fields["description"], v) {
		return false
	}
	raw := scalar(c.Parameters["AddressList"])
	if raw == "" {
		return false
	}
	notes := map[string]string{}
	list, visible := networkListStrings(r.Fields["address_list"])
	for _, addr := range list {
		notes[addr] = ""
	}
	if _, ok := r.Fields["address_notes"]; ok {
		for _, row := range objectsOf(r.Fields["address_notes"]) {
			addr := scalar(row["Address"])
			if addr != "" {
				notes[addr] = scalar(row["Note"])
			}
		}
		visible = true
	}
	if !visible {
		return false
	}
	mode := scalar(c.Parameters["ModifyMode"])
	items := strings.Split(raw, ",")
	if (mode == "Cover" || mode == "") && len(notes) != len(items) {
		return false
	}
	for _, item := range items {
		item = strings.TrimSpace(item)
		addr, note, _ := strings.Cut(item, " ")
		observed, present := notes[addr]
		if mode == "Delete" {
			if present {
				return false
			}
			continue
		}
		if !present || note != "" && strings.TrimSpace(note) != observed {
			return false
		}
	}
	return true
}

func networkNATCreated(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, error) {
	sw := scalar(c.Parameters["FirewallSwitch"])
	if sw == "open" && r.State != "normal" || sw == "close" && r.State != "closed" {
		return false, nil
	}
	if sw == "" && r.State != "normal" && r.State != "closed" {
		return false, nil
	}
	if zones, ok := c.Parameters["FirewallServiceZones"]; ok && !sameNetworkSet(zones, r.Fields["service_zones"]) {
		return false, nil
	}
	if routes, ok := c.Parameters["NatRouteEntryList"]; ok && !networkSetObserved(routes, r.Fields["nat_route_entry_list"], true, true, natRouteFields...) {
		return false, nil
	}
	id := scalar(r.Fields["proxy_vswitch_id"])
	if id == "" {
		return false, nil
	}
	if cidr, zone := c.Parameters["VswitchCidr"], c.Parameters["FwVswitchZoneId"]; cidr != nil || zone != nil {
		ref := r.Ref
		ref.Kind, ref.ID = "vswitch", id
		sw, found, err := p.lookup(ctx, ref)
		if err != nil || !found {
			return false, err
		}
		if !equivalent(sw.Fields["vpc_id"], r.Fields["vpc_id"]) {
			return false, nil
		}
		if cidr != nil && !equivalent(sw.Fields["cidr_block"], cidr) || zone != nil && !equivalent(sw.Fields["zone_id"], zone) {
			return false, nil
		}
	}
	return true, nil
}

func networkFirewallDetails(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, error) {
	request := map[string]any{"FirewallId": r.Ref.ID}
	method, idKey := "DescribeTrFirewallsV2Detail", "FirewallId"
	paths := map[string]string{"FirewallVpcCidr": "FirewallVpcCidr", "FirewallVpcId": "FirewallEniVpcId", "FirewallSubnetCidr": "FirewallSubnetCidr", "FirewallVswitchId": "FirewallEniVswitchId", "FirewallAttachmentZone": "FirewallAttachmentZone", "FirewallServiceMode": "FirewallServiceMode", "FirewallServiceZones": "FirewallServiceZones", "TrAttachmentMasterZone": "TrAttachmentMasterZone", "TrAttachmentMasterCidr": "TrAttachmentMasterCidr", "TrAttachmentSlaveZone": "TrAttachmentSlaveZone", "TrAttachmentSlaveCidr": "TrAttachmentSlaveCidr"}
	if r.Ref.Kind == "basic-cen-firewall" {
		method, idKey = "DescribeVpcFirewallCenDetail", "VpcFirewallId"
		request = map[string]any{"VpcFirewallId": r.Ref.ID}
		if instance := c.Parameters["NetworkInstanceId"]; instance != nil {
			request["NetworkInstanceId"] = instance
		}
		paths = map[string]string{"NetworkInstanceId": "LocalVpc.NetworkInstanceId", "VSwitchId": "LocalVpc.ManualVSwitchId", "FirewallVSwitchCidrBlock": "FirewallVpc.VswitchCidr", "FirewallVSwitchZoneId": "FirewallVpc.VswitchZoneId", "FirewallVpcCidrBlock": "FirewallVpc.VpcCidr", "FirewallVpcZoneId": "FirewallVpc.ZoneId"}
	}
	body, err := p.caller.Call(ctx, "cloudfw", c.Target.Account, c.Target.Region, method, request)
	if err != nil {
		return false, err
	}
	if r.Ref.Kind == "vpc-firewall" && scalar(body["FirewallStatus"]) != "Ready" {
		return false, nil
	}
	if r.Ref.Kind == "basic-cen-firewall" {
		state := scalar(body["FirewallSwitchStatus"])
		if state != "opened" && state != "closed" {
			return false, nil
		}
	}
	if scalar(body[idKey]) != r.Ref.ID {
		return false, nil
	}
	for k, path := range paths {
		if desired, ok := c.Parameters[k]; ok && !networkFieldMatches(at(body, path), desired) {
			return false, nil
		}
	}
	if sw := scalar(c.Parameters["FirewallSwitch"]); sw != "" {
		state := scalar(body["FirewallSwitchStatus"])
		return sw == "open" && state == "opened" || sw == "close" && state == "closed", nil
	}
	return true, nil
}

func validateNetworkBook(_ cn.ResourceRef, m map[string]any) error {
	switch scalar(m["ModifyMode"]) {
	case "", "Cover", "Append", "Delete":
	default:
		return errors.New("unsupported address book ModifyMode")
	}
	if scalar(m["AddressList"]) == "" {
		return errors.New("address book membership change requires AddressList")
	}
	return nil
}

func validateNetworkHops(_ cn.ResourceRef, m map[string]any) error {
	_, multi := m["NextHopList"]
	one := scalar(m["NextHopId"]) != ""
	if multi == one || multi && m["NextHopType"] != nil {
		return errors.New("select a single NextHopId or an ECMP NextHopList")
	}
	if multi {
		if keys, ok := networkRows(m["NextHopList"], "NextHopId"); !ok || len(keys) == 0 {
			return fmt.Errorf("ECMP members must have distinct next-hop IDs")
		}
	}
	return nil
}

// The Cloud Firewall SDK documents these input requirements in the request
// descriptions even though the API Explorer schema labels them optional.
func validateTransitFirewallCreate(_ cn.ResourceRef, m map[string]any) error {
	fields := "CenId TransitRouterId"
	switch scalar(m["RouteMode"]) {
	case "managed", "semi-managed":
		fields += " FirewallVpcCidr"
	case "manual":
		fields += " FirewallVpcId FirewallVswitchId TrAttachmentMasterZone TrAttachmentSlaveZone"
	default:
		return errors.New("VPC transit firewall requires managed, semi-managed or manual RouteMode")
	}
	for field := range strings.FieldsSeq(fields) {
		if scalar(m[field]) == "" {
			return fmt.Errorf("VPC transit firewall requires %s", field)
		}
	}
	if mode := scalar(m["FirewallServiceMode"]); mode != "" && mode != "PrimaryStandby" && mode != "MultiPrimary" {
		return errors.New("unsupported FirewallServiceMode")
	}
	if scalar(m["FirewallServiceMode"]) == "MultiPrimary" && m["FirewallServiceZones"] != nil {
		return errors.New("MultiPrimary does not support explicit firewall service zones")
	}
	return nil
}

func validateTransitFirewallPolicy(_ cn.ResourceRef, m map[string]any) error {
	if scalar(m["FirewallId"]) == "" {
		return errors.New("traffic redirection requires FirewallId")
	}
	switch scalar(m["PolicyType"]) {
	case "one_to_one", "end_to_end", "fullmesh":
	default:
		return errors.New("traffic redirection requires a supported PolicyType")
	}
	for _, field := range []string{"SrcCandidateList", "DestCandidateList"} {
		v, ok := networkRows(m[field], "CandidateId", "CandidateType")
		if !ok || len(v) == 0 {
			return fmt.Errorf("traffic redirection requires distinct %s candidates with ID and type", field)
		}
	}
	return nil
}

// Validate identifiers needed to associate a task receipt with a specific postcondition.
// Several generated SDK Validate methods accept an empty request despite the API contract.
func networkTaskValidation(kind, action string) func(cn.ResourceRef, map[string]any) error {
	var required string
	switch kind {
	case "vpc-firewall":
		if action != "update" {
			return nil
		}
		required = "FirewallName"
	case "vpc":
		if action != "grant-cen" && action != "revoke-cen" {
			return nil
		}
		required = "CenId CenOwnerId InstanceType"
	case "route-table":
		if action != "associate" && action != "disassociate" {
			return nil
		}
		required = "VSwitchId"
	case "tr-route-table":
		switch action {
		case "associate", "replace-association", "disassociate", "enable-propagation", "disable-propagation":
			required = "TransitRouterAttachmentId"
		default:
			return nil
		}
	case "route-entry":
		if action != "change-next-hop" {
			return nil
		}
		required = "NewNextHopId"
	case "basic-cen-firewall":
		if action != "switch" {
			return nil
		}
		required = "FirewallSwitch"
	case "nat-gateway":
		if action != "precheck-firewall" {
			return nil
		}
		required = "VpcId"
	case "nat-firewall-rule":
		required = "Direction"
	case "tr-vpc-attachment":
		if action != "create" && action != "change-zones" {
			return nil
		}
	default:
		return nil
	}
	return func(_ cn.ResourceRef, m map[string]any) error { return validateNetworkTask(kind, action, required, m) }
}

// The proxy's saved route selection can precede actual redirection. Read the
// per-route diversion state when a change requested specific routes.
func networkDiversionObserved(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, routes any, status string) (bool, error) {
	gateway, vpc := scalar(r.Fields["nat_gateway_id"]), scalar(r.Fields["vpc_id"])
	if gateway == "" || vpc == "" {
		return false, nil
	}
	body, err := p.caller.Call(ctx, "cloudfw", c.Target.Account, c.Target.Region, "DescribeSecurityProxyResources", map[string]any{"NatGatewayId": gateway})
	if err != nil {
		return false, err
	}
	var converged []map[string]any
	for _, region := range objectsOf(body["ResourceList"]) {
		if scalar(region["RegionNo"]) != c.Target.Region {
			continue
		}
		for _, network := range objectsOf(region["VpcList"]) {
			if scalar(network["VpcId"]) != vpc {
				continue
			}
			for _, gw := range objectsOf(network["NatGateways"]) {
				if scalar(gw["NatGatewayId"]) != gateway {
					continue
				}
				for _, route := range objectsOf(gw["NatRouteEntryList"]) {
					if scalar(route["DivertStatus"]) == status {
						converged = append(converged, route)
					}
				}
			}
		}
	}
	return networkSetObserved(routes, converged, true, false, natRouteFields...), nil
}

func validateNetworkTask(kind, action, required string, m map[string]any) error {
	for key := range strings.FieldsSeq(required) {
		if scalar(m[key]) == "" {
			return fmt.Errorf("%s/%s requires %s", kind, action, key)
		}
	}
	switch kind {
	case "vpc":
		if scalar(m["InstanceType"]) != "VPC" {
			return errors.New("VPC authorization requires InstanceType VPC")
		}
	case "basic-cen-firewall":
		if w := scalar(m["FirewallSwitch"]); w != "open" && w != "close" {
			return errors.New("FirewallSwitch requires open or close")
		}
	case "nat-firewall-rule":
		if scalar(m["Direction"]) != "out" {
			return errors.New("NAT firewall policies support outbound direction only")
		}
	case "tr-vpc-attachment":
		if action == "create" {
			if _, ok := m["ZoneMappings"]; !ok {
				return errors.New("attachment creation requires ZoneMappings")
			}
		}
		if action == "change-zones" && m["AddZoneMappings"] == nil && m["RemoveZoneMappings"] == nil {
			return errors.New("an attachment zone change needs additions or removals")
		}
		for _, k := range []string{"ZoneMappings", "AddZoneMappings", "RemoveZoneMappings"} {
			if v, ok := m[k]; ok {
				if zones, ok := networkRows(v, "ZoneId", "VSwitchId"); !ok || len(zones) == 0 {
					return fmt.Errorf("%s requires unique zone and vSwitch pairs", k)
				}
			}
		}
	}
	return nil
}
