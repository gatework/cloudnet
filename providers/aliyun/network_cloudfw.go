package aliyun

import "slices"

func cloudfwNetworkSpecs() []Spec {
	return slices.Concat(
		firewallInternetAndNAT(),
		firewallCEN(),
		firewallPolicyGroups(),
		firewallInternetPolicy(),
		firewallPrivatePolicies(),
	)
}

func firewallInternetAndNAT() []Spec {
	return []Spec{
		{
			Kind: "internet-firewall-asset", Product: "cloudfw", List: "DescribeAssetList", Items: "Assets",
			ID: "InternetAddress", Name: "Name", State: "ProtectStatus",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount", RegionParam: "RegionNo",
			Fields: map[string]string{"internet_address": "InternetAddress", "resource_instance_id": "ResourceInstanceId",
				"resource_type": "ResourceType", "bind_instance_id": "BindInstanceId", "member_uid": "MemberUid",
				"region_id": "RegionID", "ip_version": "IpVersion", "sync_status": "SyncStatus"},
			Actions: []Action{
				{Name: "enable", Method: "PutEnableFwSwitch", Mode: "task", TokenParam: "ClientToken",
					Inputs: networkInputs("IpVersion")},
				{Name: "disable", Method: "PutDisableFwSwitch", Mode: "task", TokenParam: "ClientToken",
					Inputs: networkInputs("IpVersion")},
			},
		},
		{
			Kind: "nat-firewall", Product: "cloudfw", List: "DescribeNatFirewallList", Items: "NatFirewallList",
			ID: "ProxyId", Name: "ProxyName", State: "ProxyStatus",
			Page: "number", PageParam: "PageNo", SizeParam: "PageSize", Total: "TotalCount", RegionParam: "RegionNo",
			Fields: map[string]string{"service_mode": "FirewallServiceMode", "service_zones": "FirewallServiceZones",
				"nat_gateway_id": "NatGatewayId", "vpc_id": "VpcId", "proxy_network_interface_id": "ProxyNetworkInterfaceId",
				"proxy_vswitch_id": "ProxyVSwitchId", "proxy_route_table_id": "ProxyRouteTableId", "strict_mode": "StrictMode",
				"nat_route_entry_list": "NatRouteEntryList", "member_uid": "MemberUid"},
			Project: networkNATFirewall,
			Actions: []Action{
				{Name: "create", Method: "CreateSecurityProxy", Mode: "create", ResultID: "ProxyId",
					RegionParam: "RegionNo", Inputs: networkInputs("NatGatewayId VpcId ProxyName FirewallSwitch VswitchAuto VswitchCidr VswitchId FwVswitchZoneId NatRouteEntryList FirewallServiceMode FirewallServiceZones StrictMode"),
					Match: map[string]string{"VswitchId": "proxy_vswitch_id", "FirewallServiceMode": "service_mode", "NatGatewayId": "nat_gateway_id", "VpcId": "vpc_id", "ProxyName": "name",
						"StrictMode": "strict_mode"}},
				{Name: "update", Method: "UpdateSecurityProxy", Mode: "update", TargetParam: "ProxyId",
					Inputs: networkInputs("ProxyName StrictMode"), Match: map[string]string{"ProxyName": "name",
						"StrictMode": "strict_mode"}},
				{Name: "switch", Method: "SwitchSecurityProxy", Mode: "task", TargetParam: "ProxyId",
					Validate: validateNATSwitch, Inputs: networkInputs("Switch RouteAction NatRouteEntryList")},
				{Name: "delete", Method: "DeleteSecurityProxy", Mode: "delete", TargetParam: "ProxyId"},
			},
		},
	}
}

func firewallCEN() []Spec {
	return []Spec{
		{
			Kind: "vpc-firewall", Product: "cloudfw", List: "DescribeTrFirewallsV2List", Items: "VpcTrFirewalls",
			ID: "FirewallId", Name: "VpcFirewallName", State: "FirewallSwitchStatus",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount", RegionParam: "RegionNo",
			Fields: map[string]string{"cen_id": "CenId", "transit_router_id": "TransitRouterId",
				"route_mode": "RouteMode", "precheck_status": "PrecheckStatus"},
			Links: []Link{{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true},
				{Path: "TransitRouterId", Kind: "transit-router", Relation: "protects"}},
			Actions: []Action{
				{Name: "create", Method: "CreateTrFirewallV2", Mode: "create", ResultID: "FirewallId",
					RegionParam: "RegionNo", Inputs: networkInputs("CenId TransitRouterId FirewallName FirewallVpcCidr FirewallVpcId FirewallSubnetCidr FirewallVswitchId FirewallAttachmentZone RouteMode FirewallServiceMode FirewallServiceZones TrAttachmentMasterZone TrAttachmentMasterCidr TrAttachmentSlaveZone TrAttachmentSlaveCidr"),
					Match: map[string]string{"CenId": "cen_id", "TransitRouterId": "transit_router_id",
						"FirewallName": "name", "RouteMode": "route_mode"}},
				{Name: "update", Method: "ModifyTrFirewallV2Configuration", Mode: "update", TargetParam: "FirewallId",
					Inputs: networkInputs("FirewallName"), Match: map[string]string{"FirewallName": "name"}},
				{Name: "delete", Method: "DeleteTrFirewallV2", Mode: "delete", TargetParam: "FirewallId"},
			},
		},
		{
			Kind: "vpc-firewall-diversion", Product: "cloudfw", List: "DescribeTrFirewallV2RoutePolicyList",
			Items: "TrFirewallRoutePolicies", ID: "TrFirewallRoutePolicyId", Name: "PolicyName",
			State: "PolicyStatus",
			Page:  "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			ParentKind: "vpc-firewall", ParentParam: "FirewallId",
			Fields: map[string]string{"policy_description": "PolicyDescription", "policy_type": "PolicyType",
				"src_candidate_list": "SrcCandidateList", "dest_candidate_list": "DestCandidateList"},
			Actions: []Action{
				{Name: "create", Method: "CreateTrFirewallV2RoutePolicy", Mode: "create", ResultID: "TrFirewallRoutePolicyId",
					Inputs: networkInputs("FirewallId PolicyName PolicyDescription PolicyType SrcCandidateList DestCandidateList"),
					Match: map[string]string{"FirewallId": "firewall_id", "PolicyName": "name", "PolicyDescription": "policy_description",
						"PolicyType": "policy_type"}},
				{Name: "update", Method: "ModifyTrFirewallV2RoutePolicyScope", Mode: "update", TargetParam: "TrFirewallRoutePolicyId",
					Inputs: networkInputs("FirewallId SrcCandidateList DestCandidateList"), Match: map[string]string{"FirewallId": "firewall_id"}},
				{Name: "delete", Method: "DeleteFirewallV2RoutePolicies", Mode: "delete", TargetParam: "TrFirewallRoutePolicyId",
					Inputs: networkInputs("FirewallId")},
			},
		},
		{
			Kind: "basic-cen-firewall", Product: "cloudfw", List: "DescribeVpcFirewallCenList",
			Items: "VpcFirewalls", ID: "VpcFirewallId", Name: "VpcFirewallName", State: "FirewallSwitchStatus",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount", RegionParam: "RegionNo",
			Fields: map[string]string{"cen_id": "CenId", "member_uid": "MemberUid", "precheck_status": "PrecheckStatus",
				"vpc_id": "LocalVpc.VpcId", "route_mode": "LocalVpc.RouteMode"},
			Links: []Link{{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Actions: []Action{
				{Name: "create", Method: "CreateVpcFirewallCenConfigure", Mode: "create", ResultID: "VpcFirewallId",
					RegionParam: "VpcRegion", Inputs: networkInputs("CenId NetworkInstanceId VpcFirewallName VSwitchId FirewallSwitch FirewallVSwitchCidrBlock FirewallVSwitchZoneId FirewallVpcCidrBlock FirewallVpcZoneId"),
					Match: map[string]string{"CenId": "cen_id", "VpcFirewallName": "name"}},
				{Name: "update", Method: "ModifyVpcFirewallCenConfigure", Mode: "update", TargetParam: "VpcFirewallId",
					Inputs: networkInputs("VpcFirewallName"), Match: map[string]string{"VpcFirewallName": "name"}},
				{Name: "switch", Method: "ModifyVpcFirewallCenSwitchStatus", Mode: "task", TargetParam: "VpcFirewallId",
					Inputs: networkInputs("FirewallSwitch")},
				{Name: "delete", Method: "DeleteVpcFirewallCenConfigure", Mode: "delete"},
			},
		},
	}
}

func firewallPolicyGroups() []Spec {
	return []Spec{
		{
			Kind: "firewall-address-book", Product: "cloudfw", List: "DescribeAddressBook", Items: "Acls",
			ID: "GroupUuid", Name: "GroupName",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			Global: true,
			Fields: map[string]string{"address_notes": "Addresses",
				"group_type": "GroupType", "description": "Description",
				"address_list": "AddressList", "reference_count": "ReferenceCount"},
			Actions: []Action{
				{Name: "create", Method: "AddAddressBook", Mode: "create", ResultID: "GroupUuid",
					Inputs: networkInputs("GroupName GroupType AddressList Description"), Match: map[string]string{"GroupName": "name",
						"GroupType": "group_type", "Description": "description"}},
				{Name: "update", Method: "ModifyAddressBook", Mode: "update", TargetParam: "GroupUuid",
					TokenParam: "ClientToken", Inputs: networkInputs("GroupName Description"), Match: map[string]string{"GroupName": "name",
						"Description": "description"}},
				{Name: "change-addresses", Method: "ModifyAddressBook", Mode: "task", TargetParam: "GroupUuid",
					TokenParam: "ClientToken", Inputs: networkInputs("GroupName Description AddressList ModifyMode")},
				{Name: "delete", Method: "DeleteAddressBook", Mode: "delete", TargetParam: "GroupUuid"},
			},
		},
		{
			Kind: "nat-firewall-policy-group", Product: "cloudfw", List: "DescribeNatFirewallAclGroupList",
			Items: "NatFirewalls", ID: "NatGatewayId", Name: "NatGatewayName",
			Page:    "single",
			Global:  true,
			Fields:  map[string]string{"acl_rule_count": "AclRuleCount", "is_default": "IsDefault", "region_no": "RegionNo"},
			Project: networkNATGroup,
		},
		{
			Kind: "vpc-firewall-policy-group", Product: "cloudfw", List: "DescribeVpcFirewallAclGroupList",
			Items: "AclGroupList", ID: "AclGroupId", Name: "AclGroupName",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			Global: true,
			Fields: map[string]string{"acl_rule_count": "AclRuleCount", "is_default": "IsDefault", "member_uid": "MemberUid"},
		},
	}
}

func firewallInternetPolicy() []Spec {
	return []Spec{
		{
			Kind: "internet-firewall-rule", Product: "cloudfw", List: "DescribeControlPolicy",
			Items: "Policys", ID: "AclUuid", Name: "Description", State: "Release",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			Global:   true,
			Variants: []map[string]any{{"Direction": "in"}, {"Direction": "out"}},
			Fields: map[string]string{"acl_action": "AclAction", "proto": "Proto", "source": "Source",
				"source_type": "SourceType", "destination": "Destination", "destination_type": "DestinationType",
				"dest_port": "DestPort", "dest_port_group": "DestPortGroup", "dest_port_type": "DestPortType",
				"release": "Release", "order": "Order", "description": "Description", "application_name_list": "ApplicationNameList",
				"domain_resolve_type": "DomainResolveType", "repeat_type": "RepeatType", "direction": "Direction",
				"ip_version": "IpVersion"},
			Actions: []Action{
				{Name: "create", Method: "AddControlPolicy", Mode: "create", ResultID: "AclUuid",
					TokenParam: "ClientToken", Inputs: networkInputs("Direction AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType NewOrder"),
					Match: map[string]string{"Direction": "direction", "AclAction": "acl_action", "Source": "source",
						"SourceType": "source_type", "Destination": "destination", "DestinationType": "destination_type",
						"Proto": "proto", "DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type", "NewOrder": "order"}},
				{Name: "update", Method: "ModifyControlPolicy", Mode: "update", TargetParam: "AclUuid",
					TokenParam: "ClientToken", Inputs: networkInputs("Direction AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType"),
					Match: map[string]string{"Direction": "direction", "AclAction": "acl_action", "Source": "source",
						"SourceType": "source_type", "Destination": "destination", "DestinationType": "destination_type",
						"Proto": "proto", "DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type"}},
				{Name: "reorder", Method: "ModifyControlPolicyPriority", Mode: "update", TargetParam: "AclUuid",
					Inputs: networkInputs("Order"), Match: map[string]string{"Order": "order"}},
				{Name: "delete", Method: "DeleteControlPolicy", Mode: "delete", TargetParam: "AclUuid",
					TokenParam: "ClientToken", Inputs: networkInputs("Direction")},
			},
		},
	}
}

func firewallPrivatePolicies() []Spec {
	return []Spec{
		{
			Kind: "nat-firewall-rule", Product: "cloudfw", List: "DescribeNatFirewallControlPolicy",
			Items: "Policys", ID: "AclUuid", Name: "Description", State: "Release",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			ParentKind: "nat-firewall-policy-group", ParentParam: "NatGatewayId",
			Global:   true,
			Defaults: map[string]any{"Direction": "out"},
			Fields: map[string]string{"acl_action": "AclAction", "proto": "Proto", "source": "Source",
				"source_type": "SourceType", "destination": "Destination", "destination_type": "DestinationType",
				"dest_port": "DestPort", "dest_port_group": "DestPortGroup", "dest_port_type": "DestPortType",
				"release": "Release", "order": "Order", "description": "Description", "application_name_list": "ApplicationNameList",
				"domain_resolve_type": "DomainResolveType", "repeat_type": "RepeatType", "nat_gateway_id": "NatGatewayId"},
			Actions: []Action{
				{Name: "create", Method: "CreateNatFirewallControlPolicy", Mode: "create", ResultID: "AclUuid",
					Inputs: networkInputs("NatGatewayId Direction AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType NewOrder"),
					Match: map[string]string{"Direction": "direction", "NatGatewayId": "nat_gateway_id", "AclAction": "acl_action",
						"Source": "source", "SourceType": "source_type", "Destination": "destination", "DestinationType": "destination_type",
						"Proto": "proto", "DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type", "NewOrder": "order"}},
				{Name: "update", Method: "ModifyNatFirewallControlPolicy", Mode: "update", TargetParam: "AclUuid",
					Inputs: networkInputs("NatGatewayId Direction AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType"),
					Match: map[string]string{"Direction": "direction", "NatGatewayId": "nat_gateway_id", "AclAction": "acl_action",
						"Source": "source", "SourceType": "source_type", "Destination": "destination", "DestinationType": "destination_type",
						"Proto": "proto", "DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type"}},
				{Name: "reorder", Method: "ModifyNatFirewallControlPolicyPosition", Mode: "update",
					TargetParam: "AclUuid", Inputs: networkInputs("NatGatewayId Direction NewOrder"), Match: map[string]string{"Direction": "direction", "NatGatewayId": "nat_gateway_id",
						"NewOrder": "order"}},
				{Name: "delete", Method: "DeleteNatFirewallControlPolicy", Mode: "delete", TargetParam: "AclUuid",
					Inputs: networkInputs("NatGatewayId Direction")},
			},
		},
		{
			Kind: "vpc-firewall-rule", Product: "cloudfw", List: "DescribeVpcFirewallControlPolicy",
			Items: "Policys", ID: "AclUuid", Name: "Description", State: "Release",
			Page: "number", PageParam: "CurrentPage", SizeParam: "PageSize", Total: "TotalCount",
			ParentKind: "vpc-firewall-policy-group", ParentParam: "VpcFirewallId",
			Global: true,
			Fields: map[string]string{"acl_action": "AclAction", "proto": "Proto", "source": "Source",
				"source_type": "SourceType", "destination": "Destination", "destination_type": "DestinationType",
				"dest_port": "DestPort", "dest_port_group": "DestPortGroup", "dest_port_type": "DestPortType",
				"release": "Release", "order": "Order", "description": "Description", "application_name_list": "ApplicationNameList",
				"domain_resolve_type": "DomainResolveType", "repeat_type": "RepeatType"},
			Actions: []Action{
				{Name: "create", Method: "CreateVpcFirewallControlPolicy", Mode: "create", ResultID: "AclUuid",
					Inputs: networkInputs("VpcFirewallId AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType NewOrder"),
					Match: map[string]string{"VpcFirewallId": "vpc_firewall_id", "AclAction": "acl_action", "Source": "source", "SourceType": "source_type",
						"Destination": "destination", "DestinationType": "destination_type", "Proto": "proto",
						"DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type", "NewOrder": "order"}},
				{Name: "update", Method: "ModifyVpcFirewallControlPolicy", Mode: "update", TargetParam: "AclUuid",
					Inputs: networkInputs("VpcFirewallId AclAction Source SourceType Destination DestinationType Proto DestPort DestPortGroup DestPortType ApplicationNameList Description Release DomainResolveType RepeatType"),
					Match: map[string]string{"VpcFirewallId": "vpc_firewall_id", "AclAction": "acl_action", "Source": "source", "SourceType": "source_type",
						"Destination": "destination", "DestinationType": "destination_type", "Proto": "proto",
						"DestPort": "dest_port", "DestPortGroup": "dest_port_group", "DestPortType": "dest_port_type",
						"ApplicationNameList": "application_name_list", "Description": "name", "Release": "state",
						"DomainResolveType": "domain_resolve_type", "RepeatType": "repeat_type"}},
				{Name: "reorder", Method: "ModifyVpcFirewallControlPolicyPosition", Mode: "update",
					TargetParam: "AclUuid", Inputs: networkInputs("VpcFirewallId NewOrder OldOrder"), Match: map[string]string{"VpcFirewallId": "vpc_firewall_id", "NewOrder": "order"}},
				{Name: "delete", Method: "DeleteVpcFirewallControlPolicy", Mode: "delete", TargetParam: "AclUuid",
					Inputs: networkInputs("VpcFirewallId")},
			},
		},
	}
}
