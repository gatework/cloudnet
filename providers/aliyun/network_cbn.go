package aliyun

import "slices"

func cbnNetworkSpecs() []Spec {
	return slices.Concat(
		cenRouters(),
		cenVPCAttachments(),
		cenRouting(),
		cenRoutePolicies(),
		cenGrantsAndBasicRoutes(),
		cenGatewayAttachments(),
	)
}

func cenRouters() []Spec {
	return []Spec{
		{
			Kind: "cen", Product: "cbn", List: "DescribeCens", Items: "Cens.Cen", ID: "CenId", Name: "Name", State: "Status",
			Page: "number", PageParam: "PageNumber", SizeParam: "PageSize", Total: "TotalCount",
			Global: true,
			Fields: map[string]string{"description": "Description", "protection_level": "ProtectionLevel",
				"resource_group_id": "ResourceGroupId"},
			Actions: []Action{
				{Name: "create", Method: "CreateCen", Mode: "create", ResultID: "CenId", TokenParam: "ClientToken",
					Inputs: networkInputs("Name Description ProtectionLevel"), Match: map[string]string{"Name": "name",
						"Description": "description", "ProtectionLevel": "protection_level"}},
				{Name: "update", Method: "ModifyCenAttribute", Mode: "update", TargetParam: "CenId",
					Inputs: networkInputs("Name Description ProtectionLevel"), Match: map[string]string{"Name": "name",
						"Description": "description", "ProtectionLevel": "protection_level"}},
				{Name: "delete", Method: "DeleteCen", Mode: "delete", TargetParam: "CenId"},
			},
		},
		{
			Kind: "transit-router", Product: "cbn", List: "ListTransitRouters", Items: "TransitRouters",
			ID: "TransitRouterId", Name: "TransitRouterName", State: "Status",
			Page: "number", PageParam: "PageNumber", SizeParam: "PageSize", Total: "TotalCount", RegionParam: "RegionId",
			Fields: map[string]string{"cen_id": "CenId", "type": "Type", "transit_router_description": "TransitRouterDescription",
				"support_multicast": "SupportMulticast"},
			Links: []Link{{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Actions: []Action{
				{Name: "create", Method: "CreateTransitRouter", Mode: "create", ResultID: "TransitRouterId",
					RegionParam: "RegionId", TokenParam: "ClientToken", Inputs: networkInputs("CenId TransitRouterName TransitRouterDescription SupportMulticast"),
					Match: map[string]string{"CenId": "cen_id", "TransitRouterName": "name", "TransitRouterDescription": "transit_router_description",
						"SupportMulticast": "support_multicast"}},
				{Name: "update", Method: "UpdateTransitRouter", Mode: "update", TargetParam: "TransitRouterId",
					RegionParam: "RegionId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterName TransitRouterDescription"),
					Match: map[string]string{"TransitRouterName": "name", "TransitRouterDescription": "transit_router_description"}},
				{Name: "delete", Method: "DeleteTransitRouter", Mode: "delete", TargetParam: "TransitRouterId",
					TokenParam: "ClientToken"},
			},
		},
	}
}

func cenVPCAttachments() []Spec {
	return []Spec{
		{
			Kind: "tr-vpc-attachment", Product: "cbn", List: "ListTransitRouterVpcAttachments",
			Items: "TransitRouterAttachments", ID: "TransitRouterAttachmentId", Name: "TransitRouterAttachmentName",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			RegionParam: "RegionId", ParentKind: "transit-router", ParentParam: "TransitRouterId",
			Fields: map[string]string{"cen_id": "CenId", "transit_router_id": "TransitRouterId",
				"vpc_id": "VpcId", "vpc_owner_id": "VpcOwnerId", "vpc_region_id": "VpcRegionId", "auto_publish_route_enabled": "AutoPublishRouteEnabled",
				"charge_type": "ChargeType", "managed_service": "ManagedService", "transit_router_attachment_description": "TransitRouterAttachmentDescription",
				"zone_mappings": "ZoneMappings"},
			Links: []Link{{Path: "TransitRouterId", Kind: "transit-router", Relation: "attached-to"},
				{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Project: networkAttachedVPC,
			Actions: []Action{
				{Name: "create", Method: "CreateTransitRouterVpcAttachment", Mode: "create", ResultID: "TransitRouterAttachmentId",
					RegionParam: "RegionId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterId VpcId VpcOwnerId ZoneMappings ChargeType AutoPublishRouteEnabled TransitRouterAttachmentName TransitRouterAttachmentDescription"),
					Match: map[string]string{"TransitRouterId": "transit_router_id", "VpcId": "vpc_id",
						"VpcOwnerId": "vpc_owner_id", "ChargeType": "charge_type",
						"AutoPublishRouteEnabled": "auto_publish_route_enabled", "TransitRouterAttachmentName": "name",
						"TransitRouterAttachmentDescription": "transit_router_attachment_description"}},
				{Name: "update", Method: "UpdateTransitRouterVpcAttachmentAttribute", Mode: "update",
					TargetParam: "TransitRouterAttachmentId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentName TransitRouterAttachmentDescription AutoPublishRouteEnabled"),
					Match: map[string]string{"TransitRouterAttachmentName": "name", "TransitRouterAttachmentDescription": "transit_router_attachment_description",
						"AutoPublishRouteEnabled": "auto_publish_route_enabled"}},
				{Name: "change-zones", Method: "UpdateTransitRouterVpcAttachmentZones", Mode: "task",
					TargetParam: "TransitRouterAttachmentId", TokenParam: "ClientToken", Inputs: networkInputs("AddZoneMappings RemoveZoneMappings")},
				{Name: "delete", Method: "DeleteTransitRouterVpcAttachment", Mode: "delete", TargetParam: "TransitRouterAttachmentId",
					TokenParam: "ClientToken"},
			},
		},
		{
			Kind: "tr-peer-attachment", Product: "cbn", List: "ListTransitRouterPeerAttachments",
			Items: "TransitRouterAttachments", ID: "TransitRouterAttachmentId", Name: "TransitRouterAttachmentName",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			RegionParam: "RegionId", ParentKind: "transit-router", ParentParam: "TransitRouterId",
			Fields: map[string]string{"bandwidth_package_id": "CenBandwidthPackageId",
				"cen_id": "CenId", "transit_router_id": "TransitRouterId",
				"peer_transit_router_id": "PeerTransitRouterId", "peer_transit_router_owner_id": "PeerTransitRouterOwnerId",
				"peer_transit_router_region_id": "PeerTransitRouterRegionId", "bandwidth": "Bandwidth",
				"bandwidth_type": "BandwidthType", "transit_router_attachment_description": "TransitRouterAttachmentDescription",
				"auto_publish_route_enabled": "AutoPublishRouteEnabled"},
			Links: []Link{{Path: "TransitRouterId", Kind: "transit-router", Relation: "attached-to"},
				{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Project: networkAttachedPeer,
			Actions: []Action{
				{Name: "create", Method: "CreateTransitRouterPeerAttachment", Mode: "create", ResultID: "TransitRouterAttachmentId",
					RegionParam: "RegionId", TokenParam: "ClientToken", Inputs: networkInputs("CenId TransitRouterId PeerTransitRouterId PeerTransitRouterRegionId TransitRouterAttachmentName TransitRouterAttachmentDescription Bandwidth BandwidthType CenBandwidthPackageId AutoPublishRouteEnabled"),
					Match: map[string]string{"CenBandwidthPackageId": "bandwidth_package_id", "CenId": "cen_id", "TransitRouterId": "transit_router_id",
						"PeerTransitRouterId": "peer_transit_router_id", "PeerTransitRouterRegionId": "peer_transit_router_region_id",
						"TransitRouterAttachmentName": "name", "TransitRouterAttachmentDescription": "transit_router_attachment_description",
						"Bandwidth": "bandwidth", "BandwidthType": "bandwidth_type", "AutoPublishRouteEnabled": "auto_publish_route_enabled"}},
				{Name: "update", Method: "UpdateTransitRouterPeerAttachmentAttribute", Mode: "update",
					TargetParam: "TransitRouterAttachmentId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentName TransitRouterAttachmentDescription Bandwidth BandwidthType AutoPublishRouteEnabled"),
					Match: map[string]string{"TransitRouterAttachmentName": "name", "TransitRouterAttachmentDescription": "transit_router_attachment_description",
						"Bandwidth": "bandwidth", "BandwidthType": "bandwidth_type", "AutoPublishRouteEnabled": "auto_publish_route_enabled"}},
				{Name: "delete", Method: "DeleteTransitRouterPeerAttachment", Mode: "delete", TargetParam: "TransitRouterAttachmentId",
					TokenParam: "ClientToken"},
			},
		},
	}
}

func cenRouting() []Spec {
	return []Spec{
		{
			Kind: "tr-route-table", Product: "cbn", List: "ListTransitRouterRouteTables", Items: "TransitRouterRouteTables",
			ID: "TransitRouterRouteTableId", Name: "TransitRouterRouteTableName", State: "TransitRouterRouteTableStatus",
			Page: "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			ParentKind: "transit-router", ParentParam: "TransitRouterId",
			Fields: map[string]string{"transit_router_id": "TransitRouterId", "transit_router_route_table_type": "TransitRouterRouteTableType",
				"transit_router_route_table_description": "TransitRouterRouteTableDescription"},
			Links: []Link{{Path: "TransitRouterId", Kind: "transit-router", Relation: "member-of"}},
			Actions: []Action{
				{Name: "create", Method: "CreateTransitRouterRouteTable", Mode: "create", ResultID: "TransitRouterRouteTableId",
					TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterId TransitRouterRouteTableName TransitRouterRouteTableDescription"),
					Match: map[string]string{"TransitRouterId": "transit_router_id", "TransitRouterRouteTableName": "name",
						"TransitRouterRouteTableDescription": "transit_router_route_table_description"}},
				{Name: "update", Method: "UpdateTransitRouterRouteTable", Mode: "update", TargetParam: "TransitRouterRouteTableId",
					TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterRouteTableName TransitRouterRouteTableDescription"),
					Match: map[string]string{"TransitRouterRouteTableName": "name", "TransitRouterRouteTableDescription": "transit_router_route_table_description"}},
				{Name: "delete", Method: "DeleteTransitRouterRouteTable", Mode: "delete", TargetParam: "TransitRouterRouteTableId",
					TokenParam: "ClientToken"},
				{Name: "associate", Method: "AssociateTransitRouterAttachmentWithRouteTable", Mode: "task",
					TargetParam: "TransitRouterRouteTableId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentId")},
				{Name: "replace-association", Method: "ReplaceTransitRouterRouteTableAssociation",
					Mode: "task", TargetParam: "TransitRouterRouteTableId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentId")},
				{Name: "disassociate", Method: "DissociateTransitRouterAttachmentFromRouteTable",
					Mode: "task", TargetParam: "TransitRouterRouteTableId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentId")},
				{Name: "enable-propagation", Method: "EnableTransitRouterRouteTablePropagation",
					Mode: "task", TargetParam: "TransitRouterRouteTableId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentId")},
				{Name: "disable-propagation", Method: "DisableTransitRouterRouteTablePropagation",
					Mode: "task", TargetParam: "TransitRouterRouteTableId", TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterAttachmentId")},
			},
		},
		{
			Kind: "tr-route-entry", Product: "cbn", List: "ListTransitRouterRouteEntries", Items: "TransitRouterRouteEntries",
			ID: "TransitRouterRouteEntryId", Name: "TransitRouterRouteEntryName", State: "TransitRouterRouteEntryStatus",
			Page: "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			ParentKind: "tr-route-table", ParentParam: "TransitRouterRouteTableId",
			Fields: map[string]string{"destination_cidr_block": "TransitRouterRouteEntryDestinationCidrBlock",
				"next_hop_id": "TransitRouterRouteEntryNextHopId", "next_hop_type": "TransitRouterRouteEntryNextHopType",
				"route_type": "TransitRouterRouteEntryType", "transit_router_route_entry_origin_resource_id": "TransitRouterRouteEntryOriginResourceId",
				"transit_router_route_entry_next_hop_resource_id": "TransitRouterRouteEntryNextHopResourceId",
				"transit_router_route_entry_description":          "TransitRouterRouteEntryDescription", "prefix_list_id": "PrefixListId"},
			Project: networkTRRoute,
			Actions: []Action{
				{Name: "create", Method: "CreateTransitRouterRouteEntry", Mode: "create", ResultID: "TransitRouterRouteEntryId",
					TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterRouteTableId TransitRouterRouteEntryName TransitRouterRouteEntryDescription TransitRouterRouteEntryDestinationCidrBlock TransitRouterRouteEntryNextHopId TransitRouterRouteEntryNextHopType"),
					Match: map[string]string{"TransitRouterRouteTableId": "route_table_id", "TransitRouterRouteEntryName": "name", "TransitRouterRouteEntryDescription": "transit_router_route_entry_description",
						"TransitRouterRouteEntryDestinationCidrBlock": "destination_cidr_block", "TransitRouterRouteEntryNextHopId": "next_hop_id",
						"TransitRouterRouteEntryNextHopType": "next_hop_type"}},
				{Name: "update", Method: "UpdateTransitRouterRouteEntry", Mode: "update", TargetParam: "TransitRouterRouteEntryId",
					TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterRouteEntryName TransitRouterRouteEntryDescription"),
					Match: map[string]string{"TransitRouterRouteEntryName": "name", "TransitRouterRouteEntryDescription": "transit_router_route_entry_description"}},
				{Name: "delete", Method: "DeleteTransitRouterRouteEntry", Mode: "delete", TargetParam: "TransitRouterRouteEntryId",
					TokenParam: "ClientToken", Inputs: networkInputs("TransitRouterRouteTableId")},
			},
		},
	}
}

func cenRoutePolicies() []Spec {
	return []Spec{
		{
			Kind: "tr-association", Product: "cbn", List: "ListTransitRouterRouteTableAssociations",
			Items: "TransitRouterAssociations", ID: "TransitRouterAttachmentId,TransitRouterRouteTableId",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			ParentKind: "tr-route-table", ParentParam: "TransitRouterRouteTableId",
			Fields: map[string]string{"transit_router_attachment_id": "TransitRouterAttachmentId",
				"transit_router_route_table_id": "TransitRouterRouteTableId", "resource_id": "ResourceId",
				"resource_type": "ResourceType"},
			Links:   []Link{{Path: "TransitRouterRouteTableId", Kind: "tr-route-table", Relation: "member-of"}},
			Project: networkTRBinding,
		},
		{
			Kind: "tr-propagation", Product: "cbn", List: "ListTransitRouterRouteTablePropagations",
			Items: "TransitRouterPropagations", ID: "TransitRouterAttachmentId,TransitRouterRouteTableId",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			ParentKind: "tr-route-table", ParentParam: "TransitRouterRouteTableId",
			Fields: map[string]string{"transit_router_attachment_id": "TransitRouterAttachmentId",
				"transit_router_route_table_id": "TransitRouterRouteTableId", "resource_id": "ResourceId",
				"resource_type": "ResourceType"},
			Links:   []Link{{Path: "TransitRouterRouteTableId", Kind: "tr-route-table", Relation: "member-of"}},
			Project: networkTRBinding,
		},
		{
			Kind: "cen-route-policy", Product: "cbn", List: "DescribeCenRouteMaps", Items: "RouteMaps.RouteMap", ID: "RouteMapId",
			Page: "number", PageParam: "PageNumber", SizeParam: "PageSize", Total: "TotalCount",
			RegionParam: "CenRegionId", ParentKind: "cen", ParentParam: "CenId",
			Fields: map[string]string{"priority": "Priority", "transmit_direction": "TransmitDirection",
				"description": "Description", "map_result": "MapResult", "cen_id": "CenId", "transit_router_route_table_id": "TransitRouterRouteTableId",
				"destination_cidrs": "DestinationCidrBlocks.DestinationCidrBlock", "source_instances": "SourceInstanceIds.SourceInstanceId",
				"next_priority": "NextPriority"},
			Links: []Link{{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true},
				{Path: "TransitRouterRouteTableId", Kind: "tr-route-table", Relation: "applies-to"}},
			Actions: []Action{
				{Name: "create", Method: "CreateCenRouteMap", Mode: "create", ResultID: "RouteMapId",
					RegionParam: "CenRegionId", Inputs: networkInputs("CenId Priority TransmitDirection MapResult Description DestinationCidrBlocks SourceInstanceIds NextPriority TransitRouterRouteTableId"),
					Match: map[string]string{"CenId": "cen_id", "Priority": "priority", "TransmitDirection": "transmit_direction",
						"MapResult": "map_result", "Description": "description", "NextPriority": "next_priority",
						"TransitRouterRouteTableId": "transit_router_route_table_id"}},
				{Name: "update", Method: "ModifyCenRouteMap", Mode: "update", TargetParam: "RouteMapId",
					RegionParam: "CenRegionId", Inputs: networkInputs("CenId Priority MapResult Description DestinationCidrBlocks SourceInstanceIds NextPriority"),
					Match: map[string]string{"CenId": "cen_id", "Priority": "priority", "MapResult": "map_result",
						"Description": "description", "DestinationCidrBlocks": "destination_cidrs", "SourceInstanceIds": "source_instances",
						"NextPriority": "next_priority"}},
				{Name: "delete", Method: "DeleteCenRouteMap", Mode: "delete", TargetParam: "RouteMapId",
					RegionParam: "CenRegionId", Inputs: networkInputs("CenId")},
			},
		},
	}
}

func cenGrantsAndBasicRoutes() []Spec {
	return []Spec{
		{
			Kind: "cen-vpc-grant", Product: "cbn", List: "DescribeGrantRulesToCen", Items: "GrantRules.GrantRule",
			ID:   "CenId,ChildInstanceOwnerId,ChildInstanceId",
			Page: "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			ParentKind: "cen", ParentParam: "CenId",
			Global:   true,
			Defaults: map[string]any{"ProductType": "VPC"},
			Fields: map[string]string{"cen_id": "CenId", "cen_owner_id": "CenOwnerId", "child_instance_id": "ChildInstanceId",
				"child_instance_owner_id": "ChildInstanceOwnerId", "child_instance_region_id": "ChildInstanceRegionId",
				"order_type": "OrderType", "effective_order_type": "EffectiveOrderType"},
			Project: networkCENGrant,
		},
		{
			Kind: "basic-cen-route", Product: "cbn", List: "DescribeCenRegionDomainRouteEntries",
			Items: "CenRouteEntries.CenRouteEntry", ID: "DestinationCidrBlock", State: "Status",
			Page: "number", PageParam: "PageNumber", SizeParam: "PageSize", Total: "TotalCount",
			RegionParam: "CenRegionId", ParentKind: "transit-router", ParentParam: "CenRegionId",
			Fields: map[string]string{"destination_cidr_block": "DestinationCidrBlock", "next_hop_type": "NextHopType",
				"next_hop_instance_id": "NextHopInstanceId", "next_hop_region_id": "NextHopRegionId",
				"preference": "Preference", "type": "Type", "to_other_region_status": "ToOtherRegionStatus"},
			Project: networkBasicRoute,
		},
	}
}

func cenGatewayAttachments() []Spec {
	return []Spec{
		{
			Kind: "tr-vbr-attachment", Product: "cbn", List: "ListTransitRouterVbrAttachments",
			Items: "TransitRouterAttachments", ID: "TransitRouterAttachmentId", Name: "TransitRouterAttachmentName",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			RegionParam: "RegionId", ParentKind: "transit-router", ParentParam: "TransitRouterId",
			Fields: map[string]string{"cen_id": "CenId", "transit_router_id": "TransitRouterId",
				"auto_publish_route_enabled": "AutoPublishRouteEnabled", "vbr_id": "VbrId", "vbr_owner_id": "VbrOwnerId",
				"vbr_region_id": "VbrRegionId"},
			Links: []Link{{Path: "TransitRouterId", Kind: "transit-router", Relation: "attached-to"},
				{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Project: networkHybridAttachment,
		},
		{
			Kind: "tr-vpn-attachment", Product: "cbn", List: "ListTransitRouterVpnAttachments",
			Items: "TransitRouterAttachments", ID: "TransitRouterAttachmentId", Name: "TransitRouterAttachmentName",
			State: "Status",
			Page:  "token", PageParam: "NextToken", SizeParam: "MaxResults", Next: "NextToken",
			RegionParam: "RegionId", ParentKind: "transit-router", ParentParam: "TransitRouterId",
			Fields: map[string]string{"cen_id": "CenId", "transit_router_id": "TransitRouterId",
				"auto_publish_route_enabled": "AutoPublishRouteEnabled", "vpn_id": "VpnId", "vpn_owner_id": "VpnOwnerId",
				"vpn_region_id": "VpnRegionId"},
			Links: []Link{{Path: "TransitRouterId", Kind: "transit-router", Relation: "attached-to"},
				{Path: "CenId", Kind: "cen", Relation: "member-of", Global: true}},
			Project: networkHybridAttachment,
		},
	}
}
