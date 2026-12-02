package aliyun

import (
	cn "github.com/gatework/cloudnet"
)

// ALB and NLB share resource names but have different listener, health, and TLS contracts.
func appNetworkSpecs(product string) []Spec {
	spec := func(kind, list, items, id, name, state, fields string) Spec {
		s := Spec{Kind: kind, Product: product, List: list, Items: items, ID: id, Name: name, State: state, Page: "token", Fields: deliveryFields(fields)}
		if product == "nlb" {
			s.RegionParam = "RegionId"
		}
		return s
	}
	extra, listenerConfig, groupConfig := "LoadBalancerEdition AddressAllocatedMode", "Http2Enabled GzipEnabled RequestTimeout", "CrossZoneEnabled HealthCheckConfig"
	loadResult, defaultCert, caCert, extCert, removeCert := "LoadBalancerId", "Certificates", "CaCertificates", "Certificates", "DissociateAdditionalCertificatesFromListener"
	tlsProtocols := []string{"HTTPS", "QUIC"}
	if product == "nlb" {
		extra, listenerConfig, groupConfig = "LoadBalancerType CrossZoneEnabled ZoneMappings", "StartPort EndPort AlpnEnabled AlpnPolicy ProxyProtocolEnabled CaEnabled CaCertificateIds CertificateIds ServerGroupId", "ConnectionDrainEnabled ConnectionDrainTimeout HealthCheck PreserveClientIpEnabled"
		loadResult, defaultCert, caCert, extCert, removeCert = "LoadbalancerId", "CertificateIds", "CaCertificateIds", "AdditionalCertificateIds", "DisassociateAdditionalCertificatesWithListener"
		tlsProtocols = []string{"TCPSSL"}
	}
	lb := spec(product, "ListLoadBalancers", "LoadBalancers", "LoadBalancerId", "LoadBalancerName", "LoadBalancerStatus", "LoadBalancerName LoadBalancerStatus VpcId AddressType AddressIpVersion DNSName ResourceGroupId DeletionProtectionConfig ModificationProtectionConfig "+extra)
	lb.Links = []Link{{Path: "VpcId", Kind: "vpc", Relation: "in-network"}}
	lbCreate := "LoadBalancerName AddressType AddressIpVersion VpcId ZoneMappings LoadBalancerBillingConfig ResourceGroupId"
	if product == "alb" {
		lbCreate += " LoadBalancerEdition"
	}
	lb.Actions = nativeActions(product, deliveryAction("create", "CreateLoadBalancer", "create", "", loadResult, lbCreate), deliveryUpdate("UpdateLoadBalancerAttribute", "LoadBalancerId", "LoadBalancerName"), deliveryAction("delete", "DeleteLoadBalancer", "delete", "LoadBalancerId", "", ""))
	listener := spec(product+"-listener", "ListListeners", "Listeners", "ListenerId", "ListenerDescription", "ListenerStatus", "LoadBalancerId ListenerDescription ListenerPort ListenerProtocol ListenerStatus IdleTimeout SecurityPolicyId "+listenerConfig)
	listener.Links = []Link{{Path: "LoadBalancerId", Kind: product, Relation: "listens-on"}}
	lc := "LoadBalancerId ListenerDescription ListenerPort ListenerProtocol IdleTimeout SecurityPolicyId CaEnabled " + defaultCert + " " + caCert
	la := deliveryUpdate("UpdateListenerAttribute", "ListenerId", "ListenerDescription IdleTimeout")
	if product == "nlb" {
		lc += " ServerGroupId AlpnEnabled StartPort EndPort"
		listener.Links = append(listener.Links, Link{Path: "ServerGroupId", Kind: "nlb-server-group", Relation: "forwards-to"})
	} else {
		lc += " DefaultActions Http2Enabled"

		listener.Project = albForwardTargets
	}
	listener.Actions = nativeActions(product, deliveryAction("create", "CreateListener", "create", "", "ListenerId", lc), la, deliveryAction("start", "StartListener", "task", "ListenerId", "", ""), deliveryAction("stop", "StopListener", "task", "ListenerId", "", ""), deliveryAction("delete", "DeleteListener", "delete", "ListenerId", "", ""),
		deliveryAction("set-default-certificate", "UpdateListenerAttribute", "task", "ListenerId", "JobId", defaultCert),
		deliveryAction("set-client-trust", "UpdateListenerAttribute", "task", "ListenerId", "JobId", "CaEnabled "+caCert),
		deliveryAction("add-sni-certificate", "AssociateAdditionalCertificatesWithListener", "task", "ListenerId", "JobId", extCert),
		deliveryAction("remove-sni-certificate", removeCert, "task", "ListenerId", "JobId", extCert))
	group := spec(product+"-server-group", "ListServerGroups", "ServerGroups", "ServerGroupId", "ServerGroupName", "ServerGroupStatus", "ServerGroupName ServerGroupStatus ServerGroupType Protocol Scheduler VpcId ServerCount RelatedLoadBalancerIds "+groupConfig)
	group.Links = []Link{{Path: "VpcId", Kind: "vpc", Relation: "in-network"}, {Path: "RelatedLoadBalancerIds", Kind: product, Relation: "serves"}}
	group.Actions = nativeActions(product, deliveryAction("create", "CreateServerGroup", "create", "", "ServerGroupId", "ServerGroupName ServerGroupType Protocol Scheduler VpcId ResourceGroupId HealthCheckConfig"), deliveryUpdate("UpdateServerGroupAttribute", "ServerGroupId", "ServerGroupName Scheduler"), deliveryAction("set-health-check", "UpdateServerGroupAttribute", "task", "ServerGroupId", "JobId", "HealthCheckConfig"), deliveryAction("add-members", "AddServersToServerGroup", "task", "ServerGroupId", "JobId", "Servers"), deliveryAction("remove-members", "RemoveServersFromServerGroup", "task", "ServerGroupId", "JobId", "Servers"), deliveryAction("update-members", "UpdateServerGroupServersAttribute", "task", "ServerGroupId", "JobId", "Servers"), deliveryAction("delete", "DeleteServerGroup", "delete", "ServerGroupId", "", ""))
	member := spec(product+"-member", "ListServerGroupServers", "Servers", "ServerId,Port", "", "Status", "ServerId ServerIp ServerType Port Weight Description Status")
	member.ParentKind, member.ParentParam, member.Project = group.Kind, "ServerGroupId", dependentID
	cert := spec(product+"-certificate-binding", "ListListenerCertificates", "Certificates", "CertificateId", "", "Status", "CertificateId CertificateType IsDefault Status")
	cert.ParentKind, cert.ParentParam, cert.ParentApplies, cert.Project = listener.Kind, "ListenerId", protos(tlsProtocols...), parentCertificateLink
	health := spec(product+"-listener-health", "GetListenerHealthStatus", "ListenerHealthStatus", "ListenerId", "", "", "ListenerPort ListenerProtocol")
	health.ParentKind, health.ParentParam = listener.Kind, "ListenerId"
	if product == "nlb" {
		health.Page = "single"
	}
	health.Project = projectLBHealth
	trust := spec(product+"-client-trust", "GetListenerAttribute", ".", "ListenerId", "", "ListenerStatus", "CaEnabled ListenerId")
	configureListenerTrust(&trust, product, listener.Kind, tlsProtocols)
	specs := []Spec{lb, listener, group, member, cert, health, trust}
	if product == "alb" {
		rule := spec("alb-rule", "ListRules", "Rules", "RuleId", "RuleName", "RuleStatus", "RuleName RuleStatus Direction ListenerId LoadBalancerId Priority")
		rule.Links = []Link{{Path: "ListenerId", Kind: "alb-listener", Relation: "applies-to"}}
		rule.Project = albForwardTargets
		rule.Actions = nativeActions(product, deliveryAction("create", "CreateRule", "create", "", "RuleId", "RuleName ListenerId Direction Priority RuleConditions RuleActions"), deliveryUpdate("UpdateRuleAttribute", "RuleId", "RuleName Priority"), deliveryAction("set-forwarding", "UpdateRuleAttribute", "task", "RuleId", "JobId", "RuleConditions RuleActions"), deliveryAction("delete", "DeleteRule", "delete", "RuleId", "", ""))
		specs = append(specs, rule)
	}
	return specs
}

func configureListenerTrust(trust *Spec, product, listenerKind string, tlsProtocols []string) {
	trust.Page = "single"
	trust.ParentKind, trust.ParentParam, trust.ParentApplies = listenerKind, "ListenerId", protos(tlsProtocols...)
	if product == "alb" {
		trust.ParentApplies = protos("HTTPS")
	}
	issuerField := "CaCertificateIds"
	if product == "alb" {
		issuerField = "CaCertificates"
	}
	trust.Project = func(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
		return projectLBTrust(r, raw[issuerField])
	}
}

func objectsOf(v any) []map[string]any {
	var out []map[string]any
	if items, ok := v.([]any); ok {
		for _, item := range items {
			if obj, ok := item.(map[string]any); ok {
				out = append(out, obj)
			}
		}
	}
	return out
}

// Project the forwarding topology without storing custom response bodies, HTTP headers or cookies.
func albForwardTargets(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
	var out []cn.Relation
	var kinds []string
	for _, key := range []string{"DefaultActions", "RuleActions"} {
		for _, a := range objectsOf(raw[key]) {
			if v, ok := a["Type"].(string); ok {
				kinds = append(kinds, v)
			}
			forward, _ := a["ForwardGroupConfig"].(map[string]any)
			for _, t := range objectsOf(forward["ServerGroupTuples"]) {
				id, _ := t["ServerGroupId"].(string)
				if id == "" {
					continue
				}
				to := r.Ref
				to.Kind, to.ID = "alb-server-group", id
				out = append(out, cn.Relation{From: r.Ref, To: to, Kind: "forwards-to"})
			}
		}
	}
	r.Fields["ActionTypes"] = kinds
	var hosts, paths []string
	for _, c := range objectsOf(raw["RuleConditions"]) {
		for key, dst := range map[string]*[]string{"HostConfig": &hosts, "PathConfig": &paths} {
			item, _ := c[key].(map[string]any)
			vals, _ := item["Values"].([]any)
			for _, v := range vals {
				if s, ok := v.(string); ok {
					*dst = append(*dst, s)
				}
			}
		}
	}
	if len(hosts) > 0 {
		r.Fields["Hosts"] = hosts
	}
	if len(paths) > 0 {
		r.Fields["Paths"] = paths
	}
	return out
}

func projectLBHealth(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
	if _, ok := raw["ServerGroupInfos"].([]any); !ok {
		return nil
	}
	groups := []any{}
	allChecked := len(objectsOf(raw["ServerGroupInfos"])) > 0
	unhealthy := 0
	for _, g := range objectsOf(raw["ServerGroupInfos"]) {
		group := map[string]any{}
		for _, k := range []string{"ServerGroupId", "ActionType", "HealthCheckEnabled", "HeathCheckEnabled"} {
			if v, ok := g[k]; ok {
				group[k] = v
			}
		}
		servers := []any{}
		for _, item := range objectsOf(g["NonNormalServers"]) {
			bad := map[string]any{}
			for _, k := range []string{"Port", "ServerId", "ServerIp", "Status"} {
				if v, ok := item[k]; ok {
					bad[k] = v
				}
			}
			servers = append(servers, bad)
		}
		if _, ok := g["NonNormalServers"].([]any); ok {
			group["NonNormalServers"] = servers
			unhealthy += len(servers)
		} else {
			allChecked = false
		}
		enabled := scalar(g["HealthCheckEnabled"])
		if enabled == "" {
			enabled = scalar(g["HeathCheckEnabled"])
		}
		if enabled != "true" && enabled != "on" {
			allChecked = false
		}
		groups = append(groups, group)
	}
	r.Fields["ServerGroupInfos"] = groups
	if allChecked {
		r.Fields["UnhealthyMemberCount"] = unhealthy
	}
	return nil
}

func projectLBTrust(r *cn.Resource, value any) []cn.Relation {
	ca := certificateIDs(value)
	r.Fields["CaCertificateIds"] = ca
	var links []cn.Relation
	for _, id := range ca {
		certificate := cn.Resource{Ref: r.Ref, Fields: map[string]any{"CertificateId": id}}
		for _, rel := range parentCertificateLink(&certificate, nil, nil) {
			rel.Kind = "trusts"
			links = append(links, rel)
		}
	}
	return links
}
