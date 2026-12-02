package aliyun

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func classicSpecs() []Spec {

	lb := classicSpec("clb", "DescribeLoadBalancers", "LoadBalancers.LoadBalancer", "LoadBalancerId", "LoadBalancerName", "LoadBalancerStatus", "LoadBalancerName VpcId VSwitchId Address AddressType AddressIPVersion NetworkType MasterZoneId SlaveZoneId PayType LoadBalancerSpec DeleteProtection ModificationProtectionStatus ResourceGroupId")
	lb.Page = "number"
	lb.Links = []Link{{Path: "VpcId", Kind: "vpc", Relation: "in-network"}, {Path: "VSwitchId", Kind: "vswitch", Relation: "in-subnet"}}
	create := deliveryAction("create", "CreateLoadBalancer", "create", "", "LoadBalancerId", "LoadBalancerName AddressType AddressIPVersion VpcId VSwitchId MasterZoneId SlaveZoneId ResourceGroupId Address Bandwidth")
	create.TokenParam = "ClientToken"
	lb.Actions = nativeActions("slb", create, deliveryUpdate("SetLoadBalancerName", "LoadBalancerId", "LoadBalancerName"), deliveryAction("add-default-members", "AddBackendServers", "task", "LoadBalancerId", "", "BackendServers"), deliveryAction("update-default-members", "SetBackendServers", "task", "LoadBalancerId", "", "BackendServers"), deliveryAction("remove-default-members", "RemoveBackendServers", "task", "LoadBalancerId", "", "BackendServers"), deliveryAction("delete", "DeleteLoadBalancer", "delete", "LoadBalancerId", "", ""))
	listener := classicListener()
	byListener := func(portProto bool) func(cn.Resource) map[string]any {
		return func(r cn.Resource) map[string]any {
			fields := map[string]any{"LoadBalancerId": r.Fields["LoadBalancerId"], "ListenerPort": r.Fields["ListenerPort"]}
			if portProto {
				fields["ListenerProtocol"] = strings.ToLower(numberField(r.Fields["ListenerProtocol"]))
			}
			return fields
		}
	}
	dom := classicSpec("clb-sni-binding", "DescribeDomainExtensions", "DomainExtensions.DomainExtension", "DomainExtensionId", "Domain", "", "Domain ServerCertificateId")
	dom.ParentKind, dom.ParentApplies, dom.ParentQuery = listener.Kind, protos("HTTPS"), byListener(false)
	dom.Links = []Link{{Path: "ServerCertificateId", Kind: "clb-server-certificate", Relation: "uses-certificate"}}
	dom.Actions = nativeActions("slb", deliveryAction("create", "CreateDomainExtension", "create", "", "DomainExtensionId", "LoadBalancerId ListenerPort Domain ServerCertificateId"), deliveryUpdate("SetDomainExtensionAttribute", "DomainExtensionId", "ServerCertificateId"), deliveryAction("delete", "DeleteDomainExtension", "delete", "DomainExtensionId", "", ""))
	rule := classicSpec("clb-rule", "DescribeRules", "Rules.Rule", "RuleId", "RuleName", "", "RuleName Domain Url VServerGroupId Scheduler")
	rule.ParentKind, rule.ParentApplies, rule.ParentQuery = listener.Kind, protos("HTTP", "HTTPS"), byListener(true)
	rule.Links = []Link{{Path: "VServerGroupId", Kind: "clb-server-group", Relation: "forwards-to"}}
	delRule := deliveryAction("delete", "DeleteRules", "delete", "", "", "")
	delRule.TargetQuery = func(r cn.ResourceRef) (map[string]any, error) {
		ids, _ := json.Marshal([]string{r.ID})
		return map[string]any{"RuleIds": string(ids)}, nil
	}
	createRule := deliveryAction("create-rules", "CreateRules", "task", "", "", "RuleList")
	createRule.TargetQuery = clbListenerTarget("", true)
	listener.Actions = append(listener.Actions, nativeActions("slb", createRule)...)
	rule.Actions = nativeActions("slb", deliveryUpdate("SetRule", "RuleId", "RuleName VServerGroupId Scheduler"), delRule)
	vsg := classicSpec("clb-server-group", "DescribeVServerGroups", "VServerGroups.VServerGroup", "VServerGroupId", "VServerGroupName", "", "VServerGroupName ServerCount")
	vsg.ParentKind, vsg.ParentParam = lb.Kind, "LoadBalancerId"
	vsg.Actions = nativeActions("slb", deliveryAction("create", "CreateVServerGroup", "create", "", "VServerGroupId", "LoadBalancerId VServerGroupName BackendServers"), deliveryUpdate("SetVServerGroupAttribute", "VServerGroupId", "VServerGroupName"), deliveryAction("add-members", "AddVServerGroupBackendServers", "task", "VServerGroupId", "", "BackendServers"), deliveryAction("replace-members", "ModifyVServerGroupBackendServers", "task", "VServerGroupId", "", "OldBackendServers NewBackendServers"), deliveryAction("remove-members", "RemoveVServerGroupBackendServers", "task", "VServerGroupId", "", "BackendServers"), deliveryAction("delete", "DeleteVServerGroup", "delete", "VServerGroupId", "", ""))
	msg := classicSpec("clb-primary-backup-group", "DescribeMasterSlaveServerGroups", "MasterSlaveServerGroups.MasterSlaveServerGroup", "MasterSlaveServerGroupId", "MasterSlaveServerGroupName", "", "MasterSlaveServerGroupName")
	msg.ParentKind, msg.ParentParam = lb.Kind, "LoadBalancerId"
	msg.Actions = nativeActions("slb", deliveryAction("create", "CreateMasterSlaveServerGroup", "create", "", "MasterSlaveServerGroupId", "LoadBalancerId MasterSlaveServerGroupName MasterSlaveBackendServers"), deliveryAction("delete", "DeleteMasterSlaveServerGroup", "delete", "MasterSlaveServerGroupId", "", ""))
	member := classicSpec("clb-group-member", "DescribeVServerGroupAttribute", "BackendServers.BackendServer", "ServerId,Port", "", "", "ServerId ServerIp Type Port Weight")
	member.ParentKind, member.ParentParam, member.Project = vsg.Kind, "VServerGroupId", dependentID
	def := classicSpec("clb-default-member", "DescribeLoadBalancerAttribute", "BackendServers.BackendServer", "ServerId", "", "", "ServerId ServerIp Type Weight")
	def.ParentKind, def.ParentParam, def.Project = lb.Kind, "LoadBalancerId", dependentID
	health := classicSpec("clb-member-health", "DescribeHealthStatus", "BackendServers.BackendServer", "ServerId,ListenerPort,Protocol,Port", "", "ServerHealthStatus", "ServerId ServerIp ListenerPort Protocol Port ServerHealthStatus")
	health.ParentKind, health.ParentParam, health.Project = lb.Kind, "LoadBalancerId", dependentID
	cert := classicSpec("clb-server-certificate", "DescribeServerCertificates", "ServerCertificates.ServerCertificate", "ServerCertificateId", "ServerCertificateName", "", "ServerCertificateName CommonName ExpireTime ExpireTimeStamp Fingerprint ResourceGroupId AliCloudCertificateId AliCloudCertificateName SubjectAlternativeNames.SubjectAlternativeName")
	upload := deliveryAction("upload", "UploadServerCertificate", "create", "", "ServerCertificateId", "ServerCertificateName ResourceGroupId AliCloudCertificateId AliCloudCertificateName AliCloudCertificateRegionId ServerCertificate PrivateKey")
	upload.Secrets = []string{"ServerCertificate", "PrivateKey"}
	cert.Actions = nativeActions("slb", upload, deliveryUpdate("SetServerCertificateName", "ServerCertificateId", "ServerCertificateName"), deliveryAction("delete", "DeleteServerCertificate", "delete", "ServerCertificateId", "", ""))
	ca := classicSpec("clb-ca-certificate", "DescribeCACertificates", "CACertificates.CACertificate", "CACertificateId", "CACertificateName", "", "CACertificateName CommonName ExpireTime ExpireTimeStamp Fingerprint ResourceGroupId")
	cau := deliveryAction("upload", "UploadCACertificate", "create", "", "CACertificateId", "CACertificateName CACertificate ResourceGroupId")
	cau.Secrets = []string{"CACertificate"}
	ca.Actions = nativeActions("slb", cau, deliveryUpdate("SetCACertificateName", "CACertificateId", "CACertificateName"), deliveryAction("delete", "DeleteCACertificate", "delete", "CACertificateId", "", ""))
	primary := classicSpec("clb-primary-backup-member", "DescribeMasterSlaveServerGroupAttribute", "MasterSlaveBackendServers.MasterSlaveBackendServer", "ServerId,Port", "", "", "ServerId Port Type ServerType Weight")
	primary.ParentKind, primary.ParentParam, primary.Project = msg.Kind, "MasterSlaveServerGroupId", dependentID
	return []Spec{lb, listener, dom, rule, vsg, msg, member, def, health, cert, ca, primary}
}
func classicSpec(kind, list, items, id, name, status, fields string) Spec {
	return Spec{Product: "slb", Kind: kind, List: list, Items: items, ID: id, Name: name, State: status, Fields: deliveryFields(fields), Page: "single", RegionParam: "RegionId"}
}

func classicListener() Spec {
	listener := classicSpec("clb-listener", "DescribeLoadBalancerListeners", "Listeners", "LoadBalancerId,ListenerProtocol,ListenerPort", "Description", "Status", "LoadBalancerId ListenerPort ListenerProtocol Description Bandwidth Scheduler VServerGroupId ServerCertificateId:HTTPSListenerConfig.ServerCertificateId CACertificateId:HTTPSListenerConfig.CACertificateId")
	listener.Page = "token"
	listener.Links = []Link{{Path: "LoadBalancerId", Kind: "clb", Relation: "listens-on"}, {Path: "HTTPSListenerConfig.ServerCertificateId", Kind: "clb-server-certificate", Relation: "uses-certificate"}, {Path: "HTTPSListenerConfig.CACertificateId", Kind: "clb-ca-certificate", Relation: "trusts"}, {Path: "VServerGroupId", Kind: "clb-server-group", Relation: "forwards-to"}}
	listener.Project = func(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
		r.Ref.ID = numberField(raw["LoadBalancerId"]) + "/" + strings.ToUpper(numberField(raw["ListenerProtocol"])) + "/" + numberField(raw["ListenerPort"])
		return nil
	}
	// Bind every operation for a listener to its immutable load balancer, protocol and port.
	for _, protocol := range []string{"HTTP", "HTTPS", "TCP", "UDP"} {
		args := "LoadBalancerId ListenerPort Bandwidth BackendServerPort VServerGroupId Description Scheduler"
		if protocol == "HTTP" || protocol == "HTTPS" {
			args += " HealthCheck"
		}
		if protocol == "HTTPS" {
			args += " ServerCertificateId CACertificateId TLSCipherPolicy"
		}
		listener.Actions = append(listener.Actions, deliveryAction("create-"+strings.ToLower(protocol), "CreateLoadBalancer"+protocol+"Listener", "create", "", "", args))
		method := "SetLoadBalancer" + protocol + "ListenerAttribute"
		update := deliveryAction("update-"+strings.ToLower(protocol), method, "update", "", "", "Description Bandwidth Scheduler")
		update.Match = deliveryFields("Description Bandwidth Scheduler")
		update.TargetQuery = clbListenerTarget(protocol, false)
		listener.Actions = append(listener.Actions, update)
	}
	for _, action := range []Action{deliveryAction("start", "StartLoadBalancerListener", "task", "", "", ""), deliveryAction("stop", "StopLoadBalancerListener", "task", "", "", ""), deliveryAction("delete", "DeleteLoadBalancerListener", "delete", "", "", ""), deliveryAction("set-default-certificate", "SetLoadBalancerHTTPSListenerAttribute", "update", "", "", "ServerCertificateId"), deliveryAction("set-client-trust", "SetLoadBalancerHTTPSListenerAttribute", "update", "", "", "CACertificateId")} {
		if action.Mode == "update" {
			action.Match = map[string]string{action.Inputs[0]: action.Inputs[0]}
			action.TargetQuery = clbListenerTarget("HTTPS", false)
		} else {
			action.TargetQuery = clbListenerTarget("", true)
		}
		listener.Actions = append(listener.Actions, action)
	}
	listener.Actions = nativeActions("slb", listener.Actions...)
	return listener
}

func clbListenerTarget(expect string, includeProtocol bool) func(cn.ResourceRef) (map[string]any, error) {
	return func(r cn.ResourceRef) (map[string]any, error) {
		parts := strings.Split(r.ID, "/")
		if len(parts) != 3 || parts[0] == "" {
			return nil, fmt.Errorf("CLB listener target must contain load balancer, protocol and port")
		}
		p, err := strconv.Atoi(parts[2])
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid CLB listener port")
		}
		proto := strings.ToUpper(parts[1])
		switch proto {
		case "HTTP", "HTTPS", "TCP", "UDP":
		default:
			return nil, fmt.Errorf("invalid CLB listener protocol")
		}
		if expect != "" && expect != proto {
			return nil, fmt.Errorf("action requires a %s listener", expect)
		}
		out := map[string]any{"LoadBalancerId": parts[0], "ListenerPort": p}
		if includeProtocol {
			out["ListenerProtocol"] = strings.ToLower(proto)
		}
		return out, nil
	}
}
