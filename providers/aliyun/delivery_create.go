package aliyun

import (
	"context"
	"slices"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func phase(state string, allowed ...string) bool {
	return slices.Contains(allowed, strings.ToLower(state))
}
func extractByID(v any, field, id string) map[string]any {
	for _, row := range objectsOf(v) {
		if scalar(row[field]) == id {
			return row
		}
	}
	return nil
}
func asAnyRows(rows []map[string]any) []any {
	out := make([]any, len(rows))
	for i, m := range rows {
		out[i] = m
	}
	return out
}
func verifyCreate(ctx context.Context, p *Provider, c cn.Change, out cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	s := p.byKind[c.Target.Kind]
	var action Action
	for _, a := range s.Actions {
		if a.Name == c.Action {
			action = a
			break
		}
	}
	if action.Mode != "create" {
		return false, false, nil
	}
	if r == nil || out.RequestID == "" && out.ResourceID == "" {
		return true, false, nil
	}
	if action.ResultID != "" && out.ResourceID != r.Ref.ID {
		return true, false, nil
	}
	if action.ResultID == "" && r.Ref != c.Target {
		return true, false, nil
	}
	want := clone(c.Parameters)
	return observeNativeCreation(ctx, p, c, s, r, want)
}

type creationReader func(method string, params map[string]any) (map[string]any, error)

func (p *Provider) creationReader(ctx context.Context, product string, ref cn.ResourceRef) creationReader {
	return func(method string, params map[string]any) (map[string]any, error) {
		if product == "nlb" || product == "slb" {
			params["RegionId"] = ref.Region
		}
		return p.caller.Call(ctx, product, ref.Account, ref.Region, method, params)
	}
}

func observeNativeCreation(ctx context.Context, p *Provider, c cn.Change, s Spec, r *cn.Resource, want map[string]any) (bool, bool, error) {
	read := p.creationReader(ctx, s.Product, r.Ref)
	var raw map[string]any
	var err error
	switch r.Ref.Kind {
	case "alb", "nlb":
		if !phase(r.State, "active") {
			return true, false, nil
		}
		raw, err = read("GetLoadBalancerAttribute", map[string]any{"LoadBalancerId": r.Ref.ID})
	case "alb-listener", "nlb-listener":
		if !phase(r.State, "running", "stopped") {
			return true, false, nil
		}
		raw, err = read("GetListenerAttribute", map[string]any{"ListenerId": r.Ref.ID})
	case "alb-server-group", "nlb-server-group":
		return observeServerGroupCreation(r, want, read)
	case "alb-rule":
		if !phase(r.State, "available") {
			return true, false, nil
		}
		var b map[string]any
		b, err = read("ListRules", map[string]any{"RuleIds": []string{r.Ref.ID}})
		raw = extractByID(b["Rules"], "RuleId", r.Ref.ID)
	case "clb":
		if !phase(r.State, "active") {
			return true, false, nil
		}
		raw, err = read("DescribeLoadBalancerAttribute", map[string]any{"LoadBalancerId": r.Ref.ID})
	case "clb-listener":
		return observeClassicListenerCreation(c, r, want, read)
	case "clb-sni-binding":
		return observeSNIBindingCreation(r, want, read)
	case "clb-server-group", "clb-primary-backup-group":
		return observeClassicGroupCreation(r, want, read)
	case "cdn-domain", "dcdn-domain":
		return observeDomainCreation(r, want, read, s.Product)
	case "esa-site":
		if !phase(r.State, "pending", "active") {
			return true, false, nil
		}
		raw = r.Fields // A pending site has been registered. Activation is a separately verified action.
	case "esa-record":
		b, e := read("GetRecord", map[string]any{"RecordId": r.Ref.ID})
		if e != nil {
			return true, false, e
		}
		raw, _ = at(b, "RecordModel").(map[string]any)
		raw = clone(raw)
		raw["Type"], raw["SourceType"] = raw["RecordType"], raw["RecordSourceType"]
	case "certificate-order": // The cloud order is the result of a package request; approval and issuance have independent states.
		return observeCertificateOrderCreation(ctx, p, r, want)
	default:
		return false, false, nil
	}
	return true, err == nil && raw != nil && deliveryMatches(raw, want), err
}

func observeClassicListenerCreation(c cn.Change, r *cn.Resource, want map[string]any, read creationReader) (bool, bool, error) {
	if !phase(r.State, "running", "stopped") {
		return true, false, nil
	}
	proto := strings.ToUpper(strings.TrimPrefix(c.Action, "create-"))
	q, e := clbListenerTarget(proto, false)(r.Ref)
	if e != nil {
		return true, false, e
	}
	raw, err := read("DescribeLoadBalancer"+proto+"ListenerAttribute", q)

	return true, err == nil && raw != nil && deliveryMatches(raw, want), err
}

func observeSNIBindingCreation(r *cn.Resource, want map[string]any, read creationReader) (bool, bool, error) {
	if scalar(want["LoadBalancerId"]) == "" || scalar(want["ListenerPort"]) == "" {
		return true, false, nil
	}
	b, e := read("DescribeDomainExtensions", map[string]any{"DomainExtensionId": r.Ref.ID, "LoadBalancerId": want["LoadBalancerId"], "ListenerPort": want["ListenerPort"]})
	if e != nil {
		return true, false, e
	}
	raw := extractByID(at(b, "DomainExtensions.DomainExtension"), "DomainExtensionId", r.Ref.ID)
	delete(want, "LoadBalancerId")
	delete(want, "ListenerPort")
	return true, raw != nil && deliveryMatches(raw, want), nil
}

func observeServerGroupCreation(r *cn.Resource, want map[string]any, read creationReader) (bool, bool, error) {
	if !phase(r.State, "available") {
		return true, false, nil
	}
	b, err := read("ListServerGroups", map[string]any{"ServerGroupIds": []string{r.Ref.ID}})
	raw := extractByID(b["ServerGroups"], "ServerGroupId", r.Ref.ID)
	if r.Ref.Kind == "nlb-server-group" {
		if v, ok := want["HealthCheckConfig"]; ok {
			want["HealthCheck"] = v
			delete(want, "HealthCheckConfig")
		}
	}
	return true, err == nil && raw != nil && deliveryMatches(raw, want), err
}

func observeDomainCreation(r *cn.Resource, want map[string]any, read creationReader, product string) (bool, bool, error) {
	if !phase(r.State, "online") {
		return true, false, nil
	}
	method, container, source := "DescribeCdnDomainDetail", "GetDomainDetailModel", "SourceModels.SourceModel"
	if product == "dcdn" {
		method, container, source = "DescribeDcdnDomainDetail", "DomainDetail", "Sources.Source"
	}
	b, e := read(method, map[string]any{"DomainName": r.Ref.ID})
	if e != nil {
		return true, false, e
	}
	raw, _ := b[container].(map[string]any)
	raw = clone(raw)
	raw["Sources"] = at(raw, source)
	if v := want["Sources"]; v != nil {
		rows, e := edgeSourceRows(v)
		if e != nil {
			return true, false, e
		}
		want["Sources"] = asAnyRows(rows)
	}
	return true, raw != nil && deliveryMatches(raw, want), nil
}

func observeClassicGroupCreation(r *cn.Resource, want map[string]any, read creationReader) (bool, bool, error) {
	group, backend := "VServerGroup", "BackendServers"
	path := "BackendServers.BackendServer"
	if r.Ref.Kind == "clb-primary-backup-group" {
		group, backend, path = "MasterSlaveServerGroup", "MasterSlaveBackendServers", "MasterSlaveBackendServers.MasterSlaveBackendServer"
	}
	raw, err := read("Describe"+group+"Attribute", map[string]any{group + "Id": r.Ref.ID})
	if v := want[backend]; v != nil {
		rows := jsonRows(v)
		if len(rows) == 0 {
			return true, false, nil
		}
		flat := clone(raw)
		flat[backend] = at(raw, path)
		raw = flat
		want[backend] = asAnyRows(rows)
	}
	return true, err == nil && raw != nil && deliveryMatches(raw, want), err
}

func observeCertificateOrderCreation(ctx context.Context, p *Provider, r *cn.Resource, want map[string]any) (bool, bool, error) {
	requested, e := packageRequestNames(want)
	if e != nil {
		return true, false, e
	}
	if !phase(r.State, "checking", "issued", "willexpired") || !matchIssuedDomains(r, requested) {
		return true, false, nil
	}
	if v := want["ProductCode"]; v != nil && !equivalent(v, r.Fields["ProductCode"]) {
		return true, false, nil
	}
	if v := want["ValidateType"]; v != nil && !phase(r.State, "issued", "willexpired") {
		rows, e := childRows(ctx, p, "certificate-validation", r)
		if e != nil {
			return true, false, e
		}
		for _, row := range rows {
			if equivalent(v, row.Fields["ValidateType"]) {
				return true, true, nil
			}
		}
		return true, false, nil
	}
	return true, true, nil
}

func matchIssuedDomains(r *cn.Resource, requested []string) bool {
	domain := scalar(r.Fields["Domain"])
	if domain == "" {
		domain = scalar(r.Fields["CommonName"])
		if alt := scalar(r.Fields["Sans"]); alt != "" {
			domain = alt // CAS defines Sans as all bound names on issued certificate rows.
		}
	}
	observed, e := packageNames(domain)
	return e == nil && slices.Equal(requested, observed)
}
