package aliyun

import (
	"errors"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

// Most ESA child APIs require both the site ID and the site's native item ID.
func esaTarget(key string, numeric bool) func(cn.ResourceRef) (map[string]any, error) {
	return func(r cn.ResourceRef) (map[string]any, error) {
		parts := strings.SplitN(r.ID, "/", 2)
		if len(parts) != 2 || parts[1] == "" {
			return nil, errors.New("ESA target must be site/item")
		}
		site, e := strconv.ParseInt(parts[0], 10, 64)
		if e != nil || site <= 0 {
			return nil, errors.New("invalid ESA site")
		}
		m := map[string]any{"SiteId": site, key: parts[1]}
		if numeric {
			id, e := strconv.ParseInt(parts[1], 10, 64)
			if e != nil || id <= 0 {
				return nil, errors.New("invalid ESA item identifier")
			}
			m[key] = id
		}
		return m, nil
	}
}
func esaSpecs() []Spec {
	site := Spec{Kind: "esa-site", Product: "esa", Global: true, List: "ListSites", Items: "Sites", ID: "SiteId", Name: "SiteName", State: "Status", Page: "number", SizeParam: "PageSize", Fields: deliveryFields("SiteName SiteId Status AccessType Coverage CnameZone NameServerList VerifyCode PlanName InstanceId ResourceGroupId")}
	site.Actions = []Action{deliveryAction("create", "CreateSite", "create", "", "SiteId", "SiteName AccessType Coverage InstanceId ResourceGroupId"), numberTarget(deliveryUpdate("UpdateSiteCoverage", "SiteId", "Coverage")), numberTarget(deliveryAction("verify", "VerifySite", "task", "SiteId", "", "")), numberTarget(deliveryAction("pause-proxy", "UpdateSitePause", "task", "SiteId", "", "Paused")), numberTarget(deliveryAction("stop", "StopSite", "task", "SiteId", "", "")), numberTarget(deliveryAction("recover", "RecoverSite", "task", "SiteId", "", "")), numberTarget(deliveryAction("delete", "DeleteSite", "delete", "SiteId", "", "")), numberTarget(deliveryAction("purge", "PurgeCaches", "task", "SiteId", "TaskId", "Content Type Force")), numberTarget(deliveryAction("preload", "PreloadCaches", "task", "SiteId", "TaskId", "Content"))}
	record := esaProxyRecord()
	pool := esaOriginPool(&site)
	rules := esaRuleSpecs(&site)
	cert := esaCertificate(&site)
	specs := []Spec{site, record, pool, cert}
	specs = append(specs, rules...)
	for _, kind := range []string{"purge", "preload"} {
		method := "DescribePurgeTasks"
		if kind == "preload" {
			method = "DescribePreloadTasks"
		}
		t := esaChild(kind+"-task", method, "Tasks", "TaskId", "", "Status", "TaskId Status Type Process CreateTime")
		if kind == "preload" {
			delete(t.Fields, "Type")
		}
		t.Project = func(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
			if c := numberField(raw["Content"]); c != "" {
				r.Ref.ID += "/" + urlEvidenceKey(c)
			}
			return dependentID(r, p, raw)
		}
		specs = append(specs, t)
	}

	metrics := Spec{Kind: "esa-traffic", Product: "esa", Global: true, ParentKind: site.Kind, ParentQuery: numericParent("SiteId"), List: "DescribeSiteTimeSeriesData", Items: ".", Page: "single", Defaults: map[string]any{"Fields": []any{map[string]any{"FieldName": "Traffic"}}}, Fields: deliveryFields("StartTime EndTime Interval SamplingRate Data SummarizedData"), Project: func(r *cn.Resource, p *cn.Resource, _ map[string]any) []cn.Relation { r.Ref.ID = p.Ref.ID; return nil }}
	return append(specs, metrics)
}

func esaChild(kind, method, items, id, name, status, fields string) Spec {
	return Spec{Kind: "esa-" + kind, Product: "esa", Global: true, ParentKind: "esa-site", ParentQuery: numericParent("SiteId"), List: method, Items: items, ID: id, Name: name, State: status, Page: "number", SizeParam: "PageSize", Fields: deliveryFields(fields)}
}

func esaProxyRecord() Spec {
	record := esaChild("record", "ListRecords", "Records", "RecordId", "RecordName", "", "SiteId RecordId RecordName RecordCname RecordType RecordSourceType Proxied Ttl HostPolicy HttpPorts HttpsPorts")
	record.Defaults = map[string]any{"Proxied": true}
	record.Project = func(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
		if x := at(raw, "Data.Value"); edgeAddress(scalar(x)) {
			r.Fields["Origin"] = x
		}
		return nil
	}
	recCreate := deliveryAction("create", "CreateRecord", "create", "", "RecordId", "RecordName SiteId Type SourceType Data Proxied Ttl")
	recCreate.Validate = func(_ cn.ResourceRef, p map[string]any) error {
		if p["Proxied"] != true {
			return errors.New("ESA acceleration record must enable proxying")
		}
		switch p["Type"] {
		case "A/AAAA", "CNAME":
		default:
			return errors.New("unsupported acceleration record type")
		}
		return nil
	}
	recUpdate := numberTarget(deliveryAction("update", "UpdateRecord", "update", "RecordId", "", "Ttl Data SourceType"))
	recUpdate.Match = deliveryFields("Ttl SourceType:RecordSourceType")
	recUpdate.Validate = func(_ cn.ResourceRef, params map[string]any) error {
		if params["Ttl"] == nil || params["Data"] == nil {
			return errors.New("TTL update requires Ttl and existing Data; use set-origin to change the origin")
		}
		return nil
	}
	record.Actions = []Action{recCreate, recUpdate, numberTarget(deliveryAction("set-origin", "UpdateRecord", "task", "RecordId", "", "Data SourceType")), numberTarget(deliveryAction("delete", "DeleteRecord", "delete", "RecordId", "", ""))}
	return record
}

func esaOriginPool(site *Spec) Spec {
	safeOrigins := func(_ cn.ResourceRef, p map[string]any) error {
		v, ok := p["Origins"]
		if !ok {
			return nil
		}
		rows := objectsOf(v)
		if len(rows) == 0 {
			return errors.New("parameter Origins must contain origin objects")
		}
		for _, item := range rows {
			for k := range item {
				switch k {
				case "Address", "Enabled", "Type", "Weight", "Port":
				default:
					return errors.New("unsupported origin pool parameter")
				}
			}
		}
		return nil
	}
	pool := esaChild("origin-pool", "ListOriginPools", "OriginPools", "Id", "Name", "", "SiteId Name Enabled RecordName ReferenceLBCount")
	pool.Project = func(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
		dependentID(r, p, raw)
		var out []any
		for _, o := range objectsOf(raw["Origins"]) {
			next := map[string]any{}
			for _, k := range []string{"Address", "Enabled", "Type", "Weight", "Port"} {
				if v, ok := o[k]; ok {
					next[k] = v
				}
			}
			out = append(out, next)
		}
		r.Fields["Origins"] = out
		return nil
	}
	poolCreate := deliveryAction("create", "CreateOriginPool", "task", "", "Id", "SiteId Name Enabled Origins")
	poolCreate.Validate = safeOrigins
	poolUpdate := deliveryAction("update", "UpdateOriginPool", "task", "", "", "Enabled Origins")
	poolUpdate.TargetQuery = esaTarget("Id", true)
	poolUpdate.Validate = safeOrigins
	poolDel := deliveryAction("delete", "DeleteOriginPool", "delete", "", "", "")
	poolDel.TargetQuery = esaTarget("Id", true)
	poolCreate.Name = "create-origin-pool"
	poolCreate.TargetParam = "SiteId"
	poolCreate.TargetQuery = numericNativeTarget("SiteId")
	poolCreate.Inputs = strings.Fields("Name Enabled Origins")
	site.Actions = append(site.Actions, poolCreate)
	pool.Actions = []Action{poolUpdate, poolDel}
	return pool
}

func esaRuleSpecs(site *Spec) []Spec {
	var rules []Spec
	for _, kind := range []string{"cache", "origin"} {
		native, extra := "CacheRule", "BrowserCacheMode BrowserCacheTtl BypassCache EdgeCacheMode EdgeCacheTtl QueryString QueryStringMode ServeStale"
		if kind == "origin" {
			native, extra = "OriginRule", "OriginHost OriginHttpPort OriginHttpsPort OriginScheme OriginSni OriginVerify DnsRecord"
		}
		s := esaChild(kind+"-rule", "List"+native+"s", "Configs", "ConfigId", "RuleName", "RuleEnable", "ConfigId ConfigType Rule RuleName RuleEnable Sequence SiteVersion "+extra)
		s.Project = func(r *cn.Resource, parent *cn.Resource, raw map[string]any) []cn.Relation {
			if rule := scalar(r.Fields["Rule"]); rule != "" && !safeESAExpression(rule) {
				delete(r.Fields, "Rule")
				r.Fields["RuleInspection"] = "requires-product-review"
			}
			return dependentID(r, parent, raw)
		}
		update := deliveryUpdate("Update"+native, "", "RuleName RuleEnable Rule "+extra)
		update.TargetQuery = esaTarget("ConfigId", true)
		del := deliveryAction("delete", "Delete"+native, "delete", "", "", "")
		del.TargetQuery = esaTarget("ConfigId", true)
		seq := deliveryUpdate("UpdateConfigSequence", "", "Sequence")
		seq.Name = "reorder"
		seq.TargetQuery = esaTarget("ConfigId", true)
		site.Actions = append(site.Actions, numberTarget(deliveryAction("create-"+kind+"-rule", "Create"+native, "task", "SiteId", "ConfigId", "SiteVersion RuleName RuleEnable Rule Sequence "+extra)))
		s.Actions = []Action{update, seq, del}
		rules = append(rules, s)
	}
	return rules
}

func esaCertificate(site *Spec) Spec {
	cert := esaChild("certificate", "ListCertificates", "Result", "Id", "Name", "Status", "Id CasId CommonName CreateTime FingerprintSha256 Name NotAfter NotBefore Region SAN SerialNumber Type Status")
	cert.Project = func(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
		dependentID(r, p, raw)
		id := numberField(raw["CasId"])
		reg := numberField(raw["Region"])
		if id == "" || reg == "" {
			return nil
		}
		to := r.Ref
		to.ID, to.Region, to.Kind = id, reg, "certificate"
		return []cn.Relation{{From: r.Ref, To: to, Kind: "uses-certificate"}}
	}
	set := deliveryAction("install", "SetCertificate", "task", "", "Id", "SiteId Type CasId Region Certificate PrivateKey Name")
	set.Secrets = []string{"Certificate", "PrivateKey"}
	rotate := deliveryAction("rotate", "SetCertificate", "task", "", "Id", "Type CasId Region Certificate PrivateKey Name")
	rotate.Secrets = set.Secrets
	rotate.TargetQuery = esaTarget("Id", false)
	delCert := deliveryAction("delete", "DeleteCertificate", "delete", "", "", "")
	delCert.TargetQuery = esaTarget("Id", false)
	set.Name = "install-certificate"
	set.TargetParam = "SiteId"
	set.TargetQuery = numericNativeTarget("SiteId")
	set.Inputs = strings.Fields("Type CasId Region Certificate PrivateKey Name")
	site.Actions = append(site.Actions, set, numberTarget(deliveryAction("apply-free-certificate", "ApplyCertificate", "task", "SiteId", "", "Domains AlgType Type")))
	cert.Actions = []Action{rotate, delCert}
	return cert
}
