package aliyun

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

// Native Functions can include AccessKeys and signing keys. Persist only the known non-secret arguments.
var edgeArgs = map[string]string{
	"forward_scheme":         "enable scheme_origin scheme_origin_port",
	"set_req_host_header":    "domain_name",
	"https_origin_sni":       "https_origin_sni",
	"dynamic":                "enable",
	"filetype_based_ttl_set": "file_type ttl weight",
	"path_based_ttl_set":     "path ttl weight",
	"https_force":            "enable",
}

func permittedEdgeArg(fn, arg string) bool {
	return slices.Contains(strings.Fields(edgeArgs[fn]), arg)
}
func edgeConfigInput(_ cn.ResourceRef, p map[string]any) error {
	v, ok := p["Functions"].(string)
	if !ok {
		return errors.New("parameter Functions must be a JSON array encoded as a string")
	}
	var fs []struct {
		Name string `json:"functionName"`
		Args []struct {
			Name  string `json:"argName"`
			Value string `json:"argValue"`
		} `json:"functionArgs"`
	}
	dec := json.NewDecoder(strings.NewReader(v))
	dec.DisallowUnknownFields()
	if !json.Valid([]byte(v)) || dec.Decode(&fs) != nil || len(fs) == 0 {
		return errors.New("invalid edge function definition")
	}
	for _, f := range fs {
		if _, ok := edgeArgs[f.Name]; !ok || len(f.Args) == 0 {
			return errors.New("unsupported edge function")
		}
		for _, a := range f.Args {
			if !permittedEdgeArg(f.Name, a.Name) || !safeEdgeArg(a.Name, a.Value) {
				return errors.New("unsupported edge function argument")
			}
		}
	}
	return nil
}
func domainURLs(r cn.ResourceRef, p map[string]any) error {
	v, _ := p["ObjectPath"].(string)
	if strings.TrimSpace(v) == "" {
		return errors.New("one or more URLs required")
	}
	for part := range strings.FieldsSeq(v) {
		u, e := url.Parse(part)
		if e != nil || u.User != nil || sensitiveURL(u) || u.Fragment != "" || !(u.Scheme == "http" || u.Scheme == "https") || !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(r.ID, ".")) {
			return errors.New("URL must target the selected acceleration domain")
		}
	}
	return nil
}
func edgeDomainSpecs(product string) []Spec {
	isD := product == "dcdn"
	list, add, update, start, stop, del := "DescribeUserDomains", "AddCdnDomain", "ModifyCdnDomain", "StartCdnDomain", "StopCdnDomain", "DeleteCdnDomain"
	writeConfig, delConfig, setCert := "BatchSetCdnDomainConfig", "DeleteSpecificConfig", "SetCdnDomainSSLCertificate"
	purge, preload := "RefreshObjectCaches", "PushObjectCache"
	protocol, extra := "SslProtocol", "CdnType Coverage"
	if isD {
		list, add, update, start, stop, del = "DescribeDcdnUserDomains", "AddDcdnDomain", "UpdateDcdnDomain", "StartDcdnDomain", "StopDcdnDomain", "DeleteDcdnDomain"
		writeConfig, delConfig, setCert = "BatchSetDcdnDomainConfigs", "DeleteDcdnSpecificConfig", "SetDcdnDomainSSLCertificate"
		purge, preload = "RefreshDcdnObjectCaches", "PreloadDcdnObjectCaches"
		protocol, extra = "SSLProtocol", "FunctionType Scene"
	}
	domain := Spec{Kind: product + "-domain", Product: product, Global: true, List: list, Items: "Domains.PageData", ID: "DomainName", Name: "DomainName", State: "DomainStatus", Page: "number", SizeParam: "PageSize", Fields: deliveryFields("DomainName DomainId DomainStatus Cname ResourceGroupId Sources:Sources.Source SSLProtocol:" + protocol + " " + extra)}
	createFields := "DomainName Scope Sources ResourceGroupId"
	if isD {
		createFields += " Scene FunctionType"
	} else {
		createFields += " CdnType"
	}
	create := deliveryAction("create", add, "create", "", "", createFields)
	create.Validate = func(r cn.ResourceRef, p map[string]any) error {
		v, _ := p["DomainName"].(string)
		if v == "" || strings.ContainsAny(v, ",/ \n\t") || !strings.EqualFold(v, r.ID) {
			return errors.New("create target must equal DomainName")
		}
		return nil
	}
	conf := deliveryAction("configure", writeConfig, "task", "DomainNames", "", "Functions")
	conf.Validate = edgeConfigInput
	drop := deliveryAction("remove-config", delConfig, "task", "DomainName", "", "ConfigId")
	cache := deliveryAction("purge", purge, "task", "", "RefreshTaskId", "ObjectPath ObjectType Force")
	cache.Validate = domainURLs
	warm := deliveryAction("preload", preload, "task", "", "PushTaskId", "ObjectPath Area L2Preload QueryHashkey")
	if isD {
		warm.ResultID = "PreloadTaskId"
	}
	warm.Validate = domainURLs
	tls := deliveryAction("set-certificate", setCert, "task", "DomainName", "", "SSLProtocol CertType CertId CertRegion CertName SSLPub SSLPri")
	tls.Secrets = []string{"SSLPub", "SSLPri"}
	domain.Actions = []Action{create, deliveryAction("update-origins", update, "task", "DomainName", "", "Sources"), deliveryAction("start", start, "task", "DomainName", "", ""), deliveryAction("stop", stop, "task", "DomainName", "", ""), deliveryAction("delete", del, "delete", "DomainName", "", ""), conf, drop, tls, cache, warm}
	return append([]Spec{domain}, edgeDomainChildren(product)...)
}

func edgeDomainChildren(product string) []Spec {
	isD := product == "dcdn"
	config, readCert, certEnabled := "DescribeCdnDomainConfigs", "DescribeDomainCertificateInfo", "ServerCertificateStatus"
	job, jobItems, quota := "DescribeRefreshTasks", "Tasks.CDNTask", "DescribeRefreshQuota"
	if isD {
		config, readCert, certEnabled = "DescribeDcdnDomainConfigs", "DescribeDcdnDomainCertificateInfo", "SSLProtocol"
		job, jobItems, quota = "DescribeDcdnRefreshTasks", "Tasks.Task", "DescribeDcdnRefreshQuota"
	}
	child := func(suffix, method, items, id, name, state, page, field string) Spec {
		return Spec{Kind: product + "-" + suffix, ParentKind: product + "-domain", ParentParam: "DomainName", Product: product, Global: true, List: method, Items: items, ID: id, Name: name, State: state, Page: page, Fields: deliveryFields(field)}
	}
	settings := child("config", config, "DomainConfigs.DomainConfig", "ConfigId", "FunctionName", "Status", "single", "FunctionName ConfigId ParentId Status")
	names := []string{"forward_scheme", "set_req_host_header", "https_origin_sni", "filetype_based_ttl_set", "path_based_ttl_set", "https_force", "dynamic"}
	settings.Defaults = map[string]any{"FunctionNames": strings.Join(names, ",")}
	settings.Project = projectEdgeSettings
	cert := child("certificate-binding", readCert, "CertInfos.CertInfo", "DomainName", "CertName", "Status", "single", "CertName CertId CertDomainName CertRegion CertType CertExpireTime Status DomainCnameStatus SSLProtocol:"+certEnabled)
	if isD {
		delete(cert.Fields, "DomainCnameStatus")
	}
	cert.Project = edgeBindingProjection(isD)
	tasks := child("cache-task", job, jobItems, "TaskId", "ObjectType", "Status", "number", "TaskId ObjectType Process Status CreationTime")
	tasks.SizeParam = "PageSize"
	tasks.Project = func(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
		// A refresh batch can have several URL results sharing one task ID. Strip query values and expose only a digest for row identity.
		if v, ok := raw["ObjectPath"].(string); ok {
			r.Ref.ID += "/" + urlEvidenceKey(v)
		}
		return dependentID(r, p, raw)
	}
	q := Spec{Kind: product + "-cache-quota", Product: product, Global: true, List: quota, Items: ".", Page: "single", Fields: deliveryFields("DirQuota DirRemain UrlQuota UrlRemain PreloadQuota PreloadRemain"), Project: func(r *cn.Resource, _ *cn.Resource, _ map[string]any) []cn.Relation {
		r.Ref.ID = r.Ref.Account
		return nil
	}}

	// Keep the requested one-hour sample window and native interval with each result.
	sb, hit, stat := "DescribeDomainBpsData", "DescribeDomainHitRateData", "DescribeDomainHttpCodeData"
	points, hits, codes := "BpsDataPerInterval.DataModule", "HitRateInterval.DataModule", "HttpCodeData.UsageData"
	if isD {
		sb, hit, stat = "DescribeDcdnDomainBpsData", "DescribeDcdnDomainHitRateData", "DescribeDcdnDomainHttpCodeData"
		hits, codes = "HitRatePerInterval.DataModule", "DataPerInterval.DataModule"
	}
	metrics := []Spec{settings, cert, tasks, q}
	for _, m := range []struct{ kind, method, points string }{{"bandwidth", sb, points}, {"hit-rate", hit, hits}, {"http-status", stat, codes}} {
		metric := child(m.kind, m.method, ".", "DomainName", "DomainName", "", "single", "StartTime EndTime DataInterval Samples:"+m.points)
		metric.ParentQuery = func(r cn.Resource) map[string]any {
			end := time.Now().UTC().Truncate(5 * time.Minute)
			return map[string]any{"DomainName": r.Ref.ID, "StartTime": end.Add(-time.Hour).Format(time.RFC3339), "EndTime": end.Format(time.RFC3339)}
		}
		metric.Project = func(r *cn.Resource, p *cn.Resource, _ map[string]any) []cn.Relation { r.Ref.ID = p.Ref.ID; return nil }
		metrics = append(metrics, metric)
	}
	return metrics
}
func urlEvidenceKey(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v))) }

func projectEdgeSettings(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
	dependentID(r, p, raw)
	container, _ := raw["FunctionArgs"].(map[string]any)
	vals := map[string]any{}
	for _, v := range objectsOf(container["FunctionArg"]) {
		key, _ := v["ArgName"].(string)
		if permittedEdgeArg(r.Name, key) && safeEdgeArg(key, scalar(v["ArgValue"])) {
			vals[key] = v["ArgValue"]
		}
	}
	r.Fields["FunctionArgs"] = vals
	return nil
}

func edgeBindingProjection(dcdn bool) func(*cn.Resource, *cn.Resource, map[string]any) []cn.Relation {
	key := "ServerCertificate"
	if dcdn {
		key = "SSLPub"
	}
	return func(r *cn.Resource, p *cn.Resource, raw map[string]any) []cn.Relation {
		if p != nil {
			r.Ref.ID = p.Ref.ID
		}
		if hash := observedFingerprint(scalar(raw[key])); hash != "" {
			r.Fields["FingerprintSHA256"] = hash
		}
		id := numberField(r.Fields["CertId"])
		region := numberField(r.Fields["CertRegion"])
		if id == "" || region == "" || r.Fields["CertType"] != "cas" {
			return nil
		}
		target := r.Ref
		target.Region, target.Kind, target.ID = region, "certificate", id
		return []cn.Relation{{From: r.Ref, To: target, Kind: "uses-certificate"}}
	}
}
