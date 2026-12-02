package aliyun

import (
	"context"
	"crypto/sha1" // #nosec G505 -- CLB identifies uploaded certificates by their native SHA-1 fingerprint.
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

// Compare only submitted object fields. Arrays represent complete collections and
// must agree on multiplicity; generated APIs may reorder their members.
func deliveryMatches(actual, want any) bool {
	switch w := want.(type) {
	case map[string]any:
		return matchDeliveryFields(actual, w)
	case []any:
		list, ok := actual.([]any)
		if !ok || len(list) != len(w) {
			return false
		}
		used := make([]bool, len(list))
		for _, v := range w {
			seen := false
			for i, x := range list {
				if !used[i] && deliveryMatches(x, v) {
					used[i], seen = true, true
					break
				}
			}
			if !seen {
				return false
			}
		}
		return true
	}
	return equivalent(actual, want)
}

func matchDeliveryFields(actual any, w map[string]any) bool {
	m, ok := actual.(map[string]any)
	if !ok {
		return false
	}
	for k, v := range w {
		var hit bool
		for key, val := range m {
			if strings.EqualFold(key, k) && deliveryMatches(val, v) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func childRows(ctx context.Context, p *Provider, kind string, r *cn.Resource) ([]cn.Resource, error) {
	var rows []cn.Resource
	err := p.read(ctx, p.byKind[kind], r.Ref.Account, r.Ref.Region, r, func(row cn.Resource, _ []cn.Relation) error { rows = append(rows, row); return nil })
	return rows, err
}
func jsonRows(v any) []map[string]any {
	if rows := objectsOf(v); len(rows) > 0 {
		return rows
	}
	var rows []map[string]any
	d := json.NewDecoder(strings.NewReader(scalar(v)))
	d.UseNumber()
	if d.Decode(&rows) != nil {
		return nil
	}
	return rows
}
func memberSet(rows []cn.Resource, wants []map[string]any, remove bool) bool {
	if len(wants) == 0 {
		return false
	}
	for _, desired := range wants {
		if scalar(desired["ServerId"]) == "" && scalar(desired["ServerIp"]) == "" {
			return false
		}
		want := clone(desired)
		if remove {
			for k := range want {
				if !slices.Contains([]string{"ServerId", "ServerIp", "Port", "Type", "ServerType"}, k) {
					delete(want, k)
				}
			}
		}
		found := false
		for _, row := range rows {
			if deliveryMatches(row.Fields, want) {
				if !remove && (row.Ref.Kind == "alb-member" || row.Ref.Kind == "nlb-member") && !phase(row.State, "available") {
					continue
				}
				found = true
				break
			}
		}
		if found == remove {
			return false
		}
	}
	return true
}
func deliveryTaskObserved(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	k, a := c.Target.Kind, c.Action
	params := c.Parameters
	if (k == "alb-server-group" || k == "nlb-server-group" || k == "alb-rule") && (a == "set-health-check" || a == "set-forwarding" || strings.HasSuffix(a, "-members")) {
		return observeLoadBalancerJob(ctx, p, c, r, result)
	}
	if handled, ok, err := observeCertificateTask(ctx, p, c, r, result); handled {
		return true, ok, err
	}
	if k == "clb" && strings.HasSuffix(a, "-default-members") || k == "clb-server-group" && strings.HasSuffix(a, "-members") {
		return observeCLBMembers(ctx, p, a, k, r, params)
	}
	if k == "clb-listener" && a == "create-rules" {
		return observeCreatedCLBRules(ctx, p, r, params)
	}
	if k == "cdn-domain" || k == "dcdn-domain" {
		return observeEdgeDomainTask(ctx, p, c, r, result)
	}
	if k == "esa-record" && (a == "set-origin" || a == "update") {
		return observeESARecord(ctx, p, a, r, params)
	}

	if k == "esa-origin-pool" && a == "update" {
		return true, r != nil && deliveryMatches(r.Fields, params), nil
	}
	if k == "esa-site" {
		return observeESASiteTask(ctx, p, c, r, result)
	}
	if k == "esa-certificate" && a == "rotate" {
		if r == nil {
			return true, false, nil
		}
		return verifyESACertificate(params, *r)
	}
	return verifyCreate(ctx, p, c, result, r)
}

func observeCertificateTask(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	a := c.Action
	k := c.Target.Kind
	params := c.Parameters
	switch k + "/" + a {
	case "certificate/share":
		matches, _, err := shareAvailability(ctx, p, c, r)
		return true, result.RequestID != "" && matches, err
	case "certificate/revoke":
		return true, r != nil && strings.EqualFold(r.State, "revoked"), nil
	case "certificate/import":
		return observeImportedCertificate(ctx, p, r, params)
	case "certificate-csr/upload":
		return observeUploadedCSR(ctx, p, r, params)
	case "clb-ca-certificate/upload", "clb-server-certificate/upload":
		return observeCLBCertificate(k, r, params)
	case "certificate-order/cancel-request":
		return true, r == nil || strings.EqualFold(r.State, "PAID"), nil
	case "certificate-deployment/rollback":
		return observeDeploymentRollback(ctx, p, r, params)
	case "certificate-deployment/create", "certificate-deployment/update":
		return observeDeploymentTargets(ctx, p, r, params)
	case "esa-site/apply-free-certificate":
		return observeIssuedESACertificate(ctx, p, r, result, params)
	case "certificate-deployment/set-status":
		return true, r != nil && strings.EqualFold(r.State, scalar(params["Status"])), nil

	}
	return false, false, nil
}

func observeLoadBalancerJob(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	a := c.Action
	k := c.Target.Kind
	params := c.Parameters
	if r == nil || result.OperationID == "" {
		return true, false, nil
	}
	product, _, _ := strings.Cut(k, "-")
	var status string
	if product == "nlb" {
		b, e := p.caller.Call(ctx, product, c.Target.Account, c.Target.Region, "GetJobStatus", map[string]any{"JobId": result.OperationID})
		if e != nil {
			return true, false, e
		}
		status = scalar(b["Status"])
	} else {
		b, e := p.caller.Call(ctx, product, c.Target.Account, c.Target.Region, "ListAsynJobs", map[string]any{"JobIds": []string{result.OperationID}})
		if e != nil {
			return true, false, e
		}
		for _, job := range objectsOf(b["Jobs"]) {
			if scalar(job["Id"]) == result.OperationID {
				status = scalar(job["Status"])
				break
			}
		}
	}
	if status != "Succeeded" {
		if status == "Failed" {
			return true, false, errors.New("load balancer asynchronous job failed")
		}
		return true, false, nil
	}
	if strings.HasSuffix(a, "-members") {
		rows, e := childRows(ctx, p, product+"-member", r)
		return true, memberSet(rows, jsonRows(params["Servers"]), a == "remove-members"), e
	}
	if a == "set-health-check" {
		field := "HealthCheckConfig"
		if product == "nlb" {
			field = "HealthCheck"
		}
		return true, deliveryMatches(r.Fields[field], params["HealthCheckConfig"]), nil
	}
	b, e := p.caller.Call(ctx, "alb", c.Target.Account, c.Target.Region, "ListRules", map[string]any{"RuleIds": []string{r.Ref.ID}})
	if e != nil {
		return true, false, e
	}
	row := extractByID(b["Rules"], "RuleId", r.Ref.ID)
	return true, row != nil && phase(scalar(row["RuleStatus"]), "available") && deliveryMatches(row, params), nil
}

func observeImportedCertificate(ctx context.Context, p *Provider, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	id, e := strconv.ParseInt(r.Ref.ID, 10, 64)
	if e != nil {
		return true, false, e
	}
	b, e := p.caller.Call(ctx, "cas", r.Ref.Account, r.Ref.Region, "GetUserCertificateDetail", map[string]any{"CertId": id, "CertFilter": true})
	if e != nil {
		return true, false, e
	}
	value, e := materialRef(params, "Cert")
	fp := certFingerprint(value)
	return true, fp != "" && fp == normalizeFingerprint(b["CertSha2"]) && (params["Name"] == nil || equivalent(params["Name"], b["Name"])) && (params["ResourceGroupId"] == nil || equivalent(params["ResourceGroupId"], b["ResourceGroupId"])), e
}

func observeUploadedCSR(ctx context.Context, p *Provider, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	id, e := strconv.ParseInt(r.Ref.ID, 10, 64)
	if e != nil {
		return true, false, e
	}
	b, e := p.caller.Call(ctx, "cas", r.Ref.Account, r.Ref.Region, "GetCsrDetail", map[string]any{"CsrId": id})
	if e != nil {
		return true, false, e
	}
	value, e := materialRef(params, "Csr")
	left, _ := pem.Decode([]byte(value))
	right, _ := pem.Decode([]byte(scalar(b["Csr"])))
	return true, left != nil && right != nil && slices.Equal(left.Bytes, right.Bytes) && (params["Name"] == nil || equivalent(params["Name"], r.Fields["Name"])) && (params["Key"] == nil || r.Fields["HasPrivateKey"] == true), e
}

func observeCLBCertificate(k string, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	for _, key := range []string{"ServerCertificateName", "CACertificateName", "ResourceGroupId", "AliCloudCertificateName"} {
		if v := params[key]; v != nil && !equivalent(v, r.Fields[key]) {
			return true, false, nil
		}
	}
	if id := scalar(params["AliCloudCertificateId"]); id != "" {
		return true, scalar(r.Fields["AliCloudCertificateId"]) == id, nil
	}
	key := "ServerCertificate"
	if k == "clb-ca-certificate" {
		key = "CACertificate"
	}
	v, e := materialRef(params, key)
	if e != nil {
		return true, false, e
	}
	certs, e := publicChain(v)
	if e != nil {
		return true, false, e
	}
	sha := sha1.Sum(certs[0].Raw) // #nosec G401 -- compare the CLB fingerprint of this exact uploaded leaf.
	actual := normalizeFingerprint(r.Fields["Fingerprint"])
	return true, actual == hex.EncodeToString(sha[:]) || actual == certFingerprint(v), nil
}

func observeDeploymentRollback(ctx context.Context, p *Provider, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	rows, e := childRows(ctx, p, "certificate-deployment-worker", r)
	if e != nil {
		return true, false, e
	}
	matched := 0
	for _, w := range rows {
		if n := scalar(params["WorkerId"]); n != "" && scalar(w.Fields["Id"]) != n {
			continue
		}
		matched++
		if w.State == "rollback_error" {
			return true, false, errors.New("deployment worker rollback failed")
		}
		if w.State != "rollback_success" {
			return true, false, nil
		}
	}
	return true, matched > 0, nil
}

func observeDeploymentTargets(ctx context.Context, p *Provider, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	for _, k := range []string{"ScheduleTime", "Name", "JobType"} {
		if want := params[k]; want != nil && !equivalent(r.Fields[k], want) {
			return true, false, nil
		}
	}
	id, e := strconv.ParseInt(r.Ref.ID, 10, 64)
	if e != nil {
		return true, false, e
	}
	for _, part := range []struct{ param, method, rows, key string }{{"ContactIds", "DescribeDeploymentJob", "CasContacts", "Id"}, {"CertIds", "ListDeploymentJobCert", "Data", "CertId"}, {"ResourceIds", "ListDeploymentJobResource", "Data", "Id"}} {
		if want, ok := params[part.param]; ok {
			b, e := p.caller.Call(ctx, "cas", r.Ref.Account, r.Ref.Region, part.method, map[string]any{"JobId": id})
			if e != nil {
				return true, false, e
			}
			rows, ok := b[part.rows].([]any)
			if !ok || !matchCSVField(scalar(want), rows, part.key) {
				return true, false, nil
			}
		}
	}
	return true, len(params) > 0, nil
}

func observeIssuedESACertificate(ctx context.Context, p *Provider, r *cn.Resource, result cn.CloudResult, params map[string]any) (bool, bool, error) {
	if r == nil || result.SubmittedAt.IsZero() || result.RequestID == "" {
		return true, false, nil
	}
	rows, e := childRows(ctx, p, "esa-certificate", r)
	if e != nil {
		return true, false, e
	}
	for domain := range strings.SplitSeq(scalar(params["Domains"]), ",") {
		d := canonicalName(domain)
		found := false
		for _, row := range rows {
			created, err := time.ParseInLocation("2006-01-02 15:04:05", scalar(row.Fields["CreateTime"]), time.UTC)
			if err != nil || created.Before(result.SubmittedAt.UTC().Truncate(time.Second)) || row.Fields["Type"] != "free" || !slices.Contains([]string{"Issued", "OK"}, row.State) {
				continue
			}
			for _, name := range append(strings.Split(scalar(row.Fields["SAN"]), ","), scalar(row.Fields["CommonName"])) {
				if d != "" && canonicalName(name) == d {
					found = true
				}
			}
		}
		if !found {
			return true, false, nil
		}
	}
	return true, true, nil
}

func observeCLBMembers(ctx context.Context, p *Provider, a string, k string, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	kind := "clb-default-member"
	if k != "clb" {
		kind = "clb-group-member"
	}
	rows, e := childRows(ctx, p, kind, r)
	if e != nil {
		return true, false, e
	}
	if a == "replace-members" {
		old, newRows := jsonRows(params["OldBackendServers"]), jsonRows(params["NewBackendServers"])
		if !memberSet(rows, newRows, false) {
			return true, false, nil
		}
		for _, member := range old {
			retained := false
			for _, replacement := range newRows {
				if equivalent(member["ServerId"], replacement["ServerId"]) && equivalent(member["Port"], replacement["Port"]) {
					retained = true
					break
				}
			}
			if !retained && !memberSet(rows, []map[string]any{member}, true) {
				return true, false, nil
			}
		}
		return true, len(old) > 0, nil
	}
	return true, memberSet(rows, jsonRows(params["BackendServers"]), strings.HasPrefix(a, "remove")), nil
}

func observeCreatedCLBRules(ctx context.Context, p *Provider, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	rows, e := childRows(ctx, p, "clb-rule", r)
	wants := jsonRows(params["RuleList"])
	for _, want := range wants {
		found := false
		for _, row := range rows {
			if deliveryMatches(row.Fields, want) {
				found = true
				break
			}
		}
		if !found {
			return true, false, e
		}
	}
	return true, len(wants) > 0, e
}

func observeEdgeDomainTask(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	a := c.Action
	k := c.Target.Kind
	params := c.Parameters
	product, _, _ := strings.Cut(k, "-")
	switch a {
	case "update-origins":
		return observeEdgeOrigins(r, params)
	case "configure", "remove-config":
		return observeEdgeSettings(ctx, p, a, r, params, product)
	}
	return verifyCreate(ctx, p, c, result, r)
}

func observeEdgeOrigins(r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	rows, e := edgeSourceRows(params["Sources"])
	actual := objectsOf(r.Fields["Sources"])
	ok := len(rows) == len(actual)
	seen := make([]bool, len(actual))
	for _, want := range rows {
		found := false
		for i, o := range actual {
			if !seen[i] && deliveryMatches(o, want) {
				seen[i], found = true, true
				break
			}
		}
		ok = ok && found
	}
	return true, ok, e
}

func observeEdgeSettings(ctx context.Context, p *Provider, a string, r *cn.Resource, params map[string]any, product string) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	rows, e := childRows(ctx, p, product+"-config", r)
	if e != nil {
		return true, false, e
	}
	if a == "remove-config" {
		for _, row := range rows {
			if scalar(row.Fields["ConfigId"]) == scalar(params["ConfigId"]) {
				return true, false, nil
			}
		}
		return true, true, nil
	}
	return true, edgeSettingsMatch(params, rows), nil
}

func edgeSettingsMatch(params map[string]any, rows []cn.Resource) bool {
	var defs []struct {
		FunctionName string
		FunctionArgs []struct{ ArgName, ArgValue string }
	}
	if json.Unmarshal([]byte(scalar(params["Functions"])), &defs) != nil || len(defs) == 0 {
		return false
	}
	for _, fn := range defs {
		want := map[string]any{}
		for _, arg := range fn.FunctionArgs {
			want[arg.ArgName] = arg.ArgValue
		}
		found := false
		for _, row := range rows {
			if row.Name == fn.FunctionName && deliveryMatches(row.Fields["FunctionArgs"], want) && !slices.Contains([]string{"failed", "configuring", "deleting"}, strings.ToLower(row.State)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func observeESARecord(ctx context.Context, p *Provider, a string, r *cn.Resource, params map[string]any) (bool, bool, error) {
	if r == nil {
		return true, false, nil
	}
	b, e := p.caller.Call(ctx, "esa", r.Ref.Account, r.Ref.Region, "GetRecord", map[string]any{"RecordId": r.Ref.ID})
	if e != nil {
		return true, false, e
	}
	raw, _ := b["RecordModel"].(map[string]any)
	if a == "update" {
		if !deliveryMatches(params["Data"], raw["Data"]) {
			return true, false, nil
		}
		if source := scalar(raw["RecordSourceType"]); params["SourceType"] == nil && source != "" && source != "Domain" {
			return true, false, nil
		}
	}
	want := clone(params)
	if v, ok := want["SourceType"]; ok {
		want["RecordSourceType"] = v
		delete(want, "SourceType")
	}
	return true, raw != nil && deliveryMatches(raw, want), nil
}

func observeESASiteTask(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	a := c.Action
	params := c.Parameters
	if a == "stop" || a == "recover" {
		want := "active"
		if a == "stop" {
			want = "offline"
		}
		return true, r != nil && strings.EqualFold(r.State, want), nil
	}
	child := map[string]string{"create-origin-pool": "esa-origin-pool", "create-cache-rule": "esa-cache-rule", "create-origin-rule": "esa-origin-rule", "install-certificate": "esa-certificate"}[a]
	if child != "" {
		if r == nil || result.ResourceID == "" {
			return true, false, nil
		}
		var rows []cn.Resource
		var e error
		if (child == "esa-origin-rule" || child == "esa-cache-rule") && params["SiteVersion"] != nil {
			spec := p.byKind[child]
			spec.Defaults = map[string]any{"SiteVersion": params["SiteVersion"]}
			e = p.read(ctx, spec, r.Ref.Account, r.Ref.Region, r, func(row cn.Resource, _ []cn.Relation) error { rows = append(rows, row); return nil })
		} else {
			rows, e = childRows(ctx, p, child, r)
		}
		if e != nil {
			return true, false, e
		}
		for _, row := range rows {
			if row.Ref.ID == r.Ref.ID+"/"+result.ResourceID {
				if child == "esa-certificate" {
					return verifyESACertificate(params, row)
				}
				return true, deliveryMatches(row.Fields, params), nil
			}
		}
		return true, false, nil
	}
	return verifyCreate(ctx, p, c, result, r)
}

func verifyESACertificate(params map[string]any, row cn.Resource) (bool, bool, error) {
	if params["Name"] != nil && !equivalent(params["Name"], row.Fields["Name"]) {
		return true, false, nil
	}
	if !slices.Contains([]string{"ok", "expiring", "issued"}, strings.ToLower(row.State)) {
		return true, false, nil
	}
	if params["Type"] == "cas" {
		return true, equivalent(row.Fields["CasId"], params["CasId"]) && (params["Region"] == nil || equivalent(row.Fields["Region"], params["Region"])), nil
	}
	v, e := materialRef(params, "Certificate")
	want := certFingerprint(v)
	return true, want != "" && normalizeFingerprint(row.Fields["FingerprintSha256"]) == want, e
}

func matchCSVField(csv string, rows []any, key string) bool {
	wanted := map[string]bool{}
	for s := range strings.SplitSeq(csv, ",") {
		if id := strings.TrimSpace(s); id != "" {
			wanted[id] = true
		}
	}
	found := map[string]bool{}
	for _, v := range rows {
		m, ok := v.(map[string]any)
		if !ok || scalar(m[key]) == "" {
			return false
		}
		found[scalar(m[key])] = true
	}
	if len(found) != len(wanted) {
		return false
	}
	for k := range wanted {
		if !found[k] {
			return false
		}
	}
	return true
}
