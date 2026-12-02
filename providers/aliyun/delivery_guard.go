package aliyun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func deliveryGuard(ctx context.Context, p *Provider, c cn.Change, s Spec, a Action, r *cn.Resource) (any, error) {
	if handled, evidence, err := casRenewGuard(ctx, p, c, r); handled {
		return evidence, err
	}
	kind := s.Kind
	if err := validateImport(c); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, nil
	}
	if kind == "esa-record" && a.Name == "update" {
		body, err := p.caller.Call(ctx, "esa", r.Ref.Account, r.Ref.Region, "GetRecord", map[string]any{"RecordId": r.Ref.ID})
		if err != nil {
			return nil, err
		}
		current, ok := body["RecordModel"].(map[string]any)
		got, want := current["Data"], c.Parameters["Data"]
		if !ok || got == nil || want == nil || !deliveryMatches(got, want) || !deliveryMatches(want, got) {
			return nil, errors.New("TTL update must preserve complete record Data; use set-origin to change it")
		}
		source := scalar(current["RecordSourceType"])
		supplied := scalar(c.Parameters["SourceType"])
		if supplied != "" && supplied != source || source != "" && source != "Domain" && supplied != source {
			return nil, errors.New("TTL update must preserve the existing RecordSourceType")
		}
		return map[string]any{"Data": want, "RecordSourceType": source}, nil
	}
	if (kind == "alb" || kind == "nlb" || kind == "clb") && a.Mode == "delete" {
		if strings.EqualFold(scalar(at(r.Fields, "DeletionProtectionConfig.Enabled")), "true") || strings.EqualFold(scalar(r.Fields["DeleteProtection"]), "on") {
			return nil, errors.New("load balancer deletion protection is enabled")
		}
	}
	if a.Mode == "delete" {
		if evidence, err := deliveryRetirement(ctx, p, c, r); evidence != nil || err != nil {
			return evidence, err
		}
	}
	if (kind == "cdn-domain" || kind == "dcdn-domain" || kind == "esa-site") && (a.Name == "purge" || a.Name == "preload") {
		return edgeQuota(ctx, p, c, r)
	}
	if (kind == "cdn-domain" || kind == "dcdn-domain") && a.Name == "remove-config" {
		product := strings.Split(kind, "-")[0]
		rows, err := childRows(ctx, p, product+"-config", r)
		if err != nil {
			return nil, err
		}
		want := scalar(c.Parameters["ConfigId"])
		for _, row := range rows {
			if want != "" && scalar(row.Fields["ConfigId"]) == want {
				return row.Fields, nil
			}
		}
		return nil, errors.New("ConfigId is not a managed setting of this domain")
	}
	if kind == "certificate" && a.Name == "share" {
		exists, fp, err := shareAvailability(ctx, p, c, r)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, errors.New("the recipient already holds this certificate")
		}
		return map[string]string{"recipient": scalar(c.Parameters["TargetUserId"]), "public_sha256": fp}, nil
	}
	if kind == "certificate" && (a.Mode == "delete" || a.Name == "revoke") {
		query, err := numericNativeTarget("CertificateId")(c.Target)
		if err != nil {
			return nil, err
		}
		b, err := p.caller.Call(ctx, "cas", c.Target.Account, c.Target.Region, "GetCertificateDetail", query)
		if err != nil {
			return nil, err
		}
		if scalar(b["CertificateId"]) != c.Target.ID {
			return nil, errors.New("CAS did not identify the certificate being retired")
		}
		if products, ok := b["UsingProductList"].([]any); ok && len(products) > 0 {
			return nil, errors.New("certificate has deployed product references")
		}
		if a.Name == "revoke" && (!strings.HasPrefix(scalar(b["InstanceId"]), "cas-cn-") || !equivalent(c.Parameters["InstanceId"], b["InstanceId"])) {
			return nil, errors.New("revocation requires this certificate owner subscription instance")
		}
		if a.Mode == "delete" && !strings.EqualFold(scalar(r.Fields["CertificateSource"]), "upload") {
			return nil, errors.New("deletion applies to uploaded CAS certificates")
		}
		return []any{b["CertificateStatus"], b["UsingProductList"]}, nil
	}
	if (kind == "clb-server-certificate" || kind == "clb-ca-certificate") && a.Mode == "delete" {
		targets := []string{"clb-listener"}
		if kind == "clb-server-certificate" {
			targets = append(targets, "clb-sni-binding")
		}
		snap, e := p.Discover(ctx, c.Target.Account, []string{c.Target.Region}, targets)
		if e != nil {
			return nil, e
		}
		for _, cov := range snap.Coverage {
			if cov.Status != "complete" {
				return nil, errors.New("incomplete CLB listener coverage")
			}
		}
		for _, rel := range snap.Relations {
			if rel.To == c.Target {
				return nil, fmt.Errorf("certificate is referenced by %s %s", rel.From.Kind, rel.From.ID)
			}
		}
	}
	if (kind == "alb-listener" || kind == "nlb-listener") && strings.Contains(a.Name, "certificate") || ((kind == "alb-listener" || kind == "nlb-listener") && a.Name == "set-client-trust") {
		proto := strings.ToUpper(scalar(r.Fields["ListenerProtocol"]))
		if kind == "nlb-listener" && proto != "TCPSSL" || kind == "alb-listener" && proto != "HTTPS" && (proto != "QUIC" || a.Name == "set-client-trust") {
			return nil, errors.New("requested TLS role is unsupported by this listener protocol")
		}
	}
	if kind == "esa-site" && a.Name == "pause-proxy" && (!strings.EqualFold(r.State, "active") || !strings.EqualFold(scalar(r.Fields["AccessType"]), "NS")) {
		return nil, errors.New("proxy pause requires an active NS site")
	}
	return versionGuard(ctx, p, c, r)
}

func certificateIDs(v any) []string {
	var ids []string
	switch l := v.(type) {
	case []any:
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				ids = append(ids, scalar(m["CertificateId"]))
			} else {
				ids = append(ids, scalar(x))
			}
		}
	case []string:
		ids = append(ids, l...)
	}
	return ids
}
func deliveryObserved(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	if handled, evidence, err := casRenewObserved(ctx, p, c, result, r); handled {
		return true, evidence, err
	}
	k := c.Target.Kind
	a := c.Action
	if (k == "cdn-domain" || k == "dcdn-domain") && (a == "start" || a == "stop") {
		want := "online"
		if a == "stop" {
			want = "offline"
		}
		return true, r != nil && strings.EqualFold(r.State, want), nil
	}
	if (k == "alb-listener" || k == "nlb-listener" || k == "clb-listener") && (a == "start" || a == "stop") {
		want := "Running"
		if a == "stop" {
			want = "Stopped"
		}
		return true, r != nil && strings.EqualFold(r.State, want), nil
	}
	if (k == "cdn-domain" || k == "dcdn-domain") && a == "set-certificate" {
		product := strings.Split(k, "-")[0]
		ref := c.Target
		ref.Kind = product + "-certificate-binding"
		b, e := p.lookup(ctx, ref)
		if e != nil {
			return true, false, e
		}
		toggle := scalar(c.Parameters["SSLProtocol"])
		if b == nil {
			return true, toggle == "off" && r != nil && r.Fields["SSLProtocol"] == "off", nil
		}
		if scalar(b.Fields["SSLProtocol"]) != toggle {
			return true, false, nil
		}
		if toggle == "off" {
			return true, true, nil
		}
		if c.Parameters["CertName"] != nil && !equivalent(c.Parameters["CertName"], b.Fields["CertName"]) {
			return true, false, nil
		}
		if c.Parameters["CertType"] == "cas" {
			region := scalar(c.Parameters["CertRegion"])
			if region == "" {
				region = "cn-hangzhou"
			}
			return true, strings.EqualFold(b.State, "success") && scalar(b.Fields["CertId"]) == scalar(c.Parameters["CertId"]) && scalar(b.Fields["CertRegion"]) == region, nil
		}
		// Custom material requires public certificate evidence that matches the imported certificate.
		crt, e := materialRef(c.Parameters, "SSLPub")
		if e != nil {
			return true, false, e
		}
		want := certFingerprint(crt)
		if want == "" || !strings.EqualFold(b.State, "success") {
			return true, false, nil
		}
		if fp := normalizeFingerprint(b.Fields["FingerprintSHA256"]); fp != "" {
			return true, fp == want, nil
		}
		for _, gate := range c.Expect {
			if gate.Target.Kind == "tls-endpoint" && gate.Field == "sha256" && gate.Target.Account == c.Target.Account && normalizeFingerprint(gate.Equals) == want {
				host, port, e := net.SplitHostPort(gate.Target.ID)
				if e == nil && port == "443" && canonicalName(host) == canonicalName(c.Target.ID) {
					ok, e := p.CheckExpectation(ctx, gate)
					return true, ok, e
				}
			}
		}
		return true, false, nil
	}
	if (k == "alb-listener" || k == "nlb-listener") && slices.Contains([]string{"add-sni-certificate", "remove-sni-certificate", "set-default-certificate", "set-client-trust"}, a) {
		product := strings.Split(k, "-")[0]
		if r == nil {
			return true, false, nil
		}
		if a == "set-client-trust" {
			q := map[string]any{"ListenerId": c.Target.ID}
			if product == "nlb" {
				q["RegionId"] = c.Target.Region
			}
			d, e := p.caller.Call(ctx, product, c.Target.Account, c.Target.Region, "GetListenerAttribute", q)
			if e != nil {
				return true, false, e
			}
			if expected, ok := c.Parameters["CaEnabled"]; ok && !equivalent(d["CaEnabled"], expected) {
				return true, false, nil
			}
			key := "CaCertificates"
			if product == "nlb" {
				key = "CaCertificateIds"
			}
			if expected, exists := c.Parameters[key]; exists {
				want, found := certificateIDs(expected), certificateIDs(d[key])
				slices.Sort(want)
				slices.Sort(found)
				return true, slices.Equal(want, found), nil
			}
			_, ok := c.Parameters["CaEnabled"]
			return true, ok, nil
		}
		key := "Certificates"
		if product == "nlb" {
			key = "AdditionalCertificateIds"
			if a == "set-default-certificate" {
				key = "CertificateIds"
			}
		}
		want := certificateIDs(c.Parameters[key])
		if len(want) == 0 {
			return true, false, nil
		}
		sp := p.byKind[product+"-certificate-binding"]
		found := map[string]bool{}
		e := p.read(ctx, sp, c.Target.Account, c.Target.Region, r, func(row cn.Resource, _ []cn.Relation) error {
			if strings.EqualFold(row.State, "Associated") && (scalar(row.Fields["IsDefault"]) == "true") == (a == "set-default-certificate") {
				found[scalar(row.Fields["CertificateId"])] = true
			}
			if a == "remove-sni-certificate" {
				found[scalar(row.Fields["CertificateId"])] = true
			}
			return nil
		})
		if e != nil {
			return true, false, e
		}
		for _, id := range want {
			if id == "" || found[id] != (a != "remove-sni-certificate") {
				return true, false, nil
			}
		}
		return true, true, nil
	}
	if (k == "cdn-domain" || k == "dcdn-domain" || k == "esa-site") && (a == "purge" || a == "preload") {
		return verifyCache(ctx, p, c, result, r)
	}
	if k == "esa-site" && a == "verify" {
		return true, r != nil && strings.EqualFold(r.State, "active"), nil
	}
	if k == "esa-site" && a == "pause-proxy" {
		n, e := strconv.ParseInt(c.Target.ID, 10, 64)
		if e != nil {
			return true, false, e
		}
		b, e := p.caller.Call(ctx, "esa", c.Target.Account, c.Target.Region, "GetSitePause", map[string]any{"SiteId": n})
		return true, e == nil && b["Paused"] != nil && equivalent(b["Paused"], c.Parameters["Paused"]), e
	}
	if handled, ok, e := versionObserved(ctx, p, c, result, r); handled {
		return true, ok, e
	}
	return deliveryTaskObserved(ctx, p, c, result, r)
}
