package aliyun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

func canonicalName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

type cnameReader interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

func retiredCNAME(ctx context.Context, resolver cnameReader, domain, old string, expects []cn.Expectation) (guardEvidence, error) {
	if old == "" {
		return guardEvidence{}, errors.New("missing assigned CNAME for retirement")
	}
	name := domain
	if strings.HasPrefix(domain, "*.") {
		name = ""
		for _, x := range expects {
			if x.Target.Kind == "dns-cname" && strings.HasSuffix(canonicalName(x.Target.ID), canonicalName(domain[1:])) {
				name = x.Target.ID
				break
			}
		}
		if name == "" {
			return guardEvidence{}, errors.New("wildcard domain retirement requires a representative DNS expectation")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	actual, e := resolver.LookupCNAME(ctx, name)
	if e != nil {
		var d *net.DNSError
		if errors.As(e, &d) && d.IsNotFound {
			return guardEvidence{[]string{name, "absent"}}, nil
		}
		return guardEvidence{}, e
	}
	actual = canonicalName(actual)
	if actual == canonicalName(old) {
		return guardEvidence{}, errors.New("public DNS still points to this edge service")
	}
	canonicalOld, e := resolver.LookupCNAME(ctx, old)
	if e != nil {
		var d *net.DNSError
		if !errors.As(e, &d) || !d.IsNotFound {
			return guardEvidence{}, e
		}
	}
	if e == nil && actual == canonicalName(canonicalOld) {
		return guardEvidence{}, errors.New("DNS still resolves through the retiring service or shares its canonical endpoint")
	}
	for _, x := range expects {
		if x.Target.Kind == "dns-cname" && canonicalName(x.Target.ID) == canonicalName(name) && actual != canonicalName(scalar(x.Equals)) {
			return guardEvidence{}, errors.New("new DNS destination has not been observed")
		}
	}
	return guardEvidence{[]string{name, actual}}, nil
}
func originIsTarget(v any, identities map[string]bool) bool {
	addr := canonicalName(scalar(v))
	return addr != "" && identities[addr]
}
func deliveryRetirement(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (guardEvidence, error) {
	switch r.Ref.Kind {
	case "cdn-domain", "dcdn-domain":
		if !strings.EqualFold(r.State, "offline") {
			return guardEvidence{}, errors.New("stop the source acceleration domain before deleting it")
		}
		return retiredCNAME(ctx, net.DefaultResolver, r.Ref.ID, scalar(r.Fields["Cname"]), c.Expect)
	case "esa-origin-pool":
		if scalar(r.Fields["ReferenceLBCount"]) != "0" {
			return guardEvidence{}, errors.New("origin pool retirement requires a confirmed zero reference count")
		}
	case "alb", "nlb", "clb":
		return checkRetiringOrigin(ctx, p, r)
	}
	return guardEvidence{}, nil
}

func checkRetiringOrigin(ctx context.Context, p *Provider, r *cn.Resource) (guardEvidence, error) {
	identities := map[string]bool{}
	for _, k := range []string{"DNSName", "Address"} {
		if v := canonicalName(scalar(r.Fields[k])); v != "" {
			identities[v] = true
		}
	}
	if len(identities) == 0 {
		return guardEvidence{}, errors.New("load balancer has no observed DNS or IP identity")
	}
	kinds := []string{"cdn-domain", "dcdn-domain", "esa-record", "esa-origin-pool", "esa-origin-rule"}
	snap, e := p.Discover(ctx, r.Ref.Account, nil, kinds)
	if e != nil {
		return guardEvidence{}, e
	}
	for _, cov := range snap.Coverage {
		if cov.Status != "complete" {
			return guardEvidence{}, fmt.Errorf("edge origin coverage incomplete for %s", cov.Kind)
		}
	}
	for _, s := range snap.Resources {
		found := originIsTarget(s.Fields["Origin"], identities) || originIsTarget(s.Fields["DnsRecord"], identities)
		for _, source := range objectsOf(s.Fields["Sources"]) {
			found = found || originIsTarget(source["Content"], identities)
		}
		for _, origin := range objectsOf(s.Fields["Origins"]) {
			found = found || originIsTarget(origin["Address"], identities)
		}
		if found {
			return guardEvidence{}, fmt.Errorf("load balancer remains an origin of %s %s", s.Ref.Kind, s.Ref.ID)
		}
	}
	return guardEvidence{kinds}, nil
}

func edgeQuota(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (guardEvidence, error) {
	if r.Ref.Kind == "esa-site" {
		if c.Action == "preload" {
			urls := c.Parameters["Content"]
			return guardEvidence{}, checkSiteURLs(r, urls, false)
		}
		pt := scalar(c.Parameters["Type"])
		key := map[string]string{"hostname": "Hostnames", "file": "Files", "directory": "Directories", "ignoreParams": "IgnoreParams", "purgeall": "PurgeAll"}[pt]
		content, _ := c.Parameters["Content"].(map[string]any)
		if key == "" || !onlyKeys(content, key) || content[key] == nil {
			return guardEvidence{}, errors.New("unsupported ESA purge type or content")
		}
		count := 1
		if pt == "purgeall" {
			if content[key] != true {
				return guardEvidence{}, errors.New("site-wide purge requires PurgeAll=true")
			}
		} else {
			if err := checkSiteURLs(r, content[key], pt == "hostname"); err != nil {
				return guardEvidence{}, err
			}
			count = len(arrayValues(content[key]))
		}
		id, _ := strconv.ParseInt(r.Ref.ID, 10, 64)
		b, e := p.caller.Call(ctx, "esa", r.Ref.Account, "", "GetPurgeQuota", map[string]any{"Type": pt, "SiteId": id})
		if e != nil {
			return guardEvidence{}, e
		}
		limit, e1 := strconv.ParseInt(scalar(b["Quota"]), 10, 64)
		used, e2 := strconv.ParseInt(scalar(b["Usage"]), 10, 64)
		if e1 != nil || e2 != nil || limit-used < int64(count) {
			return guardEvidence{}, errors.New("insufficient or indeterminate ESA purge quota")
		}
		return guardEvidence{}, nil
	}
	product, _, _ := strings.Cut(r.Ref.Kind, "-")
	method := "DescribeRefreshQuota"
	if product == "dcdn" {
		method = "DescribeDcdnRefreshQuota"
	}
	b, e := p.caller.Call(ctx, product, r.Ref.Account, "", method, nil)
	if e != nil {
		return guardEvidence{}, e
	}
	key := "UrlRemain"
	if c.Action == "preload" {
		key = "PreloadRemain"
	} else {
		switch c.Parameters["ObjectType"] {
		case "Directory":
			key = "DirRemain"
		case "ExQuery":
			key = "IgnoreParamsRemain"
		case "Regex":
			key = "RegexRemain"
		}
	}
	left, e := strconv.ParseInt(scalar(b[key]), 10, 64)
	if e != nil || left < int64(len(strings.Fields(scalar(c.Parameters["ObjectPath"])))) {
		return guardEvidence{}, errors.New("insufficient or indeterminate edge cache quota")
	}
	return guardEvidence{}, nil
}
func checkSiteURLs(site *cn.Resource, v any, hosts bool) error {
	items := arrayValues(v)
	if len(items) == 0 {
		return errors.New("a non-empty list of site targets is required")
	}
	zone := canonicalName(scalar(site.Fields["SiteName"]))
	if zone == "" {
		return errors.New("site name is unavailable")
	}
	for _, x := range items {
		h := scalar(x)
		if !hosts {
			u, e := url.Parse(h)
			if e != nil || u.User != nil || u.Fragment != "" || sensitiveURL(u) || u.Scheme != "https" && u.Scheme != "http" {
				return errors.New("invalid ESA cache URL")
			}
			h = u.Hostname()
		}
		h = canonicalName(h)
		if !edgeAddress(h) || h != zone && !strings.HasSuffix(h, "."+zone) {
			return errors.New("ESA cache target must belong to the selected site")
		}
	}
	return nil
}
