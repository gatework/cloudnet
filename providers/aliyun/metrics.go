package aliyun

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

// MetricReport holds the native edge metric response for one resource and observation window.
type MetricReport struct {
	Target cn.ResourceRef `json:"target"`
	Metric string         `json:"metric"`
	Start  time.Time      `json:"start"`
	End    time.Time      `json:"end"`
	Method string         `json:"method"`
	Data   map[string]any `json:"data"`
}

// Metrics reads a single domain/site in the supplied window. It never enables
// logging or issues a configuration mutation as a side effect of a query.
func (p *Provider) Metrics(ctx context.Context, ref cn.ResourceRef, metric string, start, end time.Time) (MetricReport, error) {
	out := MetricReport{Target: ref, Metric: metric, Start: start.UTC().Truncate(time.Second), End: end.UTC().Truncate(time.Second)}
	if !validNamespace(ref) || ref.Provider != "aliyun" || ref.Account == "" || ref.ID == "" || ref.Region != "" || !out.Start.Before(out.End) {
		return out, errors.New("a scoped global edge target and positive time window are required")
	}
	args := map[string]any{"StartTime": out.Start.Format(time.RFC3339), "EndTime": out.End.Format(time.RFC3339)}
	var product string
	switch ref.Kind {
	case "cdn-domain", "dcdn-domain":
		product = strings.TrimSuffix(ref.Kind, "-domain")
		if strings.ContainsAny(ref.ID, ",/; \t\n") {
			return out, errors.New("one domain is required")
		}
		prefix := "DescribeDomainRealTime"
		if product == "dcdn" {
			prefix = "DescribeDcdnDomainRealTime"
		}
		suffix := edgeMetricSuffix(metric)
		if suffix == "" {
			return out, errors.New("expected bandwidth, hit-rate, edge-codes or origin-codes")
		}
		out.Method = prefix + suffix
		args["DomainName"] = ref.ID
	case "esa-site":
		product = "esa"
		out.Method = "DescribeSiteTimeSeriesData"
		names, ok := requestedSiteMetrics(metric)
		if !ok {
			return out, errors.New("ESA requires comma-separated unique native site metric names")
		}
		out.Metric = strings.Join(names, ",")
		fields := make([]map[string]string, 0, len(names))
		for _, name := range names {
			fields = append(fields, map[string]string{"FieldName": name})
		}
		args["SiteId"] = ref.ID
		args["Fields"] = fields
	default:
		return out, fmt.Errorf("metrics unsupported for %s", ref.Kind)
	}
	data, e := p.caller.Call(ctx, product, ref.Account, ref.Region, out.Method, args)
	if e != nil {
		return out, e
	}
	out.Data = data
	return out, nil
}
