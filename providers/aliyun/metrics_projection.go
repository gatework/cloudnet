package aliyun

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

var metricIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,127}$`)
var httpMetricCode = regexp.MustCompile(`^[1-5][0-9]{2}$`)

func requestedSiteMetrics(names string) ([]string, bool) {
	fields := strings.Split(names, ",")
	seen := make(map[string]bool, len(fields))
	for i, s := range fields {
		s = strings.TrimSpace(s)
		if !metricIdentifier.MatchString(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		fields[i] = s
	}
	return fields, true
}
func metricNumber(v any) (json.Number, bool) {
	var s string
	switch n := v.(type) {
	case string:
		s = n
	case json.Number:
		s = n.String()
	case float64:
		s = strconv.FormatFloat(n, 'g', -1, 64)
	case float32:
		s = strconv.FormatFloat(float64(n), 'g', -1, 32)
	case int:
		s = strconv.Itoa(n)
	case int64:
		s = strconv.FormatInt(n, 10)
	default:
		return "", false
	}
	if s == "" || s != strings.TrimSpace(s) || (s[0] != '-' && (s[0] < '0' || s[0] > '9')) || !json.Valid([]byte(s)) {
		return "", false
	}
	return json.Number(s), true
}
func projectedObjects(v any, visit func(map[string]any), out *cn.MetricEvidence) {
	xs, ok := v.([]any)
	if !ok {
		out.Incomplete = true
		return
	}
	for _, x := range xs {
		row, ok := x.(map[string]any)
		if !ok {
			out.Incomplete = true
			continue
		}
		visit(row)
	}
}
func metricAt(v any, o *cn.MetricEvidence) (time.Time, bool) {
	raw, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	t, e := time.Parse(time.RFC3339Nano, raw)
	return t.UTC(), e == nil && !t.Before(o.Start) && !t.After(o.End)
}
func addMetricPoint(o *cn.MetricEvidence, t time.Time, field, code, stat string, raw any) bool {
	value, ok := metricNumber(raw)
	if !ok {
		o.Incomplete = true
		return false
	}
	o.Points = append(o.Points, cn.MetricPoint{At: t, Field: field, HTTPCode: code, Statistic: stat, Value: value})
	return true
}
func readInterval(v any, out *cn.MetricEvidence) {
	if v == nil {
		return
	}
	n, e := strconv.Atoi(scalar(v))
	if e != nil || n <= 0 {
		out.Incomplete = true
		return
	}
	out.IntervalSeconds = n
}

// PublicEvidence preserves numeric observations and their cloud-native fields. Unknown
// response shapes, individual client URLs, headers and grouping labels are never copied.
func (r MetricReport) PublicEvidence() cn.MetricEvidence {
	out := cn.MetricEvidence{Resource: r.Target, Name: r.Metric, Method: r.Method, Start: r.Start.UTC(), End: r.End.UTC(), Points: []cn.MetricPoint{}}
	if !out.Start.Before(out.End) || r.Data == nil {
		out.Incomplete = true
		return out
	}
	switch r.Target.Kind {
	case "cdn-domain", "dcdn-domain":
		suffix := edgeMetricSuffix(r.Metric)
		prefix := "DescribeDomainRealTime"
		if r.Target.Kind == "dcdn-domain" {
			prefix = "DescribeDcdnDomainRealTime"
		}
		if suffix == "" || r.Method != prefix+suffix {
			out.Incomplete = true
			return out
		}
		if d, exists := r.Data["DomainName"]; exists && !strings.EqualFold(scalar(d), r.Target.ID) {
			out.Incomplete = true
			return out
		}
		readInterval(r.Data["DataInterval"], &out)
		r.projectCDN(&out)
	case "esa-site":
		requested, ok := requestedSiteMetrics(r.Metric)
		if !ok || r.Method != "DescribeSiteTimeSeriesData" {
			out.Incomplete = true
			return out
		}
		out.Name = strings.Join(requested, ",")
		readInterval(r.Data["Interval"], &out)
		if sr, ok := r.Data["SamplingRate"]; ok {
			n, valid := metricNumber(sr)
			x, e := n.Float64()
			if !valid || e != nil || math.IsInf(x, 0) || x < 0 || x > 100 {
				out.Incomplete = true
			} else {
				out.SamplingRate = &x
			}
		}
		r.projectESA(requested, &out)
	default:
		out.Incomplete = true
	}
	return out
}
func (r MetricReport) projectCDN(out *cn.MetricEvidence) {
	path, field := "Data.BpsModel", "Bps"
	codes := ""
	switch r.Metric {
	case "hit-rate":
		path, field = "Data.ReqHitRateDataModel", "ReqHitRate"
	case "edge-codes":
		path, codes = "RealTimeHttpCodeData.UsageData", "Value.RealTimeCodeProportionData"
	case "origin-codes":
		path, codes = "RealTimeSrcHttpCodeData.UsageData", "Value.RealTimeSrcCodeProportionData"
	}
	projectedObjects(at(r.Data, path), func(row map[string]any) {
		t, ok := metricAt(row["TimeStamp"], out)
		if !ok {
			out.Incomplete = true
			return
		}
		if codes == "" {
			addMetricPoint(out, t, field, "", "", row[field])
			return
		}
		projectedObjects(at(row, codes), func(item map[string]any) {
			code := scalar(item["Code"])
			if !httpMetricCode.MatchString(code) {
				out.Incomplete = true
				return
			}
			for _, f := range []string{"Count", "Proportion"} {
				addMetricPoint(out, t, f, code, "", item[f])
			}
		}, out)
	}, out)
}
func ungroupedMetric(row map[string]any, requested []string) (string, bool) {
	field, ok := row["FieldName"].(string)
	if !ok || !slices.Contains(requested, field) {
		return "", false
	}
	for _, key := range []string{"DimensionName", "DimensionValue"} {
		if dim, present := row[key]; present {
			val, ok := dim.(string)
			if !ok || val != "" && val != "ALL" {
				return "", false
			}
		}
	}
	return field, true
}
func (r MetricReport) projectESA(requested []string, out *cn.MetricEvidence) {
	series := map[string]bool{}
	projectedObjects(r.Data["Data"], func(row map[string]any) {
		field, ok := ungroupedMetric(row, requested)
		if !ok {
			out.Incomplete = true
			return
		}
		series[field] = true
		projectedObjects(row["DetailData"], func(sample map[string]any) {
			t, ok := metricAt(sample["TimeStamp"], out)
			if !ok {
				out.Incomplete = true
				return
			}
			addMetricPoint(out, t, field, "", "", sample["Value"])
		}, out)
	}, out)
	if len(series) > 0 && len(series) != len(requested) {
		out.Incomplete = true
	}
	if summaries, ok := r.Data["SummarizedData"]; ok {
		projectedObjects(summaries, func(row map[string]any) {
			field, ok := ungroupedMetric(row, requested)
			stat, _ := row["AggMethod"].(string)
			if !ok || !slices.Contains([]string{"sum", "avg", "min", "max", "count"}, stat) {
				out.Incomplete = true
				return
			}
			addMetricPoint(out, time.Time{}, field, "", stat, row["Value"])
		}, out)
	}
}
func edgeMetricSuffix(metric string) string {
	switch metric {
	case "bandwidth":
		return "BpsData"
	case "hit-rate":
		return "ReqHitRateData"
	case "edge-codes":
		return "HttpCodeData"
	case "origin-codes":
		return "SrcHttpCodeData"
	}
	return ""
}
