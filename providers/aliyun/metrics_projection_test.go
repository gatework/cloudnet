package aliyun

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

func TestPublicMetricsUseNativeCDNPathsAndExactValues(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ts := start.Format(time.RFC3339)
	for _, product := range []string{"cdn", "dcdn"} {
		for _, tc := range []struct{ metric, method, root, items, codes string }{{"bandwidth", "BpsData", "Data", "BpsModel", ""}, {"hit-rate", "ReqHitRateData", "Data", "ReqHitRateDataModel", ""}, {"edge-codes", "HttpCodeData", "RealTimeHttpCodeData", "UsageData", "RealTimeCodeProportionData"}, {"origin-codes", "SrcHttpCodeData", "RealTimeSrcHttpCodeData", "UsageData", "RealTimeSrcCodeProportionData"}} {
			t.Run(product+"/"+tc.metric, func(t *testing.T) {
				prefix := "DescribeDomainRealTime"
				if product == "dcdn" {
					prefix = "DescribeDcdnDomainRealTime"
				}
				value := json.Number("9007199254740993")
				row := map[string]any{"TimeStamp": ts, "Bps": value, "ReqHitRate": value, "PrivateKey": "must-never-escape"}
				if tc.codes != "" {
					row["Value"] = map[string]any{tc.codes: []any{map[string]any{"Code": "500", "Count": value.String(), "Proportion": "0.345"}}}
				}
				r := MetricReport{Target: cn.ResourceRef{Kind: product + "-domain", ID: "www.example"}, Start: start, End: start.Add(time.Hour), Metric: tc.metric, Method: prefix + tc.method, Data: map[string]any{tc.root: map[string]any{tc.items: []any{row}}, "DataInterval": "60", "RequestBody": "must-never-escape"}}
				e := r.PublicEvidence()
				if e.Incomplete || e.IntervalSeconds != 60 || len(e.Points) == 0 || e.Points[0].Value != value || !e.Points[0].At.Equal(start) {
					t.Fatalf("%#v", e)
				}
				if tc.codes != "" && (len(e.Points) != 2 || e.Points[0].HTTPCode != "500" || e.Points[1].Field != "Proportion") {
					t.Fatal(e.Points)
				}
				b, err := json.Marshal(e)
				if err != nil || bytes.Contains(b, []byte("must-never-escape")) {
					t.Fatal("unapproved cloud field or nonnumeric data")
				}
				r.Data = map[string]any{tc.root: map[string]any{tc.items: []any{}}}
				e = r.PublicEvidence()
				if e.Incomplete || len(e.Points) != 0 {
					t.Fatal("explicit empty series was not distinguished")
				}
				r.Data = map[string]any{"Data": map[string]any{"Wrong": []any{}}}
				if !r.PublicEvidence().Incomplete {
					t.Fatal("malformed response considered complete")
				}
			})
		}
	}
}
func TestESAProjectsUngroupedRequestedFieldsOnly(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ts := start.Format(time.RFC3339)
	row := func(field, name, value string, n any) map[string]any {
		return map[string]any{"FieldName": field, "DimensionName": name, "DimensionValue": value, "DetailData": []any{map[string]any{"TimeStamp": ts, "Value": n}}}
	}
	r := MetricReport{Target: cn.ResourceRef{Kind: "esa-site", ID: "2"}, Start: start, End: start.Add(time.Hour), Method: "DescribeSiteTimeSeriesData", Metric: "Traffic,Requests", Data: map[string]any{"Interval": json.Number("300"), "SamplingRate": json.Number("83.5"), "Data": []any{row("Traffic", "ALL", "ALL", "91"), row("Requests", "ALL", "ALL", json.Number("24"))}, "SummarizedData": []any{map[string]any{"FieldName": "Traffic", "AggMethod": "sum", "Value": "1000"}}}}
	e := r.PublicEvidence()
	if e.Incomplete || len(e.Points) != 3 || e.Points[2].Statistic != "sum" || e.SamplingRate == nil || *e.SamplingRate != 83.5 || e.IntervalSeconds != 300 {
		t.Fatal(e)
	}
	r.Data["Data"] = []any{row("Traffic", "Host", "private.customer", "1"), row("Requests", "ALL", "ALL", map[string]any{"token": "private.customer"}), row("private.customer", "ALL", "ALL", 0)}
	r.Data["SummarizedData"] = []any{}
	e = r.PublicEvidence()
	if !e.Incomplete || len(e.Points) != 0 {
		t.Fatal(e)
	}
	b, _ := json.Marshal(e)
	if bytes.Contains(b, []byte("private.customer")) {
		t.Fatal("group label or response contents escaped")
	}
}

func TestMetricsRequestsNativeSiteFieldsInOneWindow(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 123456, time.UTC)
	ref := cn.ResourceRef{Provider: "aliyun", Kind: "esa-site", Account: "1000000000000001", ID: "24"}
	called := false
	p := newProvider(deliveryCaller(func(product, account, region, method string, params map[string]any) (map[string]any, error) {
		called = true
		if product != "esa" || method != "DescribeSiteTimeSeriesData" || account != ref.Account || region != "" {
			t.Fatal("unexpected scope or action")
		}
		fields, ok := params["Fields"].([]map[string]string)
		if !ok || len(fields) != 2 || fields[0]["FieldName"] != "Traffic" || fields[1]["FieldName"] != "Requests" {
			t.Fatal(fields)
		}
		if err := (&SDK{}).Validate(product, method, params); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"Data": []any{}}, nil
	}), nil)
	r, e := p.Metrics(t.Context(), ref, "Traffic, Requests", start, start.Add(time.Hour))
	if e != nil || !called || r.Metric != "Traffic,Requests" || r.Start.Nanosecond() != 0 {
		t.Fatal(r, e)
	}
	called = false
	if _, e = p.Metrics(t.Context(), ref, "Traffic,Traffic", start, start.Add(time.Hour)); e == nil || called {
		t.Fatal("duplicate ESA metric accepted")
	}
}
