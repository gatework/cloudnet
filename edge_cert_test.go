package cloudnet

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTLSAndExpiryEvidence(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	root := x509.NewCertPool()
	root.AddCert(ts.Certificate())
	host, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	name := ts.Certificate().DNSNames[0]
	probe := TLSProbe{Address: host, Port: p, ServerName: name}
	r, e := probeTLS(context.Background(), probe, root)
	if e != nil || !r.Verified || len(r.Fingerprint) != 64 {
		t.Fatalf("TLS check: %+v %v", r, e)
	}
	rootsPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	custom, e := VerifyTLSWithCA(t.Context(), probe, rootsPEM)
	if e != nil || !custom.Verified || custom.Fingerprint != r.Fingerprint || len(custom.TrustBundleSHA256) != 64 {
		t.Fatal(custom, e)
	}
	if _, e = VerifyTLSWithCA(t.Context(), probe, []byte("-----BEGIN PRIVATE KEY-----")); e == nil {
		t.Fatal("accepted key as trust certificate")
	}
	store := testStore(t)
	hit, e := store.RecordObservation(t.Context(), RuntimeObservation{TLS: &TLSObservation{
		Probe: probe, Result: r, ExpectedSHA256: strings.Repeat("0", 64),
	}})
	if e != nil || hit.Status != "fingerprint_mismatch" {
		t.Fatal(hit, e)
	}
	saved, e := store.GetObservation(t.Context(), hit.ID)
	if e != nil || saved.TLS.Result.Peer != ts.Listener.Addr().String() || saved.TLS.Result.Fingerprint != r.Fingerprint {
		t.Fatal(saved, e)
	}
	verified, e := store.RecordObservation(t.Context(), RuntimeObservation{TLS: &TLSObservation{Probe: probe, Result: r}})
	if e != nil {
		t.Fatal(e)
	}
	probe.ServerName = "unrelated.invalid"
	r, e = probeTLS(context.Background(), probe, root)
	if e == nil || r.Verified || r.Failure != TLSHostname {
		t.Fatal(r, e)
	}
	failed, e := store.RecordObservation(t.Context(), RuntimeObservation{TLS: &TLSObservation{Probe: probe, Result: r}})
	if e != nil || failed.Status != "failed" || failed.TLS.Result.Fingerprint != "" {
		t.Fatal(failed, e)
	}
	trace := EdgeTrace{Hostname: name, Entries: []EdgeEntry{{Ref: ResourceRef{Provider: "aliyun", Account: "a", Kind: "cdn-domain", ID: name}, Origins: []EdgeOrigin{{Address: host, Port: port, SNI: probe.ServerName}}}}}
	index, e := store.EdgeObservations(t.Context(), trace, r.ObservedAt)
	if e != nil || len(index.Targets) != 2 {
		t.Fatal(index, e)
	}
	if len(index.Targets[0].Probes) != 2 || index.Targets[0].Probes[0].Match != "sni_only" {
		t.Fatal(index.Targets[0])
	}
	origin := index.Targets[1].Probes
	if len(origin) != 1 || origin[0].ID != failed.ID || origin[0].Failure != TLSHostname || origin[0].Match != "probe_address" {
		t.Fatal(origin)
	}
	past, e := store.EdgeObservations(t.Context(), trace, verified.ObservedAt)
	if e != nil || len(past.Targets[1].Probes) != 0 {
		t.Fatal(past, e)
	}
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	ref := ResourceRef{Kind: "esa-certificate", Account: "a", ID: "1"}
	rows := []Resource{{Ref: ref, Fields: map[string]any{"NotAfter": "2027-01-01 00:00:00"}}, {Ref: ResourceRef{Kind: "certificate", ID: "2"}, Fields: map[string]any{"NotAfter": json.Number(strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10))}}, {Ref: ResourceRef{Kind: "clb-ca-certificate", ID: "3"}, Fields: map[string]any{}}}
	got := CertificateExpiry(Snapshot{Resources: rows}, now, 48*time.Hour)
	if len(got) != 3 || got[0].State != "expired" || got[1].State != "expiring" || got[2].State != "unknown" {
		t.Fatalf("%+v", got)
	}
}
func TestEdgeTraceReportsConfiguredOriginAndConditionalCoverage(t *testing.T) {
	ref := func(kind, id string) ResourceRef {
		return ResourceRef{Provider: "aliyun", Account: "a", Kind: kind, ID: id}
	}
	d := ref("cdn-domain", "img.example")
	l := ref("alb", "lb1")
	setting := ref("cdn-config", "rule1")
	domain := Resource{Ref: d, Fields: map[string]any{"Cname": "img.example.cdn", "Sources": []any{map[string]any{"Content": "lb.example", "Port": json.Number("443")}}}}
	config := Resource{Ref: setting, Name: "path_based_ttl_set", State: "success", Fields: map[string]any{"FunctionArgs": map[string]any{"path": "/assets", "ttl": "120"}}}
	s := Snapshot{Resources: []Resource{domain, config, {Ref: l, Fields: map[string]any{"DNSName": "lb.example"}}}, Relations: []Relation{{From: setting, To: d, Kind: "belongs-to"}}}
	got := TraceEdge(s, "a", "IMG.EXAMPLE.", "/assets/a?v=2")
	if len(got.Entries) != 1 || len(got.Entries[0].Origins[0].LoadBalancers) != 1 || got.Entries[0].Rules[0].Applicability != "matches" {
		t.Fatalf("%+v", got)
	}
	if TraceEdge(s, "a", "img.example").Entries[0].Rules[0].Applicability != "unknown" {
		t.Fatal("missing path reported as a match")
	}
	if got := TraceEdge(s, "b", "img.example"); len(got.Entries) != 0 {
		t.Fatal("cross-account result")
	}
}

func TestSubscriptionExpiryUsesIndependentClock(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	r := Resource{Ref: ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "certificate-instance", ID: "s"}, Fields: map[string]any{"CertificateId": "123", "InstanceEndTime": "2026-12-10T00:00:00Z", "CertificateNotAfter": "2026-12-31T00:00:00Z"}}
	s := Snapshot{At: now, Resources: []Resource{r}}
	got := CertificateExpiry(s, now, 15*24*time.Hour)
	if len(got) != 1 || got[0].Subject != "subscription" || got[0].State != "expiring" {
		t.Fatal(got)
	}
	r.Fields["InstanceEndTime"] = "2028-08-01T00:00:00Z"
	r.Fields["CertificateNotAfter"] = "2026-11-01T00:00:00Z"
	got = CertificateExpiry(s, now, 15*24*time.Hour)
	if len(got) != 1 || got[0].Subject != "certificate" || got[0].State != "expired" {
		t.Fatal(got)
	}
}

func TestEdgeTraceDoesNotAssertConditionalOriginHost(t *testing.T) {
	ref := func(kind, id string) ResourceRef {
		return ResourceRef{Provider: "aliyun", Account: "a", Kind: kind, ID: id}
	}
	domain := Resource{Ref: ref("cdn-domain", "img.example"), Fields: map[string]any{"Sources": []any{map[string]any{"Content": "origin.example", "Port": 443}}}}
	unconditional := Resource{Ref: ref("cdn-config", "config1"), Name: "set_req_host_header", State: "success", Fields: map[string]any{"FunctionArgs": map[string]any{"domain_name": "one.example"}}}
	conditional := Resource{Ref: ref("cdn-config", "config2"), Name: "set_req_host_header", State: "success", Fields: map[string]any{"ParentId": "filter1", "FunctionArgs": map[string]any{"domain_name": "two.example"}}}
	s := Snapshot{Resources: []Resource{domain, unconditional, conditional}, Relations: []Relation{{From: unconditional.Ref, To: domain.Ref, Kind: "belongs-to"}, {From: conditional.Ref, To: domain.Ref, Kind: "belongs-to"}}}
	r := TraceEdge(s, "a", "img.example", "/img")
	if len(r.Entries) != 1 || len(r.Entries[0].Origins) != 1 || r.Entries[0].Origins[0].Host != "" {
		t.Fatal(r)
	}
	for _, rule := range r.Entries[0].Rules {
		if rule.Ref == conditional.Ref && rule.ConditionID == "filter1" && rule.Applicability == "unknown" {
			return
		}
	}
	t.Fatal(r)
}
