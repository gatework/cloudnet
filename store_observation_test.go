package cloudnet

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRuntimeMeasurementsSurviveUpgradeAndRestoredBackup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "live.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now().UTC()
	if _, err = s.SaveSnapshot(ctx, Snapshot{ID: "before", At: now}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, "DROP TABLE runtime_observations; PRAGMA user_version=3"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fp := strings.Repeat("12", 32)
	tls := RuntimeObservation{TLS: &TLSObservation{Probe: TLSProbe{Address: "192.0.2.1", ServerName: "api.example.test"}, ExpectedSHA256: strings.Repeat("34", 32), Result: TLSResult{ServerName: "api.example.test", Peer: "192.0.2.1:443", ObservedAt: now, Verified: true, Fingerprint: fp}}}
	mismatch, err := s.RecordObservation(ctx, tls)
	if err != nil || mismatch.Status != "fingerprint_mismatch" || mismatch.Target != "api.example.test" {
		t.Fatal(mismatch, err)
	}
	replay, err := s.RecordObservation(ctx, mismatch)
	if err != nil || replay.ID != mismatch.ID {
		t.Fatal(replay, err)
	}
	dns := RuntimeObservation{ObservationSummary: ObservationSummary{ObservedAt: now.Add(time.Second)}, DNS: &DNSObservation{Name: "API.example.test.", Expected: "edge.example.test", CanonicalName: "EDGE.EXAMPLE.TEST."}}
	matched, err := s.RecordObservation(ctx, dns)
	if err != nil || matched.Status != "matched" {
		t.Fatal(matched, err)
	}
	ref := ResourceRef{Provider: "aliyun", Account: "account-a", Kind: "cdn-domain", ID: "api.example.test"}
	m := MetricEvidence{Resource: ref, Name: "bandwidth", Method: "DescribeDomainRealTimeBpsData", Start: now.Add(-time.Hour), End: now, Points: []MetricPoint{{At: now, Field: "Bps", Value: "9007199254740993"}}}
	metrics, err := s.RecordObservation(ctx, RuntimeObservation{ObservationSummary: ObservationSummary{ObservedAt: now.Add(2 * time.Second)}, Metrics: &m})
	if err != nil || metrics.Status != "observed" {
		t.Fatal(metrics, err)
	}
	other := ref
	other.Account = "account-b"
	m.Resource = other
	m.Points = nil
	empty, err := s.RecordObservation(ctx, RuntimeObservation{ObservationSummary: ObservationSummary{ObservedAt: now.Add(3 * time.Second)}, Metrics: &m})
	if err != nil || empty.Status != "no_samples" {
		t.Fatal(empty, err)
	}
	for _, item := range []struct {
		filter ObservationFilter
		want   string
	}{
		{ObservationFilter{Account: ref.Account, Region: "global", Limit: 1}, metrics.ID},
		{ObservationFilter{Account: other.Account, Limit: 1}, empty.ID},
		{ObservationFilter{Kind: "dns", Target: "API.Example.Test."}, matched.ID},
		{ObservationFilter{Region: "unseen"}, ""},
	} {
		got, err := s.ListObservations(ctx, item.filter)
		if err != nil || item.want == "" && len(got) != 0 || item.want != "" && (len(got) != 1 || got[0].ID != item.want) {
			t.Fatal(item, got, err)
		}
	}
	bad := *dns.DNS
	bad.Expected = "https://service.example/?token=unsafe"
	dns.DNS = &bad
	if _, err = s.RecordObservation(ctx, dns); err == nil {
		t.Fatal("persisted invalid domain")
	}
	m.Resource.ID = "-----BEGIN PRIVATE KEY-----"
	if _, err = s.RecordObservation(ctx, RuntimeObservation{ObservationSummary: ObservationSummary{ObservedAt: now}, Metrics: &m}); err == nil {
		t.Fatal("persisted private material")
	}
	backup := filepath.Join(t.TempDir(), "copy.db")
	if err = s.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored.db")
	if err = Restore(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	r, err := Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	list, err := r.ListObservations(ctx, ObservationFilter{Target: "api.example.test"})
	if err != nil || len(list) != 4 || list[0].ID != empty.ID || list[3].ID != mismatch.ID {
		t.Fatal(list, err)
	}
	list, err = r.ListObservations(ctx, ObservationFilter{Kind: "metrics", Resource: &ref})
	if err != nil || len(list) != 1 || list[0].ID != metrics.ID || *list[0].Resource != ref {
		t.Fatal(list, err)
	}
	got, err := r.GetObservation(ctx, metrics.ID)
	if err != nil || got.Metrics.Points[0].Value != "9007199254740993" {
		t.Fatal(got, err)
	}
	got, err = r.GetObservation(ctx, mismatch.ID)
	if err != nil || !reflect.DeepEqual(got, mismatch) {
		t.Fatal(got, err)
	}
	if _, err = r.GetObservation(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if snap, err := r.Snapshot(ctx, "before"); err != nil || len(snap.Resources) != 0 {
		t.Fatal(snap, err)
	}
}
