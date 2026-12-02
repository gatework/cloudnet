package cloudnet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// RuntimeObservation records a live measurement separately from configuration snapshots.
// RecordObservation derives the immutable ID, kind, target and status from its payload.
type RuntimeObservation struct {
	ObservationSummary
	TLS     *TLSObservation `json:"tls,omitempty"`
	DNS     *DNSObservation `json:"dns,omitempty"`
	Metrics *MetricEvidence `json:"metrics,omitempty"`
}

// ObservationSummary identifies an individual runtime measurement and its outcome.
type ObservationSummary struct {
	ID         string       `json:"id,omitempty"`
	Kind       string       `json:"kind"`
	Target     string       `json:"target"`
	Resource   *ResourceRef `json:"resource,omitempty"`
	Status     string       `json:"status"`
	ObservedAt time.Time    `json:"observed_at"`
}

// TLSObservation binds a TLS probe result to its target and expected fingerprint.
type TLSObservation struct {
	Probe          TLSProbe  `json:"probe"`
	Result         TLSResult `json:"result"`
	ExpectedSHA256 string    `json:"expected_sha256,omitempty"`
}

// DNSObservation records the expected and observed canonical names for a DNS lookup.
type DNSObservation struct {
	Name          string `json:"name"`
	Expected      string `json:"expected"`
	CanonicalName string `json:"canonical_name"`
}

// MetricPoint holds a metric value and its time or aggregation context.
type MetricPoint struct {
	At        time.Time   `json:"at,omitzero"`
	Field     string      `json:"field"`
	Value     json.Number `json:"value"`
	HTTPCode  string      `json:"http_code,omitempty"`
	Statistic string      `json:"statistic,omitempty"`
}

// MetricEvidence contains native samples collected for a resource during a requested window.
type MetricEvidence struct {
	Resource        ResourceRef   `json:"resource"`
	Name            string        `json:"name"`
	Method          string        `json:"method"`
	Start           time.Time     `json:"start"`
	End             time.Time     `json:"end"`
	IntervalSeconds int           `json:"interval_seconds,omitempty"`
	SamplingRate    *float64      `json:"sampling_rate,omitempty"`
	Points          []MetricPoint `json:"points"`
	Incomplete      bool          `json:"incomplete,omitempty"`
}

// ObservationFilter selects stored runtime measurements by identity, target, and page.
type ObservationFilter struct {
	Kind, Target    string
	Account, Region string
	Resource        *ResourceRef
	Limit, Offset   int
}

// NormalizeFingerprint validates an expected SHA-256 digest, optionally in colon-separated form.
func NormalizeFingerprint(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	compact := strings.ToLower(strings.ReplaceAll(value, ":", ""))
	b, err := hex.DecodeString(compact)
	if err != nil || len(b) != 32 {
		return "", errors.New("expected a SHA-256 fingerprint")
	}
	return compact, nil
}

func dnsTarget(value string) string { return strings.ToLower(strings.TrimSuffix(value, ".")) }

func publicName(value string) bool {
	return value != "" && len(value) <= 255 && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.*%:,", r))
	}) < 0
}

func measurementSummary(o *RuntimeObservation) error {
	at := o.ObservedAt.UTC()
	o.ObservationSummary = ObservationSummary{ObservedAt: at}
	var err error
	switch {
	case o.TLS != nil && o.DNS == nil && o.Metrics == nil:
		err = summarizeTLS(o)
	case o.DNS != nil && o.TLS == nil && o.Metrics == nil:
		err = summarizeDNS(o)
	case o.Metrics != nil && o.TLS == nil && o.DNS == nil:
		err = summarizeMetrics(o)
	default:
		return errors.New("specify exactly one TLS, DNS or metric measurement")
	}
	if err != nil {
		return err
	}
	if o.ObservedAt.IsZero() {
		return errors.New("observation time is required")
	}
	return nil
}

// RecordObservation appends public evidence. Re-recording the same measurement returns its original ID.
func (s *Store) RecordObservation(ctx context.Context, o RuntimeObservation) (RuntimeObservation, error) {
	if err := measurementSummary(&o); err != nil {
		return RuntimeObservation{}, err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return RuntimeObservation{}, err
	}
	if err = validatePublicSnapshot(b); err != nil {
		return RuntimeObservation{}, err
	}
	o.ID = digestBytes(b)
	key := ""
	if o.Resource != nil {
		raw, _ := json.Marshal(o.Resource)
		key = string(raw)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO runtime_observations(id,kind,target,resource_key,observed_at,status,data) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, o.ID, o.Kind, o.Target, key, o.ObservedAt.UnixNano(), o.Status, b)
	return o, err
}

// GetObservation loads a runtime measurement and its typed public evidence.
func (s *Store) GetObservation(ctx context.Context, id string) (RuntimeObservation, error) {
	var b []byte
	var o RuntimeObservation
	if err := s.db.QueryRowContext(ctx, "SELECT data FROM runtime_observations WHERE id=?", id).Scan(&b); err != nil {
		return o, found(err)
	}
	err := decodeDocument(b, &o)
	o.ID = id
	return o, err
}

// ListObservations returns newest summaries first without reading entire metric series.
func (s *Store) ListObservations(ctx context.Context, f ObservationFilter) ([]ObservationSummary, error) {
	if f.Limit == 0 {
		f.Limit = 50
	}
	if f.Limit < 1 || f.Limit > 1000 || f.Offset < 0 {
		return nil, errors.New("observation limit must be 1..1000 and offset nonnegative")
	}
	query := "SELECT id,kind,target,resource_key,observed_at,status FROM runtime_observations WHERE 1=1"
	var args []any
	if f.Kind != "" {
		if f.Kind != "tls" && f.Kind != "dns" && f.Kind != "metrics" {
			return nil, fmt.Errorf("unknown observation kind %q", f.Kind)
		}
		query += " AND kind=?"
		args = append(args, f.Kind)
	}
	if f.Target != "" {
		query += " AND ((kind IN ('tls','dns') AND target=?) OR (kind='metrics' AND target=?))"
		args = append(args, dnsTarget(f.Target), f.Target)
	}
	// A DNS or TLS measurement has no account attribution. Scope filters select
	// only observations whose persisted resource reference proves membership.
	if f.Account != "" {
		query += " AND json_extract(NULLIF(resource_key,''),'$.account')=?"
		args = append(args, f.Account)
	}
	if f.Region != "" {
		region := f.Region
		if region == "global" {
			region = ""
		}
		query += " AND resource_key != '' AND coalesce(json_extract(NULLIF(resource_key,''),'$.region'),'')=?"
		args = append(args, region)
	}
	if f.Resource != nil {
		if err := requireRef(*f.Resource); err != nil {
			return nil, err
		}
		query += " AND resource_key=?"
		raw, _ := json.Marshal(f.Resource)
		args = append(args, string(raw))
	}
	query += " ORDER BY observed_at DESC,id LIMIT ? OFFSET ?"
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ObservationSummary{}
	for rows.Next() {
		var item ObservationSummary
		var at int64
		var key string
		if err := rows.Scan(&item.ID, &item.Kind, &item.Target, &key, &at, &item.Status); err != nil {
			return nil, err
		}
		if key != "" {
			var ref ResourceRef
			if err := json.Unmarshal([]byte(key), &ref); err != nil {
				return nil, err
			}
			item.Resource = &ref
		}
		item.ObservedAt = time.Unix(0, at).UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func summarizeTLS(o *RuntimeObservation) error {
	t := *o.TLS
	t.Probe.Address = strings.TrimSpace(t.Probe.Address)
	t.Probe.ServerName = strings.TrimSpace(t.Probe.ServerName)
	r := t.Result
	if !publicName(r.ServerName) || !publicName(t.Probe.Address) || !strings.EqualFold(dnsTarget(t.Probe.ServerName), dnsTarget(r.ServerName)) || r.ObservedAt.IsZero() {
		return errors.New("TLS observation requires a named endpoint and time")
	}
	if t.Probe.Port == 0 {
		t.Probe.Port = 443
	}
	if t.Probe.Port < 1 || t.Probe.Port > 65535 {
		return errors.New("invalid TLS port")
	}
	if r.Verified || r.Peer != "" {
		if _, err := netip.ParseAddrPort(r.Peer); err != nil {
			return errors.New("invalid TLS peer address")
		}
	}
	var err error
	t.Result.TrustBundleSHA256, err = NormalizeFingerprint(r.TrustBundleSHA256)
	if err != nil {
		return errors.New("invalid TLS trust-bundle fingerprint")
	}
	t.ExpectedSHA256, err = NormalizeFingerprint(t.ExpectedSHA256)
	if err != nil {
		return err
	}
	o.Kind, o.Target, o.ObservedAt = "tls", dnsTarget(r.ServerName), r.ObservedAt.UTC()
	if r.Verified {
		if r.Failure != "" {
			return errors.New("verified certificate has a failure code")
		}
		for _, n := range r.DNSNames {
			if !publicName(n) {
				return errors.New("invalid certificate DNS name")
			}
		}
		t.Result.Fingerprint, err = NormalizeFingerprint(r.Fingerprint)
		if err != nil || t.Result.Fingerprint == "" {
			return errors.New("missing or invalid observed SHA-256 fingerprint")
		}
		o.Status = "verified"
		if t.ExpectedSHA256 != "" && t.ExpectedSHA256 != t.Result.Fingerprint {
			o.Status = "fingerprint_mismatch"
		}
	} else {
		if !r.Failure.valid() || r.Fingerprint != "" || len(r.DNSNames) > 0 || !r.NotAfter.IsZero() {
			return errors.New("failed TLS probe requires a public failure category and no certificate material")
		}
		o.Status = "failed"
	}
	o.TLS = &t
	return nil
}

func summarizeDNS(o *RuntimeObservation) error {
	d := o.DNS
	if !publicName(d.Name) || !publicName(d.Expected) || !publicName(d.CanonicalName) {
		return errors.New("DNS observation requires public domain names")
	}
	o.Kind, o.Target, o.Status = "dns", dnsTarget(d.Name), "matched"
	if dnsTarget(d.Expected) != dnsTarget(d.CanonicalName) {
		o.Status = "unconfirmed"
	}
	return nil
}

func summarizeMetrics(o *RuntimeObservation) error {
	m := o.Metrics
	if err := requireRef(m.Resource); err != nil {
		return err
	}
	if !m.Start.Before(m.End) || m.Start.IsZero() || !publicName(m.Method) {
		return errors.New("metric observation requires a method, metric and time window")
	}
	for field := range strings.SplitSeq(m.Name, ",") {
		if !publicName(field) {
			return errors.New("invalid metric name")
		}
	}
	for _, p := range m.Points {
		if !publicName(p.Field) || p.Value == "" || (p.Statistic != "" && !publicName(p.Statistic)) || (p.HTTPCode != "" && !publicName(p.HTTPCode)) || (p.At.IsZero() && p.Statistic == "") {
			return errors.New("invalid metric sample")
		}
	}
	o.Kind, o.Target, o.Resource, o.Status = "metrics", m.Resource.ID, &m.Resource, "observed"
	if m.Incomplete {
		o.Status = "partial"
	} else if len(m.Points) == 0 {
		o.Status = "no_samples"
	}
	return nil
}
