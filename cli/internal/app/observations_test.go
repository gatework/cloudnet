package app

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

func TestObservationsOfflineResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	app := &application{db: path, jsonOutput: true}
	if err := app.dbOpen(t.Context()); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	command := &cobra.Command{}
	command.SetContext(t.Context())
	command.SetOut(&stdout)
	now := time.Now().UTC()
	fp := strings.Repeat("12", 32)
	result := cn.TLSResult{ServerName: "api.example.test", Peer: "192.0.2.1:443", ObservedAt: now, Verified: true, Fingerprint: fp}
	probe := cn.TLSProbe{Address: "192.0.2.1", ServerName: result.ServerName}
	if err := app.reportTLS(command, probe, fp, result); err != nil {
		t.Fatal(err)
	}
	if err := app.reportTLS(command, probe, strings.Repeat("fe", 32), result); !errors.Is(err, errFinding) {
		t.Fatal(err)
	}
	if err := app.reportDNS(command, "api.example.test", "unknown.test", "edge.test."); !errors.Is(err, cn.ErrUnverified) {
		t.Fatal(err)
	}
	data := aliyun.MetricReport{Target: cn.ResourceRef{Provider: "aliyun", Account: "one", Kind: "cdn-domain", ID: result.ServerName}, Metric: "bandwidth", Method: "DescribeDomainRealTimeBpsData", Start: now.Add(-time.Minute), End: now, Data: map[string]any{
		"Data":        map[string]any{"BpsModel": []any{map[string]any{"TimeStamp": now.Add(-time.Second).Format(time.RFC3339), "Bps": 1.25, "privateKey": "do-not-save"}}},
		"RequestBody": "do-not-save",
	}}
	if err := app.reportMetrics(command, data); err != nil || strings.Contains(stdout.String(), "do-not-save") {
		t.Fatal(stdout.String(), err)
	}
	rows, err := app.store.ListObservations(t.Context(), cn.ObservationFilter{})
	if err != nil || len(rows) != 4 {
		t.Fatal(rows, err)
	}
	if err = app.store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		stdout.Reset()
		stderr.Reset()
		code := Run(t.Context(), []string{"--db", path, "--offline", "--json", "observation", "show", row.ID}, &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), row.Status) || !strings.Contains(stdout.String(), row.ID) || strings.Contains(stdout.String(), "do-not-save") {
			t.Fatal(code, stdout.String(), stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	code := Run(t.Context(), []string{"--offline", "--db", path, "--json", "observation", "list", "--kind", "metrics", "--resource", "one/global/cdn-domain/api.example.test"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "observed") || strings.Contains(stdout.String(), "mismatch") {
		t.Fatal(code, stdout.String(), stderr.String())
	}
}
