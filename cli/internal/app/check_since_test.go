package app

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

func TestCheckSinceReportsUnverifiedThenResolved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ref := cn.ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "vswitch", ID: "s"}
	now := time.Now().UTC()
	for i, item := range []struct {
		id, status string
		fields     map[string]any
	}{{"before", "complete", map[string]any{"available_ip_address_count": 0}}, {"gap", "denied", nil}, {"fixed", "complete", map[string]any{"available_ip_address_count": 10}}} {
		snap := cn.Snapshot{ID: item.id, At: now.Add(time.Duration(i) * time.Second), Coverage: []cn.Coverage{{Account: "a", Region: "r", Kind: "vswitch", Status: item.status}}}
		if item.fields != nil {
			snap.Resources = []cn.Resource{{Ref: ref, Fields: item.fields}}
		}
		if _, err = db.SaveSnapshot(t.Context(), snap); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, expect := range []struct {
		id, want string
		code     int
	}{{"gap", "unverified", 1}, {"fixed", "resolved", 0}} {
		var out, stderr bytes.Buffer
		code := Run(t.Context(), []string{"--db", path, "--snapshot", expect.id, "--json", "check", "--since", "before"}, &out, &stderr)
		if code != expect.code || !strings.Contains(out.String(), expect.want) {
			t.Fatal(code, out.String(), stderr.String())
		}
	}
}

func TestPinnedDiagnosticsUseSnapshotTimeAndSelectedScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	ref := cn.ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "certificate", ID: "historical"}
	entry := cn.ResourceRef{Provider: "aliyun", Account: "a", Kind: "cdn-domain", ID: "site.example"}
	for i, id := range []string{"early", "late"} {
		snap := cn.Snapshot{ID: id, At: at.Add(time.Duration(i) * 55 * 24 * time.Hour), Resources: []cn.Resource{{Ref: ref, Fields: map[string]any{"NotAfter": at.Add(60 * 24 * time.Hour).Format(time.RFC3339)}}, {Ref: entry}}, Coverage: []cn.Coverage{{Account: "a", Region: "r", Kind: "certificate", Status: "complete"}, {Account: "a", Kind: "cdn-domain", Status: "complete"}}}
		if _, err = db.SaveSnapshot(t.Context(), snap); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args               []string
		code               int
		contains, excludes string
	}{
		{[]string{"--snapshot", "early", "cert", "expiring"}, 0, "[]", "historical"},
		{[]string{"--snapshot", "late", "cert", "expiring", "--include-bindings=false"}, 0, "expiring", "expired"},
		{[]string{"--snapshot", "late", "--account", "other", "check"}, 4, "", "historical"},
		{[]string{"--snapshot", "late", "--account", "other", "check", "--since", "early"}, 4, "", "historical"},
		{[]string{"--snapshot", "early", "edge", "trace", "--domain", "SITE.EXAMPLE.", "--path", "/foo?auth=redact-me"}, 0, "/foo", "redact-me"},
		{[]string{"--snapshot", "early", "--account", "other", "edge", "trace", "--domain", "site.example"}, 4, "", "assigned_cname"},
		{[]string{"--live", "edge", "trace", "--domain", "https://site.example/?token=redact-me"}, 2, "", "redact-me"},
		{[]string{"--live", "edge", "trace", "--domain", "site.example", "--path", "relative"}, 2, "", ""},
		{[]string{"--live", "cert", "expiring", "--within", "999999d"}, 2, "", ""},
		{[]string{"--live", "path", "--from", "10.0.0.1", "--to", "10.0.0.2"}, 2, "", ""},
		{[]string{"--live", "path", "--from-vpc", "v", "--from", "10.0.0.1", "--to", "10.0.0.2", "--protocol", "icmpv6"}, 2, "", ""},
		{[]string{"--live", "--account", "other", "impact", "--resource", "a/r/vpc/id"}, 2, "", ""},
	} {
		var out, stderr bytes.Buffer
		code := Run(t.Context(), append([]string{"--config", filepath.Join(t.TempDir(), "absent"), "--db", path, "--json"}, test.args...), &out, &stderr)
		if code != test.code || !strings.Contains(out.String(), test.contains) || test.excludes != "" && strings.Contains(out.String()+stderr.String(), test.excludes) {
			t.Fatalf("%v: %d %s %s", test.args, code, &out, &stderr)
		}
	}
}
