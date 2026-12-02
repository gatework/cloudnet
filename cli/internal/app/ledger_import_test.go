package app

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

func TestLedgerCSVPartialImportThroughCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "local.db")
	s, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ref := cn.ResourceRef{Provider: "aliyun", Account: "acct", Region: "r", Kind: "vpc", ID: "v"}
	_, err = s.SaveSnapshot(t.Context(), cn.Snapshot{At: time.Now(), Resources: []cn.Resource{{Ref: ref, Name: "demo"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	call := func(args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		args = append([]string{"--db", path}, args...)
		if code := Run(t.Context(), args, &out, &stderr); code != 0 {
			t.Fatalf("%v: exit %d stderr %s", args, code, stderr.String())
		}
		return out.String()
	}
	call("ledger", "assign", "acct/r/vpc/v", "--team", "network", "--notes", "retained")
	input := filepath.Join(dir, "assign.csv")
	if err = os.WriteFile(input, []byte("account,region,kind,id,service\nacct,r,vpc,v,payments\n"), 0600); err != nil {
		t.Fatal(err)
	}
	call("ledger", "import", "--file", input)
	check := func(want string, n int) {
		t.Helper()
		s, err := cn.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		h, err := s.AssignmentHistory(t.Context(), ref)
		if err != nil || len(h) != n {
			t.Fatal(h, err)
		}
		v := h[len(h)-1].Assignment
		if v.Service != want || v.Team != "network" || v.Notes != "retained" {
			t.Fatal(v)
		}
	}
	check("", 1)
	call("ledger", "import", "--file", input, "--apply")
	check("payments", 2)
	doc := call("ledger", "export", "--format", "csv")
	records, err := csv.NewReader(bytes.NewBufferString(doc)).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatal(records, err)
	}
	values := map[string]string{}
	for i, k := range records[0] {
		values[k] = records[1][i]
	}
	if values["service"] != "payments" || values["team"] != "network" || values["notes"] != "retained" || values["snapshot"] == "" {
		t.Fatal(values)
	}
}

func TestRegisteredOnlyScopedCSVCanBeEditedAndRoundTripped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registrations.db")
	store, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ref := cn.ResourceRef{Provider: "gcp", Partition: "public", Project: "prj", Zone: "z1", Region: "r1", Kind: "subnetwork", ID: "net"}
	a := cn.Assignment{Ref: ref, Team: "=team()", Services: []string{"with,comma", "plain"}, Notes: "'=keep", Contacts: []string{"primary, ops"}}
	if err = store.Assign(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := Run(t.Context(), []string{"--db", path, "ledger", "export", "--format", "csv"}, &out, &stderr); code != 0 {
		t.Fatal(code, stderr.String())
	}
	doc := out.Bytes()
	records, err := csv.NewReader(bytes.NewReader(doc)).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatal(records, err)
	}
	cell := map[string]string{}
	for i, k := range records[0] {
		cell[k] = records[1][i]
	}
	if cell["team"] != "'=team()" || cell["notes"] != "''=keep" || cell["snapshot"] != "" || cell["project"] != "prj" || cell["observed_at"] != "" {
		t.Fatal(cell)
	}
	file := filepath.Join(dir, "roundtrip.csv")
	if err = os.WriteFile(file, doc, 0600); err != nil {
		t.Fatal(err)
	}
	patches, err := readAssignments(file)
	if err != nil || len(patches) != 1 || patches[0].Ref != ref {
		t.Fatal(patches, err)
	}
	store, err = cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.PatchAssignments(t.Context(), patches, true)
	if err != nil || len(rows) != 1 || rows[0].Team != a.Team || rows[0].Notes != a.Notes || len(rows[0].Services) != 2 || len(rows[0].Contacts) != 1 {
		t.Fatal(rows, err)
	}
	h, err := store.AssignmentHistory(t.Context(), ref)
	if err != nil || len(h) != 1 {
		t.Fatal(h, err)
	}
}

func TestRegistrationExportImportPreservesScopedRowsAndIdentifiers(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "one.db")
	dest := filepath.Join(dir, "copy.db")
	call := func(want int, db string, args ...string) []byte {
		t.Helper()
		var out, errs bytes.Buffer
		if got := Run(t.Context(), append([]string{"--offline", "--db", db}, args...), &out, &errs); got != want {
			t.Fatalf("%v: exit %d: %s", args, got, errs.String())
		}
		return out.Bytes()
	}
	save := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	csvFile := save("book.csv", []byte("\xef\xbb\xbf\"account\",kind,id,team,service,notes\r\n9223372036854775807,cdn-domain,00071,net,007,'=note\r\n"))
	call(0, main, "ledger", "import", "--file", csvFile, "--apply")
	ref := "9223372036854775807/global/cdn-domain/00071"
	call(0, main, "ledger", "assign", ref, "--services", "orders", "--contacts", "support", "--actor", "admin")
	s, err := cn.Open(main)
	if err != nil {
		t.Fatal(err)
	}
	addr := cn.ResourceRef{Provider: "aliyun", Account: "9223372036854775807", Kind: "cdn-domain", ID: "00071"}
	unowned := addr
	unowned.ID = "other"
	if _, err = s.SaveSnapshot(t.Context(), cn.Snapshot{ID: "fixture", At: time.Now(), Resources: []cn.Resource{{Ref: addr, Fields: map[string]any{"count": int64(9223372036854775807), "tags": map[string]any{"service": "007,orders"}}}, {Ref: unowned}}}); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	report := call(0, main, "--json", "--region", "global", "ledger", "export")
	if !bytes.Contains(report, []byte(`"count": 9223372036854775807`)) {
		t.Fatal(string(report))
	}
	doc := save("ledger.json", report)
	call(0, dest, "ledger", "import", "--file", doc, "--apply")
	call(0, dest, "ledger", "import", "--file", doc, "--apply")
	destination, err := cn.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	h, err := destination.AssignmentHistory(t.Context(), addr)
	if err != nil || len(h) != 1 || h[0].Assignment.Service != "007" || h[0].Assignment.Actor != "admin" || len(h[0].Assignment.Contacts) != 1 {
		t.Fatal(h, err)
	}
	h, err = destination.AssignmentHistory(t.Context(), unowned)
	if err != nil || len(h) != 0 {
		t.Fatal(h, err)
	}
	text := call(0, main, "--region", "global", "ledger", "export", "--format", "csv")
	if !bytes.Contains(text, []byte("'9223372036854775807")) || !bytes.Contains(text, []byte("'00071")) {
		t.Fatal(string(text))
	}
	issues := call(0, main, "--json", "--region", "global", "ledger", "reconcile")
	if !bytes.Contains(issues, []byte(`"status": "conflict"`)) {
		t.Fatal(string(issues))
	}
	call(2, main, "--snapshot", "fixture", "ledger", "assign", ref, "--team", "later")
	call(2, main, "--account", "different", "ledger", "import", "--file", doc, "--apply")
}
