package app

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	cn "github.com/gatework/cloudnet"
)

var ledgerHeader = []string{"provider", "partition", "account", "project", "region", "zone", "kind", "id", "name", "presence", "coverage", "observed_at", "first_observed_at", "observed_snapshot_id", "team", "service", "services", "environment", "cost_center", "purpose", "criticality", "use_status", "contacts", "notes", "reviewed_at", "actor", "attribution", "snapshot"}

// Literal leading apostrophes are escaped too, so the import can recover both
// an intentionally quoted business value and a spreadsheet formula as plain text.
func csvQuoted(value string) bool {
	if value == "" {
		return false
	}
	if value[0] == '\'' || value[0] == '\t' || value[0] == '\r' || value[0] == '\n' {
		return true
	}
	trimmed := strings.TrimLeftFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
	// Spreadsheet applications round long numeric IDs and strip leading zeroes.
	if (len(trimmed) > 15 || len(trimmed) > 1 && trimmed[0] == '0') && strings.Trim(trimmed, "0123456789") == "" {
		return true
	}
	first, _ := utf8.DecodeRuneInString(trimmed)
	return strings.ContainsRune("=+-@＝＋－＠", first)
}
func csvEncode(value string) string {
	if csvQuoted(value) {
		return "'" + value
	}
	return value
}
func csvDecode(value string) string {
	if strings.HasPrefix(value, "'") && csvQuoted(value[1:]) {
		return value[1:]
	}
	return value
}
func csvList(a []string) string {
	if len(a) == 0 {
		return ""
	}
	for _, s := range a {
		if strings.ContainsAny(s, ",\r\n") || strings.HasPrefix(strings.TrimSpace(s), "[") {
			b, _ := json.Marshal(a)
			return string(b)
		}
	}
	return strings.Join(a, ",")
}
func csvTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func writeLedgerCSV(w io.Writer, snapshot string, rows []cn.LedgerRow) error {
	out := csv.NewWriter(w)
	if err := out.Write(ledgerHeader); err != nil {
		return err
	}
	for _, r := range rows {
		ref := r.Resource.Ref
		var a cn.Assignment
		if r.Assignment != nil {
			a = *r.Assignment
		}
		var attribution string
		if len(r.Attribution) > 0 {
			b, err := json.Marshal(r.Attribution)
			if err != nil {
				return err
			}
			attribution = string(b)
		}
		row := []string{ref.Provider, ref.Partition, ref.Account, ref.Project, ref.Region, ref.Zone, ref.Kind, ref.ID, r.Resource.Name, r.Presence, r.Coverage, csvTime(r.ObservedAt), csvTime(r.FirstObservedAt), r.ObservedSnapshotID, a.Team, a.Service, csvList(a.Services), a.Environment, a.CostCenter, a.Purpose, a.Criticality, a.UseStatus, csvList(a.Contacts), a.Notes, csvTime(a.ReviewedAt), a.Actor, attribution, snapshot}
		for i := range row {
			row[i] = csvEncode(row[i])
		}
		if err := out.Write(row); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}
