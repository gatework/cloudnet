package app

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
)

func readAssignments(file string) ([]cn.AssignmentPatch, error) {
	if !strings.EqualFold(filepath.Ext(file), ".csv") {
		var doc json.RawMessage
		if e := readFile(file, &doc); e != nil {
			return nil, e
		}
		return assignmentDocument(doc)
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	input := bufio.NewReader(f)
	if prefix, _ := input.Peek(3); bytes.Equal(prefix, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = input.Discard(3)
	}
	reader := csv.NewReader(input)
	header, e := reader.Read()
	if e != nil {
		return nil, e
	}
	if err := validateCSVHeader(header); err != nil {
		return nil, err
	}
	var result []cn.AssignmentPatch
	refs := map[cn.ResourceRef]bool{}
	for {
		values, e := reader.Read()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return nil, e
		}
		x, e := assignmentCSVRow(header, values)
		if e != nil {
			return nil, e
		}
		if refs[x.Ref] {
			return nil, fmt.Errorf("duplicate CSV resource %s", x.Ref.ID)
		}
		refs[x.Ref] = true
		if len(x.Fields) > 0 {
			result = append(result, x)
		}
	}
	return result, nil
}

// A ledger export includes native read-only evidence. Import only explicit local
// assignment fields and verify that each registration belongs to the displayed resource.
func assignmentDocument(doc json.RawMessage) ([]cn.AssignmentPatch, error) {
	data := bytes.TrimSpace(doc)
	if len(data) == 0 {
		return nil, errors.New("empty registration document")
	}
	var raw []json.RawMessage
	var refs []cn.ResourceRef
	switch data[0] {
	case '[':
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
	case '{':
		var envelope struct {
			Schema string
			Result struct {
				Rows *[]struct {
					Resource   struct{ Ref cn.ResourceRef }
					Assignment json.RawMessage
				}
			}
		}
		if err := json.Unmarshal(data, &envelope); err != nil {
			return nil, err
		}
		if envelope.Schema != "cloudnet.ledger.export.v1" || envelope.Result.Rows == nil {
			return nil, errors.New("expected a registration array or a cloudnet.ledger.export.v1 document")
		}
		seen := map[cn.ResourceRef]bool{}
		for _, row := range *envelope.Result.Rows {
			if seen[row.Resource.Ref] {
				return nil, fmt.Errorf("duplicate exported resource %s", row.Resource.Ref.ID)
			}
			seen[row.Resource.Ref] = true
			if len(row.Assignment) == 0 || bytes.Equal(row.Assignment, []byte("null")) {
				continue
			}
			refs = append(refs, row.Resource.Ref)
			raw = append(raw, row.Assignment)
		}
	default:
		return nil, errors.New("expected a registration array or ledger export")
	}
	out := make([]cn.AssignmentPatch, 0, len(raw))
	for i, row := range raw {
		patch, err := assignmentFields(row)
		if err != nil {
			return nil, err
		}

		if refs != nil && patch.Ref != refs[i] {
			return nil, errors.New("exported assignment identity differs from resource identity")
		}
		if refs != nil && len(patch.Fields) == 0 {
			continue
		}
		out = append(out, patch)
	}
	return out, nil
}

func (app *application) assignCmd() *cobra.Command {
	values := map[string]*string{}
	var services, contacts []string
	c := cmd("assign REF", "认领、转交或标记退役，保留未指定的业务字段", 1, func(c *cobra.Command, a []string) error {
		ref, e := parseRef(a[0])
		if e != nil {
			return e
		}
		if app.snapshot != "" {
			return fmt.Errorf("%w: assignments edit the current registration; omit --snapshot", errUsage)
		}
		if !app.ledgerScope()(ref) {
			return fmt.Errorf("%w: assignment target differs from selected account or region", errUsage)
		}
		fields := map[string]any{}
		for key, val := range values {
			if c.Flags().Changed(key) {
				fields[key] = *val
			}
		}
		if c.Flags().Changed("services") {
			fields["services"] = services
		}
		if c.Flags().Changed("contacts") {
			fields["contacts"] = contacts
		}
		if value, ok := fields["reviewed_at"]; ok && value == "" {
			fields["reviewed_at"] = nil
		}
		if len(fields) == 0 {
			return fmt.Errorf("%w: choose at least one assignment field", errUsage)
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		rows, e := app.store.PatchAssignments(c.Context(), []cn.AssignmentPatch{{Ref: ref, Fields: fields}}, true)
		if e != nil {
			return e
		}
		return app.output(c, rows)
	})
	c.Flags().StringSliceVar(&services, "services", nil, "追加使用系统的完整清单，逗号分隔")
	c.Flags().StringSliceVar(&contacts, "contacts", nil, "联系人的完整清单，逗号分隔")
	for k, help := range map[string]string{"actor": "登记人", "reviewed_at": "复核时间，RFC3339 格式", "service": "业务系统", "team": "责任团队", "environment": "环境", "cost_center": "成本中心", "purpose": "用途", "criticality": "重要级别", "use_status": "本地使用状态", "notes": "备注"} {
		values[k] = c.Flags().String(k, "", help)
	}
	return c
}

func validateCSVHeader(header []string) error {
	seen := map[string]bool{}
	for _, h := range header {
		if !slices.Contains(ledgerHeader, h) {
			return fmt.Errorf("unknown CSV column %q", h)
		}
		if seen[h] {
			return fmt.Errorf("duplicate CSV column %q", h)
		}
		seen[h] = true
	}
	if !seen["account"] && !seen["project"] {
		return errors.New("missing CSV account or project column")
	}
	for _, h := range []string{"kind", "id"} {
		if !seen[h] {
			return fmt.Errorf("missing CSV column %s", h)
		}
	}

	return nil
}

func assignmentCSVRow(header, values []string) (cn.AssignmentPatch, error) {
	x := cn.AssignmentPatch{Ref: cn.ResourceRef{Provider: "aliyun"}, Fields: map[string]any{}}
	for i, k := range header {
		v := csvDecode(values[i])
		switch k {
		case "provider":
			if v != "" {
				x.Ref.Provider = v
			}
		case "partition":
			x.Ref.Partition = v
		case "project":
			x.Ref.Project = v
		case "zone":
			x.Ref.Zone = v
		case "account":
			x.Ref.Account = v
		case "region":
			x.Ref.Region = v
		case "kind":
			x.Ref.Kind = v
		case "id":
			x.Ref.ID = v
		case "name", "presence", "coverage", "observed_at", "first_observed_at", "observed_snapshot_id", "snapshot", "attribution": // cloud facts in exported spreadsheets
		case "services", "contacts":
			if v != "" {
				if strings.HasPrefix(strings.TrimSpace(v), "[") {
					var items []string
					if e := json.Unmarshal([]byte(v), &items); e != nil {
						return x, fmt.Errorf("invalid CSV %s list: %w", k, e)
					}
					x.Fields[k] = items
				} else {
					x.Fields[k] = strings.Split(v, ",")
				}
			}
		default:
			if v != "" {
				x.Fields[k] = v
			}
		}
	}
	if x.Ref.ID == "" || x.Ref.Kind == "" || x.Ref.Account == "" && (x.Ref.Provider == "aliyun" || x.Ref.Project == "") {
		return x, errors.New("CSV row lacks scoped resource identity")
	}
	return x, nil
}

func assignmentFields(row json.RawMessage) (cn.AssignmentPatch, error) {
	values := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(row))
	dec.UseNumber()
	if err := dec.Decode(&values); err != nil {
		return cn.AssignmentPatch{}, err
	}
	b, err := json.Marshal(values["ref"])
	if err != nil {
		return cn.AssignmentPatch{}, err
	}
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var ref cn.ResourceRef
	if err := dec.Decode(&ref); err != nil {
		return cn.AssignmentPatch{}, err
	}
	delete(values, "ref")
	return cn.AssignmentPatch{Ref: ref, Fields: values}, nil
}
