package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

// Both owners have a VPC with the same identifier. A write is accepted once;
// the read side keeps showing the previous name until the test advances it.
type administratorAccount struct {
	account, visible, submitted, gate string
	writes                            int
}

func (a *administratorAccount) Validate(product, method string, args map[string]any) error {
	return (&aliyun.SDK{}).Validate(product, method, args)
}
func (a *administratorAccount) Call(_ context.Context, product, account, region, method string, args map[string]any) (map[string]any, error) {
	if account != a.account || region != "cn-hangzhou" || product != "vpc" || args["RegionId"] != region {
		return nil, fmt.Errorf("incorrect request scope for %s: %s/%s/%s", a.account, product, account, region)
	}
	switch method {
	case "DescribeVpcs":
		record := map[string]any{"VpcId": "vpc-shared", "VpcName": a.visible, "Status": "Available", "Tags": map[string]any{"Tag": []any{map[string]any{"Key": "deployment", "Value": a.gate}}}}
		return map[string]any{"TotalCount": 1, "Vpcs": map[string]any{"Vpc": []any{record}}}, nil
	case "ModifyVpcAttribute":
		name, ok := args["VpcName"].(string)
		if args["VpcId"] != "vpc-shared" || !ok || name == "" {
			return nil, fmt.Errorf("unexpected write parameters: %v", args)
		}
		a.writes++
		a.submitted = name
		return map[string]any{"RequestId": fmt.Sprintf("%s-req-%d", account, a.writes)}, nil
	default:
		return nil, fmt.Errorf("unexpected cloud method %s", method)
	}
}

type administratorCLI struct {
	dir      string
	accounts map[string]*administratorAccount
}

const (
	firstOwner  = "1000000000000001"
	secondOwner = "1000000000000002"
)

func newAdministratorCLI(t *testing.T) *administratorCLI {
	t.Helper()
	a := &administratorCLI{dir: t.TempDir(), accounts: map[string]*administratorAccount{}}
	profiles := make(map[string]aliyun.Profile)
	for alias, owner := range map[string]string{"edge": firstOwner, "hub": secondOwner} {
		profiles[alias] = aliyun.Profile{Account: owner, Regions: []string{"cn-hangzhou"}}
		a.accounts[owner] = &administratorAccount{account: owner, visible: "original", gate: "hold"}
	}
	a.file(t, "accounts.json", settings{Accounts: profiles})
	return a
}
func (a *administratorCLI) file(t *testing.T, name string, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(a.dir, name)
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func (a *administratorCLI) run(t *testing.T, code int, result any, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	app := &application{newProvider: func(p aliyun.Profile) (*aliyun.Provider, error) {
		stub := a.accounts[p.Account]
		if stub == nil {
			return nil, fmt.Errorf("unknown simulated owner %s", p.Account)
		}
		return aliyun.New(stub), nil
	}}
	argv := []string{"--db", filepath.Join(a.dir, "state.db"), "--config", filepath.Join(a.dir, "accounts.json"), "--json"}
	if actual := app.run(t.Context(), append(argv, args...), &out, &stderr); actual != code {
		t.Fatalf("%v: exit=%d want=%d stdout=%s stderr=%s", args, actual, code, out.String(), stderr.String())
	}
	if result != nil {
		var doc struct {
			Schema string
			Result json.RawMessage
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !strings.HasPrefix(doc.Schema, "cloudnet.") {
			t.Fatalf("%v: invalid result document %s: %v", args, out.String(), err)
		}
		if err := json.Unmarshal(doc.Result, result); err != nil {
			t.Fatal(args, err)
		}
	}
	return stderr.String()
}
func administratorVPC(account string) cn.ResourceRef {
	return cn.ResourceRef{Provider: "aliyun", Account: account, Region: "cn-hangzhou", Kind: "vpc", ID: "vpc-shared"}
}
func administratorRename(account, name string) *cn.Change {
	return &cn.Change{Target: administratorVPC(account), Action: "update", Parameters: map[string]any{"VpcName": name}}
}

func TestAdministratorChangeCLI(t *testing.T) {
	a := newAdministratorCLI(t)
	owner := a.accounts[firstOwner]
	file := a.file(t, "change.json", administratorRename(firstOwner, "production"))
	var plan, shown cn.Plan
	a.run(t, 0, &plan, "change", "plan", "--file", file)
	a.run(t, 0, &shown, "--offline", "change", "show", plan.ID)
	if plan.Digest == "" || !reflect.DeepEqual(shown, plan) || plan.Review == nil || plan.Review.Method != "ModifyVpcAttribute" || len(plan.Review.Differences) != 1 || plan.Review.Differences[0].Current != "original" {
		t.Fatalf("plan review: %+v", shown)
	}
	a.run(t, 2, nil, "--account", secondOwner, "change", "apply", plan.ID, "--confirm", plan.Digest)
	a.run(t, 1, nil, "change", "apply", plan.ID, "--confirm", "wrong")
	owner.visible = "out-of-band"
	var receipt cn.Receipt
	a.run(t, 1, &receipt, "change", "apply", plan.ID, "--confirm", plan.Digest)
	if receipt.Status != "rejected" || owner.writes != 0 {
		t.Fatal(receipt, owner.writes)
	}
	a.run(t, 1, &receipt, "change", "resume", receipt.ID)
	a.run(t, 0, &plan, "change", "plan", "--file", file)
	a.run(t, 4, &receipt, "change", "apply", plan.ID, "--confirm", plan.Digest)
	if receipt.Status != "unverified" || receipt.RequestID == "" || receipt.ResourceID != "vpc-shared" || owner.writes != 1 {
		t.Fatal(receipt, owner.writes)
	}
	var replay cn.Receipt
	a.run(t, 4, &replay, "change", "apply", plan.ID, "--confirm", plan.Digest)
	if replay.ID != receipt.ID || owner.writes != 1 {
		t.Fatal(replay, owner.writes)
	}
	a.run(t, 0, &replay, "--offline", "change", "receipt", receipt.ID)
	if replay.Status != "unverified" {
		t.Fatal(replay)
	}
	owner.visible = owner.submitted
	a.run(t, 0, &replay, "change", "resume", receipt.ID)
	a.run(t, 0, &replay, "change", "apply", plan.ID, "--confirm", plan.Digest)
	a.run(t, 0, &replay, "--offline", "change", "receipt", receipt.ID)
	var history []cn.Receipt
	a.run(t, 0, &history, "--offline", "change", "history", receipt.ID)
	if replay.Status != "verified" || len(history) < 4 || history[0].Status != "checking" || history[len(history)-1].Status != "verified" || owner.writes != 1 {
		t.Fatal(replay, history, owner.writes)
	}
}
func TestAdministratorWorkflowCLI(t *testing.T) {
	a := newAdministratorCLI(t)
	first, second := a.accounts[firstOwner], a.accounts[secondOwner]
	label := administratorVPC(firstOwner)
	label.ID = "$step.edge.resource_id"
	final := administratorVPC(secondOwner)
	final.ID = "$step.hub.resource_id"
	steps := []cn.WorkflowStep{
		{ID: "edge", Change: administratorRename(firstOwner, "edge-new")},
		{ID: "approved", DependsOn: []string{"edge"}, Check: &cn.Expectation{Target: label, Field: "tags.deployment", Equals: "approved"}},
		{ID: "hub", DependsOn: []string{"approved"}, Change: administratorRename(secondOwner, "hub-new")},
		{ID: "accepted", DependsOn: []string{"hub"}, Check: &cn.Expectation{Target: final, Field: "name", Equals: "hub-new"}},
	}
	file := a.file(t, "workflow.json", map[string]any{"steps": steps})
	var w, shown cn.Workflow
	a.run(t, 0, &w, "workflow", "plan", "--file", file)
	a.run(t, 0, &shown, "--offline", "workflow", "show", w.ID)
	if w.ID == "" || !reflect.DeepEqual(w, shown) {
		t.Fatal(shown)
	}
	a.run(t, 2, nil, "--region", "cn-shanghai", "workflow", "apply", w.ID, "--confirm", w.Digest)
	a.run(t, 1, nil, "workflow", "resume", w.ID)
	a.run(t, 1, nil, "workflow", "apply", w.ID, "--confirm", "wrong")
	first.visible = "drift"
	var r cn.WorkflowRun
	a.run(t, 1, &r, "workflow", "apply", w.ID, "--confirm", w.Digest)
	if r.Status != "rejected" || r.Steps[0].Status != "rejected" {
		t.Fatal(r)
	}
	first.visible = "original"
	a.run(t, 1, &r, "workflow", "resume", w.ID)
	if first.writes != 0 || second.writes != 0 {
		t.Fatal(first, second)
	}
	a.run(t, 0, &w, "workflow", "plan", "--file", file)
	a.run(t, 4, &r, "workflow", "apply", w.ID, "--confirm", w.Digest)
	if r.Steps[0].ReceiptID == "" || first.writes != 1 || second.writes != 0 {
		t.Fatal(r, first, second)
	}
	first.visible = first.submitted
	a.run(t, 4, &r, "workflow", "resume", w.ID)
	if r.Steps[0].Status != "verified" || r.Steps[1].Status != "unverified" || second.writes != 0 {
		t.Fatal(r, second)
	}
	first.gate = "approved"
	a.run(t, 4, &r, "workflow", "resume", w.ID)
	if r.Steps[2].ReceiptID == "" || second.writes != 1 || second.submitted != "hub-new" || first.submitted != "edge-new" {
		t.Fatal(r, first, second)
	}
	// Once the hub submission is durable, resume only needs its readback.
	first.gate = "hold"
	second.visible = second.submitted
	a.run(t, 0, &r, "workflow", "resume", w.ID)
	a.run(t, 0, &r, "workflow", "apply", w.ID, "--confirm", w.Digest)
	a.run(t, 0, &r, "--offline", "workflow", "status", w.ID)
	if r.Status != "verified" || first.writes != 1 || second.writes != 1 {
		t.Fatal(r, first, second)
	}
	for _, i := range []int{0, 2} {
		var child cn.Receipt
		a.run(t, 0, &child, "--offline", "change", "receipt", r.Steps[i].ReceiptID)
		if child.PlanID != r.Steps[i].PlanID || child.Status != "verified" || child.ResourceID != "vpc-shared" {
			t.Fatal(child, r)
		}
	}
}

func TestAdministratorOfflineIntentValidation(t *testing.T) {
	a := &administratorCLI{dir: t.TempDir()}
	change := administratorRename(firstOwner, "production")
	input := func(c *cn.Change) string { return a.file(t, "input.json", c) }
	var validation struct {
		Valid     bool
		StepCount int `json:"step_count"`
	}
	a.run(t, 0, &validation, "--offline", "change", "validate", "--file", input(change))
	if !validation.Valid {
		t.Fatal(validation)
	}
	complete := administratorVPC(firstOwner)
	approved := cn.Expectation{Target: complete, Field: "tags.deployment", Equals: "approved"}
	workflow := func(steps []cn.WorkflowStep) string {
		return a.file(t, "workflow.json", map[string]any{"steps": steps})
	}
	steps := []cn.WorkflowStep{{ID: "edit", Change: change}, {ID: "approved", DependsOn: []string{"edit"}, Check: &approved}}
	steps[1].Check.Target.ID = "$step.edit.resource_id"
	a.run(t, 0, &validation, "--offline", "workflow", "validate", "--file", workflow(steps))
	if !validation.Valid || validation.StepCount != 2 {
		t.Fatal(validation)
	}
	expectError := func(message string, args ...string) {
		t.Helper()
		if detail := a.run(t, 2, nil, args...); !strings.Contains(detail, message) {
			t.Fatalf("%v: %s; want %s", args, detail, message)
		}
	}
	expectError("unknown field", "change", "validate", "--file", a.file(t, "typo.json", map[string]any{"unknown_input": true}))
	change.Parameters["VpcName"] = map[string]any{"bad": true}
	expectError("request", "change", "validate", "--file", input(change))
	change.Parameters["VpcName"] = "$step.unknown.resource_id"
	expectError("standalone", "change", "validate", "--file", input(change))
	change.Parameters["VpcName"] = "production"
	steps[1].DependsOn = []string{"other"}
	expectError("dependency", "workflow", "validate", "--file", workflow(steps))
	steps[1].DependsOn = []string{"edit"}
	steps[0].Change = &cn.Change{Target: complete, Action: "delete"}
	expectError("no resource output", "workflow", "validate", "--file", workflow(steps))
	steps[0].Change = change
	for _, x := range []cn.Expectation{
		{Target: complete, Field: "naem", Equals: "production"},
		{Target: complete, Equals: "production"},
		{Target: complete, Absent: true, Equals: false},
		{Target: complete, Field: "name"},
		{Target: cn.ResourceRef{Provider: "aliyun", Account: firstOwner, Kind: "tls-endpoint", ID: "host.test:443"}, Field: "sha256", Equals: "wrong-cert"},
		{Target: cn.ResourceRef{Provider: "aliyun", Account: firstOwner, Kind: "tls-endpoint", ID: "host.test:99999"}, Field: "sha256", Equals: strings.Repeat("ab", 32)},
	} {
		steps[1].Check = &x
		if detail := a.run(t, 2, nil, "workflow", "validate", "--file", workflow(steps)); detail == "" {
			t.Fatal(x)
		}
		change.Expect = []cn.Expectation{x}
		if detail := a.run(t, 2, nil, "change", "validate", "--file", input(change)); detail == "" {
			t.Fatal(x)
		}
		change.Expect = nil
	}
	if _, err := os.Stat(filepath.Join(a.dir, "state.db")); !os.IsNotExist(err) {
		t.Fatalf("offline validation unexpectedly touched SQLite: %v", err)
	}
}
