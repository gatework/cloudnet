package aliyun

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	cn "github.com/gatework/cloudnet"
)

func TestRequiredParametersWithMinimalCaller(t *testing.T) {
	calls := 0
	p := New(fakeCalls(func(context.Context, string, string, string, string, map[string]any) (map[string]any, error) {
		calls++
		return nil, errors.New("unexpected transport")
	}))
	c := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Account: "one", Region: "cn-hangzhou", Kind: "vswitch", ID: "intent"}, Action: "create", Parameters: map[string]any{"ZoneId": "cn-hangzhou-b", "CidrBlock": "10.0.0.0/24"}}
	if e := p.ValidateChange(c); e == nil {
		t.Fatal("missing VpcId passed offline validation")
	}
	if _, _, e := p.Review(t.Context(), c); e == nil {
		t.Fatal("missing VpcId passed planning")
	}
	if _, e := p.Execute(t.Context(), c, "token"); !errors.Is(e, cn.ErrNotSubmitted) {
		t.Fatal("missing VpcId was not refused", e)
	}
	if calls != 0 {
		t.Fatalf("invalid change reached transport %d times", calls)
	}
	c.Parameters["VpcId"] = "vpc-1"
	if e := p.ValidateChange(c); e != nil {
		t.Fatal(e)
	}
}

// Model cloud evidence locally; use the production provider for both the
// action schema and its contract for producing the resulting resource ID.
type compositeRequestDriver struct {
	*Provider
	targets []string
}

func (d *compositeRequestDriver) Preflight(_ context.Context, c cn.Change) (string, error) {
	if e := d.ValidateChange(c); e != nil {
		return "", e
	}
	return "live-baseline", nil
}
func (d *compositeRequestDriver) Review(ctx context.Context, c cn.Change) (string, cn.ChangeReview, error) {
	b, e := d.Preflight(ctx, c)
	return b, cn.ChangeReview{}, e
}
func (d *compositeRequestDriver) Execute(_ context.Context, c cn.Change, _ string) (cn.CloudResult, error) {
	d.targets = append(d.targets, c.Target.ID)
	id, _ := d.WorkflowOutput(c)
	return cn.CloudResult{RequestID: "test", ResourceID: id}, nil
}
func (d *compositeRequestDriver) Observe(_ context.Context, c cn.Change, _ cn.CloudResult) (bool, error) {
	return c.Target.ID == "lb-1/HTTPS/443", nil
}
func TestWorkflowBindsKnownCompositeOutputForValidation(t *testing.T) {
	d := &compositeRequestDriver{Provider: New(&SDK{})}
	ref := cn.ResourceRef{Provider: "aliyun", Account: "one", Region: "cn-hangzhou", Kind: "clb-listener", ID: "lb-1/HTTPS/443"}
	edit := func(id, action string) *cn.Change {
		r := ref
		r.ID = id
		c := &cn.Change{Target: r, Action: action}
		if action != "start" {
			c.Parameters = map[string]any{"Bandwidth": -1}
		}
		return c
	}
	steps := []cn.WorkflowStep{
		{ID: "existing", Change: edit(ref.ID, "update-https")},
		{ID: "adjust", DependsOn: []string{"existing"}, Change: edit("$step.existing.resource_id", "update-https")},
		{ID: "start", DependsOn: []string{"adjust"}, Change: edit("$step.adjust.resource_id", "start")},
	}
	if err := cn.ValidateWorkflow(steps, d); err != nil {
		t.Fatal(err)
	}
	store, err := cn.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w, err := store.PlanWorkflow(t.Context(), steps, d)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Steps[2].Change.Target.ID; got != "$step.adjust.resource_id" {
		t.Fatal("lost verified receipt binding", got)
	}
	run, err := store.ApplyWorkflow(t.Context(), w.ID, w.Digest, d)
	if err != nil || run.Status != "verified" || len(d.targets) != 3 {
		t.Fatal(run, d.targets, err)
	}
	for _, id := range d.targets {
		if id != ref.ID {
			t.Fatal("wrong submitted target", id)
		}
	}
	steps[1].Change.Action = "update-http"
	if e := cn.ValidateWorkflow(steps, d); e == nil {
		t.Fatal("protocol-incompatible listener action passed")
	}
}
