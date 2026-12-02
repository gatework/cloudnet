package cloudnet

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

type workflowDriver struct {
	calls   []Change
	pending bool
	gate    bool
}

func (d *workflowDriver) ValidateChange(Change) error                       { return nil }
func (d *workflowDriver) Preflight(context.Context, Change) (string, error) { return "observed", nil }
func (d *workflowDriver) Execute(_ context.Context, c Change, _ string) (CloudResult, error) {
	d.calls = append(d.calls, c)
	return CloudResult{RequestID: "request", ResourceID: "new-vpc"}, nil
}
func (d *workflowDriver) Observe(context.Context, Change, CloudResult) (bool, error) {
	return !d.pending, nil
}
func (d *workflowDriver) CheckExpectation(_ context.Context, e Expectation) (bool, error) {
	return d.gate && e.Target.ID == "new-vpc", nil
}

func TestWorkflowRestartsFromVerifiedCloudOutput(t *testing.T) {
	s := testStore(t)
	d := &workflowDriver{pending: true}
	ref := ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "vpc", ID: "creation-intent"}
	res := ref
	res.ID = "$step.vpc.resource_id"
	sub := ref
	sub.Kind = "vswitch"
	steps := []WorkflowStep{
		{ID: "vpc", Change: &Change{Action: "create", Target: ref}},
		{ID: "gate", DependsOn: []string{"vpc"}, Check: &Expectation{Target: res}},
		{ID: "subnet", DependsOn: []string{"vpc", "gate"}, Change: &Change{Action: "create", Target: sub, Parameters: map[string]any{"VpcId": "$step.vpc.resource_id"}}},
	}
	w, err := s.PlanWorkflow(t.Context(), steps, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ResumeWorkflow(t.Context(), w.ID, d); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	r, err := s.ApplyWorkflow(t.Context(), w.ID, w.Digest, d)
	if !errors.Is(err, ErrUnverified) || len(d.calls) != 1 || r.Steps[0].ReceiptID == "" {
		t.Fatal(r, err, d.calls)
	}
	// Model a crash between committing the remote receipt and recording its ID
	// in the workflow. The child plan was durably bound before submission.
	r.Steps[0].Status = "planned"
	r.Steps[0].ReceiptID, r.Steps[0].ResourceID = "", ""
	if err = s.saveWorkflow(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	d.pending = false
	r, err = s.ResumeWorkflow(t.Context(), w.ID, d)
	if !errors.Is(err, ErrUnverified) || len(d.calls) != 1 || r.Steps[1].Status != "unverified" {
		t.Fatal(r, err)
	}
	d.gate = true
	r, err = s.ResumeWorkflow(t.Context(), w.ID, d)
	if err != nil || r.Status != "verified" || len(d.calls) != 2 || d.calls[1].Parameters["VpcId"] != "new-vpc" {
		t.Fatal(r, err, d.calls)
	}
	if _, err = s.ApplyWorkflow(t.Context(), w.ID, w.Digest, d); err != nil || len(d.calls) != 2 {
		t.Fatal(err, d.calls)
	}
	dir := t.TempDir()
	backup := filepath.Join(dir, "backup.db")
	if err = s.Backup(t.Context(), backup); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(t.Context(), backup); err == nil {
		t.Fatal("overwrote existing backup")
	}
	restored := filepath.Join(dir, "restored.db")
	if err = Restore(t.Context(), backup, restored); err != nil {
		t.Fatal(err)
	}
	replica, err := Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	if _, err = replica.ResumeWorkflow(t.Context(), w.ID, d); !errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
	p, err := replica.GetPlan(t.Context(), r.Steps[0].PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = replica.Apply(t.Context(), p.ID, p.Digest, d); !errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
}

type permissionDriver struct {
	workflowDriver
	granted bool
}

func (d *permissionDriver) Preflight(_ context.Context, c Change) (string, error) {
	if c.Target.Account == "member" && !d.granted {
		return "", errors.New("member grant not yet in effect")
	}
	return "live-baseline", nil
}
func (d *permissionDriver) Execute(ctx context.Context, c Change, id string) (CloudResult, error) {
	if c.Action == "grant" {
		d.granted = true
	}
	return d.workflowDriver.Execute(ctx, c, id)
}

func TestWorkflowPreflightAfterCrossAccountGrant(t *testing.T) {
	s := testStore(t)
	d := &permissionDriver{}
	scope := ResourceRef{Provider: "aliyun", Account: "owner", Region: "r", Kind: "vpc", ID: "one"}
	peer := scope
	peer.Account = "member"
	peer.Kind = "tr-vpc-attachment"
	peer.ID = "new-attachment"
	w, err := s.PlanWorkflow(t.Context(), []WorkflowStep{
		{ID: "grant", Change: &Change{Action: "grant", Target: scope}},
		{ID: "attach", DependsOn: []string{"grant"}, Change: &Change{Action: "create", Target: peer}},
	}, d)
	if err != nil || len(d.calls) != 0 || w.Steps[1].Change.BeforeDigest != "" {
		t.Fatal(w, err)
	}
	r, err := s.ApplyWorkflow(t.Context(), w.ID, w.Digest, d)
	if err != nil || r.Status != "verified" || len(d.calls) != 2 {
		t.Fatal(r, err, d.calls)
	}
}
