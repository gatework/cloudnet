package cloudnet

import (
	"context"
	"errors"
	"testing"
)

type testDriver struct {
	before           string
	writes           int
	ok               bool
	sendErr          error
	entered, release chan struct{}
}

func (d *testDriver) Preflight(context.Context, Change) (string, error) { return d.before, nil }
func (d *testDriver) Execute(ctx context.Context, c Change, token string) (CloudResult, error) {
	d.writes++
	if d.entered != nil {
		close(d.entered)
		<-d.release
	}
	return CloudResult{RequestID: "req"}, d.sendErr
}
func (d *testDriver) Observe(context.Context, Change, CloudResult) (bool, error) { return d.ok, nil }
func TestInterruptedChangeNeverResubmits(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	d := &testDriver{before: "prior", sendErr: errors.New("deadline")}
	c := Change{Target: ResourceRef{Provider: "aliyun", Account: "acct", Region: "r", Kind: "vpc", ID: "id"}, Action: "update"}
	p, err := s.Plan(ctx, c, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Apply(ctx, p.ID, "wrong", d); !errors.Is(err, ErrConflict) || d.writes != 0 {
		t.Fatal(err, d.writes)
	}
	r, err := s.Apply(ctx, p.ID, p.Digest, d)
	if !errors.Is(err, ErrUnverified) || r.RequestID != "req" || r.ID == "" || d.writes != 1 {
		t.Fatal(r, err)
	}
	if _, err = s.Apply(ctx, p.ID, p.Digest, d); !errors.Is(err, ErrUnverified) || d.writes != 1 {
		t.Fatal(err)
	}
	p2, err := s.Plan(ctx, c, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Apply(ctx, p2.ID, p2.Digest, d); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	d.ok = true
	r, err = s.Resume(ctx, r.ID, d)
	if err != nil || r.Status != "verified" || d.writes != 1 {
		t.Fatal(r, err, d.writes)
	}
	d.before = "externally changed"
	if _, err = s.Apply(ctx, p2.ID, p2.Digest, d); !errors.Is(err, ErrRejected) || d.writes != 1 {
		t.Fatal(err, d.writes)
	}
}

func TestVerifyWhileSubmitting(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	d := &testDriver{before: "prior", ok: true, entered: make(chan struct{}), release: make(chan struct{})}
	c := Change{Action: "update", Target: ResourceRef{Provider: "aliyun", Account: "a", Kind: "vpc", ID: "x"}}
	p, err := s.Plan(ctx, c, d)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Apply(ctx, p.ID, p.Digest, d); done <- err }()
	<-d.entered
	var id string
	if err := s.db.QueryRowContext(ctx, "SELECT id FROM receipts WHERE plan_id=?", p.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Verify(ctx, id, d); !errors.Is(err, ErrBusy) {
		t.Error(err)
	}
	close(d.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
