package cloudnet

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (s *Store) runWorkflow(ctx context.Context, id, digest string, driver ChangeDriver) (result WorkflowRun, retErr error) {
	if driver == nil {
		return WorkflowRun{}, errors.New("driver required")
	}
	lock, err := s.operationLock("workflow:" + id)
	if err != nil {
		return WorkflowRun{}, err
	}
	defer unlock(lock, &retErr)
	w, err := s.GetWorkflow(ctx, id)
	if err != nil {
		return WorkflowRun{}, err
	}
	if digest != "" && digest != w.Digest {
		return WorkflowRun{}, ErrConflict
	}
	var blocked int
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM restored_workflows WHERE id=?)", id).Scan(&blocked); err != nil {
		return WorkflowRun{}, err
	}
	if blocked != 0 {
		return WorkflowRun{}, fmt.Errorf("%w: restored workflows must be reviewed again", ErrRejected)
	}
	r, err := s.GetWorkflowRun(ctx, id)
	if errors.Is(err, ErrNotFound) && digest != "" {
		r = WorkflowRun{WorkflowID: id, Status: "running", Steps: make([]WorkflowStepRun, len(w.Steps))}
		for i, step := range w.Steps {
			r.Steps[i] = WorkflowStepRun{ID: step.ID, Status: "pending"}
		}
		err = s.saveWorkflow(ctx, r)
	}
	if err != nil {
		return WorkflowRun{}, err
	}
	if r.Status == "verified" {
		return r, nil
	}
	if r.Status == "rejected" {
		return r, ErrRejected
	}
	if len(r.Steps) != len(w.Steps) {
		return r, ErrConflict
	}
	reader, _ := driver.(expectationReader)
	outputs, _ := driver.(workflowOutput)
	exec := workflowExecution{store: s, run: &r, driver: driver, reader: reader, outputs: outputs, completed: map[string]WorkflowStepRun{}}
	if err := exec.execute(ctx, w.Steps); err != nil {
		return r, err
	}
	r.Status = "verified"
	return r, s.saveWorkflow(ctx, r)
}

type workflowExecution struct {
	store     *Store
	run       *WorkflowRun
	driver    ChangeDriver
	reader    expectationReader
	outputs   workflowOutput
	completed map[string]WorkflowStepRun
	gates     []Expectation
}

func (e *workflowExecution) verifiedID(id string) (string, error) {
	st, ok := e.completed[id]
	if !ok || st.Status != "verified" || st.ResourceID == "" {
		return "", fmt.Errorf("step %s has no verified resource ID", id)
	}
	return st.ResourceID, nil
}

func (e *workflowExecution) execute(ctx context.Context, definitions []WorkflowStep) error {
	for i, definition := range definitions {
		if err := ctx.Err(); err != nil {
			return err
		}
		step, err := rewriteStep(definition, e.verifiedID)
		if err != nil {
			return err
		}
		entry := &e.run.Steps[i]
		pending := entry.Status != "verified"
		if pending {
			if err := e.executeStep(ctx, entry, step); err != nil {
				return err
			}
		}
		if entry.ResourceID == "" && step.Change != nil && e.outputs != nil {
			entry.ResourceID, _ = e.outputs.WorkflowOutput(*step.Change)
		}
		if step.Check != nil {
			e.gates = append(e.gates, *step.Check)
		}
		e.completed[entry.ID] = *entry
		if pending {
			if err := e.store.saveWorkflow(ctx, *e.run); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *workflowExecution) executeStep(ctx context.Context, entry *WorkflowStepRun, step WorkflowStep) error {
	if step.Check != nil {
		if err := e.check(ctx, *step.Check, entry); err != nil {
			return err
		}
		entry.Status = "verified"
		return nil
	}
	// Recover a persisted child receipt before rechecking any mutable gates.
	if err := e.recoverReceipt(ctx, entry); err != nil {
		return err
	}
	if entry.ReceiptID == "" {
		for _, gate := range e.gates {
			if err := e.check(ctx, gate, nil); err != nil {
				return err
			}
		}
	}
	if entry.PlanID == "" {
		if err := e.plan(ctx, entry, *step.Change); err != nil {
			return err
		}
	}
	return e.submitOrVerify(ctx, entry)
}

func (e *workflowExecution) check(ctx context.Context, expect Expectation, entry *WorkflowStepRun) error {
	if e.reader == nil {
		return errors.New("driver cannot verify workflow check")
	}
	ok, err := e.reader.CheckExpectation(ctx, expect)
	if err != nil || !ok {
		if entry != nil {
			entry.Status = "unverified"
		}
		e.run.Status = "unverified"
		return errors.Join(ErrUnverified, err, e.store.saveWorkflow(ctx, *e.run))
	}
	return nil
}

func (e *workflowExecution) recoverReceipt(ctx context.Context, entry *WorkflowStepRun) error {
	if entry.PlanID == "" || entry.ReceiptID != "" {
		return nil
	}
	var id string
	err := e.store.db.QueryRowContext(ctx, "SELECT id FROM receipts WHERE plan_id=?", entry.PlanID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	entry.ReceiptID = id
	return nil
}

func (e *workflowExecution) plan(ctx context.Context, entry *WorkflowStepRun, change Change) error {
	p, err := e.store.Plan(ctx, change, e.driver)
	if err != nil {
		e.run.Status = "pending"
		if errors.Is(err, ErrConflict) {
			entry.Status, e.run.Status = "rejected", "rejected"
			err = errors.Join(ErrRejected, err)
		}
		return errors.Join(err, e.store.saveWorkflow(ctx, *e.run))
	}
	entry.PlanID, entry.Status = p.ID, "planned"
	// Persist the child-plan ID before submitting the provider operation.
	return e.store.saveWorkflow(ctx, *e.run)
}

func (e *workflowExecution) submitOrVerify(ctx context.Context, entry *WorkflowStepRun) error {
	var receipt Receipt
	var err error
	if entry.ReceiptID != "" {
		receipt, err = e.store.Verify(ctx, entry.ReceiptID, e.driver)
	} else {
		p, loadErr := e.store.GetPlan(ctx, entry.PlanID)
		if loadErr != nil {
			return loadErr
		}
		receipt, err = e.store.Apply(ctx, p.ID, p.Digest, e.driver)
	}
	if receipt.ID != "" {
		entry.ReceiptID, entry.ResourceID, entry.Status = receipt.ID, receipt.ResourceID, receipt.Status
	}
	if err != nil {
		e.run.Status = "pending"
		if errors.Is(err, ErrUnverified) {
			e.run.Status = "unverified"
		} else if errors.Is(err, ErrRejected) {
			e.run.Status = "rejected"
		}
		return errors.Join(err, e.store.saveWorkflow(ctx, *e.run))
	}
	return nil
}
