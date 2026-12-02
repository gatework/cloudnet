package cloudnet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

type WorkflowStep struct {
	ID              string       `json:"id"`
	Owner           string       `json:"owner,omitempty"`
	ExpectedOutcome string       `json:"expected_outcome,omitempty"`
	Recovery        string       `json:"recovery,omitempty"`
	DependsOn       []string     `json:"depends_on,omitempty"`
	Change          *Change      `json:"change,omitempty"`
	Check           *Expectation `json:"check,omitempty"`
}
type Workflow struct {
	ID        string         `json:"id"`
	Digest    string         `json:"digest"`
	CreatedAt time.Time      `json:"created_at"`
	Steps     []WorkflowStep `json:"steps"`
}
type WorkflowStepRun struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	PlanID     string `json:"plan_id,omitempty"`
	ReceiptID  string `json:"receipt_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
}
type WorkflowRun struct {
	WorkflowID string            `json:"workflow_id"`
	Status     string            `json:"status"`
	Steps      []WorkflowStepRun `json:"steps"`
}

type expectationReader interface {
	CheckExpectation(context.Context, Expectation) (bool, error)
}
type changeValidator interface{ ValidateChange(Change) error }

// A known ID is fixed by the input. An empty ID with ok=true must come from
// a verified provider response. Other actions cannot supply a workflow output.
type workflowOutput interface {
	WorkflowOutput(Change) (id string, ok bool)
}

var stepIDPattern = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")

func workflowDigest(w Workflow) (string, error) {
	w.Digest = ""
	b, err := json.Marshal(w)
	if err != nil {
		return "", err
	}
	return digestBytes(b), nil
}

// rewriteStep only allows substitutions in data values. Provider, account,
// region, product, and action always remain explicit in the reviewed workflow.
func rewriteStep(s WorkflowStep, lookup func(string) (string, error)) (WorkflowStep, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return s, err
	}
	var out WorkflowStep
	if err := decodeDocument(b, &out); err != nil {
		return s, err
	}
	var rewrite func(any) (any, error)
	rewrite = func(v any) (any, error) {
		switch x := v.(type) {
		case string:
			if !strings.HasPrefix(x, "$step.") {
				return x, nil
			}
			parts := strings.Split(x, ".")
			if len(parts) != 3 || !stepIDPattern.MatchString(parts[1]) || parts[2] != "resource_id" {
				return nil, fmt.Errorf("invalid output reference %q", x)
			}
			return lookup(parts[1])
		case map[string]any:
			for k, val := range x {
				var err error
				x[k], err = rewrite(val)
				if err != nil {
					return nil, err
				}
			}
		case []any:
			for i, val := range x {
				var err error
				x[i], err = rewrite(val)
				if err != nil {
					return nil, err
				}
			}
		}
		return v, nil
	}
	rewriteRef := func(r *ResourceRef) error {
		for _, fixed := range []string{r.Provider, r.Partition, r.Account, r.Project, r.Region, r.Zone, r.Kind} {
			if strings.HasPrefix(fixed, "$step.") {
				return errors.New("workflow scope cannot refer to step output")
			}
		}
		v, err := rewrite(r.ID)
		if err != nil {
			return err
		}
		r.ID = v.(string)
		return requireRef(*r)
	}
	check := func(x *Expectation) error {
		if err := rewriteRef(&x.Target); err != nil {
			return err
		}
		if x.Target.ID == "$result" && out.Check != nil {
			return errors.New("standalone check requires an explicit target or a prior step's output")
		}
		if x.Absent && x.Field != "" {
			return errors.New("absence check cannot specify a field")
		}
		replaced, err := rewrite(x.Equals)
		if err != nil {
			return err
		}
		x.Equals = replaced
		value, err := json.Marshal(x.Equals)
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToUpper(string(value)), "PRIVATE KEY-----") {
			return errors.New("workflow expectations cannot contain private keys")
		}
		return nil
	}
	if out.Change != nil {
		c := out.Change
		if c.Action == "" || strings.HasPrefix(c.Action, "$step.") {
			return s, errors.New("workflow change requires fixed action")
		}
		if err := rewriteRef(&c.Target); err != nil {
			return s, err
		}
		if _, err := rewrite(c.Parameters); err != nil {
			return s, err
		}
		for i := range c.Locks {
			if err := rewriteRef(&c.Locks[i]); err != nil {
				return s, err
			}
		}
		for i := range c.Expect {
			if err := check(&c.Expect[i]); err != nil {
				return s, err
			}
		}
	}
	if out.Check != nil {
		if err := check(out.Check); err != nil {
			return s, err
		}
	}
	return out, nil
}

// IntentValidator checks resource actions and read-only expectations without a cloud request.
type IntentValidator interface {
	ValidateChange(Change) error
	ValidateExpectation(Expectation) error
}

// ValidateWorkflow checks the same ordering, scope and request contracts as
// planning. It can run before an account configuration or workspace exists.
func ValidateWorkflow(steps []WorkflowStep, validator IntentValidator) error {
	if validator == nil {
		return errors.New("workflow requires a validator")
	}
	outputs, _ := validator.(workflowOutput)
	_, err := prepareWorkflow(steps, outputs, func(step WorkflowStep, _ bool) error {
		if step.Change != nil {
			return validator.ValidateChange(*step.Change)
		}
		return validator.ValidateExpectation(*step.Check)
	})
	return err
}

func prepareWorkflow(steps []WorkflowStep, outputs workflowOutput, prepare func(WorkflowStep, bool) error) ([]WorkflowStep, error) {
	if len(steps) == 0 {
		return nil, errors.New("workflow requires steps")
	}
	result := make([]WorkflowStep, 0, len(steps))
	prior := map[string]WorkflowStep{}
	for _, step := range steps {
		if _, ok := prior[step.ID]; ok || !stepIDPattern.MatchString(step.ID) {
			return nil, fmt.Errorf("invalid or duplicate workflow step ID %q", step.ID)
		}
		if (step.Change == nil) == (step.Check == nil) {
			return nil, fmt.Errorf("%s must have one change or one check", step.ID)
		}
		for _, dep := range step.DependsOn {
			if _, ok := prior[dep]; !ok {
				return nil, fmt.Errorf("%s has missing or forward dependency %q", step.ID, dep)
			}
		}
		dynamic := len(step.DependsOn) > 0
		bindings := map[string]string{}
		frozen, err := rewriteStep(step, func(id string) (string, error) {
			prev, ok := prior[id]
			if !ok || prev.Change == nil || !slices.Contains(step.DependsOn, id) {
				return "", fmt.Errorf("%s must declare change %s as a dependency", step.ID, id)
			}
			if outputs != nil {
				knownID, ok := outputs.WorkflowOutput(*prev.Change)
				if !ok {
					return "", fmt.Errorf("%s refers to step %s which has no resource output", step.ID, id)
				}
				if knownID != "" {
					bindings[id] = knownID
				}
			}
			return "$step." + id + ".resource_id", nil
		})
		if err != nil {
			return nil, err
		}
		// Check known identifiers in their true native format, including compound
		// identifiers. Keep the original references for binding verified receipts.
		checked := frozen
		if len(bindings) > 0 {
			checked, err = rewriteStep(frozen, func(id string) (string, error) {
				if knownID, ok := bindings[id]; ok {
					return knownID, nil
				}
				return "$step." + id + ".resource_id", nil
			})
			if err != nil {
				return nil, fmt.Errorf("step %s: %w", step.ID, err)
			}
		}
		if err := prepare(checked, dynamic); err != nil {
			return nil, fmt.Errorf("step %s: %w", step.ID, err)
		}
		prior[step.ID] = checked
		result = append(result, frozen)
	}
	return result, nil
}

// PlanWorkflow freezes a dependency-ordered program. Dynamic outputs must come
// from explicitly named predecessor changes and are resolved only from verified receipts.
func (s *Store) PlanWorkflow(ctx context.Context, steps []WorkflowStep, driver ChangeDriver) (Workflow, error) {
	if driver == nil {
		return Workflow{}, errors.New("workflow requires a driver")
	}
	outputs, _ := driver.(workflowOutput)
	planned, err := prepareWorkflow(steps, outputs, func(frozen WorkflowStep, dynamic bool) error {
		if frozen.Change != nil {
			c := frozen.Change
			// Dependencies can create resources or grant access. Defer their
			// baselines until the corresponding predecessors have verified.
			if validator, ok := driver.(changeValidator); ok {
				if err := validator.ValidateChange(*c); err != nil {
					return err
				}
			} else if dynamic {
				return errors.New("driver cannot validate deferred step")
			}
			if !dynamic {
				digest, err := driver.Preflight(ctx, *c)
				if err != nil {
					return err
				}
				if digest == "" || c.BeforeDigest != "" && c.BeforeDigest != digest {
					return fmt.Errorf("%w: invalid workflow baseline", ErrConflict)
				}
				c.BeforeDigest = digest
			}
		} else if _, ok := driver.(expectationReader); !ok {
			return errors.New("driver does not support read-only workflow checks")
		} else if validator, ok := driver.(interface{ ValidateExpectation(Expectation) error }); ok {
			return validator.ValidateExpectation(*frozen.Check)
		}
		return nil
	})
	if err != nil {
		return Workflow{}, err
	}
	w := Workflow{ID: rand.Text(), CreatedAt: time.Now().UTC(), Steps: planned}
	d, err := workflowDigest(w)
	if err != nil {
		return Workflow{}, err
	}
	w.Digest = d
	b, err := json.Marshal(w)
	if err != nil {
		return Workflow{}, err
	}
	if _, err = s.db.ExecContext(ctx, "INSERT INTO workflows(id,data) VALUES(?,?)", w.ID, b); err != nil {
		return Workflow{}, err
	}
	return w, nil
}
func (s *Store) GetWorkflow(ctx context.Context, id string) (Workflow, error) {
	var b []byte
	if err := s.db.QueryRowContext(ctx, "SELECT data FROM workflows WHERE id=?", id).Scan(&b); err != nil {
		return Workflow{}, found(err)
	}
	var w Workflow
	if err := decodeDocument(b, &w); err != nil {
		return Workflow{}, err
	}
	d, err := workflowDigest(w)
	if err != nil {
		return Workflow{}, err
	}
	if w.ID != id || w.Digest != d {
		return Workflow{}, ErrConflict
	}
	return w, nil
}
func (s *Store) GetWorkflowRun(ctx context.Context, id string) (WorkflowRun, error) {
	var b []byte
	if err := s.db.QueryRowContext(ctx, "SELECT data FROM workflow_runs WHERE workflow_id=?", id).Scan(&b); err != nil {
		return WorkflowRun{}, found(err)
	}
	var run WorkflowRun
	err := decodeDocument(b, &run)
	return run, err
}
func (s *Store) saveWorkflow(ctx context.Context, r WorkflowRun) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err = s.db.ExecContext(save, "INSERT INTO workflow_runs(workflow_id,data) VALUES(?,?) ON CONFLICT(workflow_id) DO UPDATE SET data=excluded.data", r.WorkflowID, b)
	return err
}
func (s *Store) ApplyWorkflow(ctx context.Context, id, digest string, driver ChangeDriver) (WorkflowRun, error) {
	if digest == "" {
		return WorkflowRun{}, ErrConflict
	}
	return s.runWorkflow(ctx, id, digest, driver)
}

// ResumeWorkflow may continue an already approved workflow. Pending remote
// submissions always pass through readback and are never submitted again.
func (s *Store) ResumeWorkflow(ctx context.Context, id string, driver ChangeDriver) (WorkflowRun, error) {
	return s.runWorkflow(ctx, id, "", driver)
}
func (s *Store) runWorkflow(ctx context.Context, id, digest string, driver ChangeDriver) (WorkflowRun, error) {
	if driver == nil {
		return WorkflowRun{}, errors.New("driver required")
	}
	lock, err := s.operationLock("workflow:" + id)
	if err != nil {
		return WorkflowRun{}, err
	}
	defer lock.Unlock()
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
	completed := map[string]WorkflowStepRun{}
	reader, _ := driver.(expectationReader)
	outputs, _ := driver.(workflowOutput)
	var gates []Expectation
	for i, definition := range w.Steps {
		entry := &r.Steps[i]
		if err := ctx.Err(); err != nil {
			return r, err
		}
		resolved, err := rewriteStep(definition, func(id string) (string, error) {
			st, ok := completed[id]
			if !ok || st.Status != "verified" || st.ResourceID == "" {
				return "", fmt.Errorf("step %s has no verified resource ID", id)
			}
			return st.ResourceID, nil
		})
		if err != nil {
			return r, err
		}
		recoverOutput := func() {
			if entry.ResourceID == "" && resolved.Change != nil && outputs != nil {
				entry.ResourceID, _ = outputs.WorkflowOutput(*resolved.Change)
			}
		}
		if entry.Status == "verified" {
			recoverOutput()
			if resolved.Check != nil {
				gates = append(gates, *resolved.Check)
			}
			completed[entry.ID] = *entry
			continue
		}
		if resolved.Check != nil {
			if reader == nil {
				return r, errors.New("driver cannot verify workflow check")
			}
			ok, err := reader.CheckExpectation(ctx, *resolved.Check)
			if err != nil || !ok {
				r.Status = "unverified"
				entry.Status = "unverified"
				return r, errors.Join(ErrUnverified, err, s.saveWorkflow(ctx, r))
			}
			entry.Status = "verified"
			gates = append(gates, *resolved.Check)
		} else {
			// A crash after the child saved its receipt but before this workflow
			// saved the pointer must recover the receipt, even if a gate changed.
			if entry.PlanID != "" && entry.ReceiptID == "" {
				var receiptID string
				err := s.db.QueryRowContext(ctx, "SELECT id FROM receipts WHERE plan_id=?", entry.PlanID).Scan(&receiptID)
				switch {
				case err == nil:
					entry.ReceiptID = receiptID
				case !errors.Is(err, sql.ErrNoRows):
					return r, err
				}
			}
			if entry.ReceiptID == "" {
				for _, g := range gates {
					if reader == nil {
						return r, errors.New("driver cannot verify workflow check")
					}
					ok, err := reader.CheckExpectation(ctx, g)
					if err != nil || !ok {
						r.Status = "unverified"
						return r, errors.Join(ErrUnverified, err, s.saveWorkflow(ctx, r))
					}
				}
			}
			if entry.PlanID == "" {
				p, err := s.Plan(ctx, *resolved.Change, driver)
				if err != nil {
					r.Status = "pending"
					if errors.Is(err, ErrConflict) {
						entry.Status, r.Status = "rejected", "rejected"
						err = errors.Join(ErrRejected, err)
					}
					return r, errors.Join(err, s.saveWorkflow(ctx, r))
				}
				entry.PlanID = p.ID
				entry.Status = "planned"
				// Persist the one child-plan ID before any API submission.
				if err := s.saveWorkflow(ctx, r); err != nil {
					return r, err
				}
			}
			var receipt Receipt
			if entry.ReceiptID != "" {
				receipt, err = s.Verify(ctx, entry.ReceiptID, driver)
			} else {
				p, loadErr := s.GetPlan(ctx, entry.PlanID)
				if loadErr != nil {
					return r, loadErr
				}
				receipt, err = s.Apply(ctx, p.ID, p.Digest, driver)
			}
			if receipt.ID != "" {
				entry.ReceiptID, entry.ResourceID, entry.Status = receipt.ID, receipt.ResourceID, receipt.Status
			}
			if err != nil {
				r.Status = "pending"
				if errors.Is(err, ErrUnverified) {
					r.Status = "unverified"
				} else if errors.Is(err, ErrRejected) {
					r.Status = "rejected"
				}
				return r, errors.Join(err, s.saveWorkflow(ctx, r))
			}
		}
		recoverOutput()
		completed[entry.ID] = *entry
		if err := s.saveWorkflow(ctx, r); err != nil {
			return r, err
		}
	}
	r.Status = "verified"
	return r, s.saveWorkflow(ctx, r)
}
