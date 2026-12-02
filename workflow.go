package cloudnet

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// WorkflowStep defines a mutation or independent observation and its ordered dependencies.
type WorkflowStep struct {
	ID              string       `json:"id"`
	Owner           string       `json:"owner,omitempty"`
	ExpectedOutcome string       `json:"expected_outcome,omitempty"`
	Recovery        string       `json:"recovery,omitempty"`
	DependsOn       []string     `json:"depends_on,omitempty"`
	Change          *Change      `json:"change,omitempty"`
	Check           *Expectation `json:"check,omitempty"`
}

// Workflow freezes a sequence of reviewed steps under a confirmation digest.
type Workflow struct {
	ID        string         `json:"id"`
	Digest    string         `json:"digest"`
	CreatedAt time.Time      `json:"created_at"`
	Steps     []WorkflowStep `json:"steps"`
}

// WorkflowStepRun records a step's state and the identifiers recovered from its execution.
type WorkflowStepRun struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	PlanID     string `json:"plan_id,omitempty"`
	ReceiptID  string `json:"receipt_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
}

// WorkflowRun records a workflow's aggregate status and individual step outcomes.
type WorkflowRun struct {
	WorkflowID string            `json:"workflow_id"`
	Status     string            `json:"status"`
	Steps      []WorkflowStepRun `json:"steps"`
}

type expectationReader interface {
	CheckExpectation(ctx context.Context, expectation Expectation) (bool, error)
}
type changeValidator interface{ ValidateChange(change Change) error }

// A known ID is fixed by the input. An empty ID with ok=true must come from
// a verified provider response. Other actions cannot supply a workflow output.
type workflowOutput interface {
	WorkflowOutput(change Change) (id string, ok bool)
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

// IntentValidator checks resource actions and read-only expectations without a cloud request.
type IntentValidator interface {
	ValidateChange(change Change) error
	ValidateExpectation(expectation Expectation) error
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
		if err := validateStepOrder(step, prior); err != nil {
			return nil, err
		}
		frozen, checked, err := bindWorkflowStep(step, prior, outputs)
		if err != nil {
			return nil, err
		}
		if err := prepare(checked, len(step.DependsOn) > 0); err != nil {
			return nil, fmt.Errorf("step %s: %w", step.ID, err)
		}
		prior[step.ID] = checked
		result = append(result, frozen)
	}
	return result, nil
}

func validateStepOrder(step WorkflowStep, prior map[string]WorkflowStep) error {
	if _, ok := prior[step.ID]; ok || !stepIDPattern.MatchString(step.ID) {
		return fmt.Errorf("invalid or duplicate workflow step ID %q", step.ID)
	}
	if (step.Change == nil) == (step.Check == nil) {
		return fmt.Errorf("%s must have one change or one check", step.ID)
	}
	for _, dep := range step.DependsOn {
		if _, ok := prior[dep]; !ok {
			return fmt.Errorf("%s has missing or forward dependency %q", step.ID, dep)
		}
	}
	return nil
}

func bindWorkflowStep(step WorkflowStep, prior map[string]WorkflowStep, outputs workflowOutput) (WorkflowStep, WorkflowStep, error) {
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
		return WorkflowStep{}, WorkflowStep{}, err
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
			return WorkflowStep{}, WorkflowStep{}, fmt.Errorf("step %s: %w", step.ID, err)
		}
	}
	return frozen, checked, nil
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
		} else if validator, ok := driver.(interface {
			ValidateExpectation(expectation Expectation) error
		}); ok {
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

// GetWorkflow loads a reviewed workflow by its stable identity.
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

// GetWorkflowRun loads the persisted execution state of an approved workflow.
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

// ApplyWorkflow executes a workflow after checking its confirmation digest.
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
