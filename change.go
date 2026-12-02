package cloudnet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

// Change execution errors distinguish busy, pending, and rejected operations.
var (
	ErrBusy       = errors.New("cloudnet: resource is held by another operation")
	ErrUnverified = errors.New("cloudnet: cloud outcome requires verification")
	ErrRejected   = errors.New("cloudnet: change rejected before submission")
	// ErrNotSubmitted may be returned by a driver only for a definitive, side-effect-free refusal.
	ErrNotSubmitted = errors.New("cloudnet: request definitively not submitted")
)

// Change describes a scoped mutation, its baseline, and its verification conditions.
type Change struct {
	Expect       []Expectation  `json:"expect,omitempty"`
	Action       string         `json:"action"`
	Target       ResourceRef    `json:"target"`
	Parameters   map[string]any `json:"parameters,omitempty"`
	BeforeDigest string         `json:"before_digest,omitempty"`
	Locks        []ResourceRef  `json:"locks,omitempty"`
}

// Plan binds a reviewed change and its preflight evidence to a confirmation digest.
type Plan struct {
	Operator  string        `json:"operator,omitempty"`
	Review    *ChangeReview `json:"review,omitempty"`
	ID        string        `json:"id"`
	Digest    string        `json:"digest"`
	Change    Change        `json:"change"`
	CreatedAt time.Time     `json:"created_at"`
}

// CloudResult carries native identifiers and submission time returned by a driver.
type CloudResult struct {
	SubmittedAt time.Time `json:"submitted_at,omitzero"`
	RequestID   string    `json:"request_id,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	ResourceID  string    `json:"resource_id,omitempty"`
}

// Receipt records the last known outcome of a single submitted plan.
type Receipt struct {
	SubmittedAt time.Time `json:"submitted_at,omitzero"`
	ID          string    `json:"id"`
	PlanID      string    `json:"plan_id"`
	Status      string    `json:"status"`
	RequestID   string    `json:"request_id,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	ResourceID  string    `json:"resource_id,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ChangeDriver validates typed actions, submits at most one native mutation, and
// independently checks the postcondition. Implementations disable automatic retries
// for writes unless the specific native API honors the supplied idempotency token.
type ChangeDriver interface {
	Preflight(ctx context.Context, change Change) (string, error)
	Execute(ctx context.Context, change Change, token string) (CloudResult, error)
	Observe(ctx context.Context, change Change, result CloudResult) (bool, error)
}

// A driver may identify additional affected parents or rule collections.
type lockTargeter interface {
	LockTargets(change Change) ([]ResourceRef, error)
}

func planDigest(p Plan) (string, error) {
	p.Digest = ""
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return digestBytes(b), nil
}

func standaloneChange(c Change) (Change, error) {
	frozen, err := rewriteStep(WorkflowStep{Change: &c}, func(string) (string, error) {
		return "", errors.New("standalone change cannot reference a workflow step")
	})
	if err != nil {
		return Change{}, err
	}
	return *frozen.Change, nil
}

// ValidateChange checks a standalone intent without consulting cloud state.
func ValidateChange(c Change, validator IntentValidator) error {
	if validator == nil {
		return errors.New("change requires a validator")
	}
	frozen, err := standaloneChange(c)
	if err != nil {
		return err
	}
	return validator.ValidateChange(frozen)
}

// Plan freezes a change after reviewing its current state with the driver.
func (s *Store) Plan(ctx context.Context, c Change, driver ChangeDriver) (Plan, error) {
	if driver == nil || strings.TrimSpace(c.Action) == "" {
		return Plan{}, errors.New("cloudnet: a driver and action are required")
	}
	if err := requireRef(c.Target); err != nil {
		return Plan{}, err
	}
	// Freeze the JSON representation before validation; plan, execution and
	// verification always see the same number types and the same inputs.
	c, err := standaloneChange(c)
	if err != nil {
		return Plan{}, err
	}
	if d, ok := driver.(lockTargeter); ok {
		rs, err := d.LockTargets(c)
		if err != nil {
			return Plan{}, err
		}
		c.Locks = append(c.Locks, rs...)
	}
	for _, r := range c.Locks {
		if err := requireRef(r); err != nil {
			return Plan{}, err
		}
	}
	slices.SortFunc(c.Locks, func(a, b ResourceRef) int { return strings.Compare(a.Key(), b.Key()) })
	c.Locks = slices.Compact(c.Locks)
	var review *ChangeReview
	var before string
	if reviewer, ok := driver.(changeReviewer); ok {
		var facts ChangeReview
		before, facts, err = reviewer.Review(ctx, c)
		if err == nil {
			err = s.enrichReview(ctx, c.Target, &facts)
		}
		review = &facts
	} else {
		before, err = driver.Preflight(ctx, c)
	}
	if err != nil {
		return Plan{}, err
	}
	if before == "" {
		return Plan{}, errors.New("cloudnet: preflight supplied no evidence digest")
	}
	if c.BeforeDigest != "" && c.BeforeDigest != before {
		return Plan{}, fmt.Errorf("%w: supplied baseline differs from live state", ErrConflict)
	}
	c.BeforeDigest = before
	p := Plan{Review: review, ID: rand.Text(), CreatedAt: time.Now().UTC(), Change: c}
	if operator, er := user.Current(); er == nil {
		p.Operator = operator.Username
	}
	p.Digest, err = planDigest(p)
	if err != nil {
		return Plan{}, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return Plan{}, err
	}
	if _, err = s.db.ExecContext(ctx, "INSERT INTO plans(id,data) VALUES(?,?)", p.ID, data); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// GetPlan retrieves a stored plan and verifies its integrity.
func (s *Store) GetPlan(ctx context.Context, id string) (Plan, error) {
	var data []byte
	if err := s.db.QueryRowContext(ctx, "SELECT data FROM plans WHERE id=?", id).Scan(&data); err != nil {
		return Plan{}, found(err)
	}
	var p Plan
	if err := decodeDocument(data, &p); err != nil {
		return Plan{}, err
	}
	digest, err := planDigest(p)
	if err != nil {
		return Plan{}, err
	}
	if p.ID != id || p.Digest != digest {
		return Plan{}, fmt.Errorf("%w: stored plan digest or ID differs", ErrConflict)
	}
	return p, nil
}

// GetReceipt retrieves the persisted outcome of a plan submission.
func (s *Store) GetReceipt(ctx context.Context, id string) (Receipt, error) {
	var data []byte
	if err := s.db.QueryRowContext(ctx, "SELECT data FROM receipts WHERE id=?", id).Scan(&data); err != nil {
		return Receipt{}, found(err)
	}
	var r Receipt
	err := decodeDocument(data, &r)
	return r, err
}

func (s *Store) operationLock(planID string) (*flock.Flock, error) {
	f := flock.New(filepath.Join(s.locks, digestBytes([]byte(planID))+".lock"))
	ok, err := f.TryLock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrBusy
	}
	return f, nil
}

func (s *Store) claim(ctx context.Context, p Plan) (stored Receipt, newClaim bool, retErr error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, false, err
	}
	defer rollback(tx, &retErr)
	var archived int
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM restored_plans WHERE id=?)", p.ID).Scan(&archived); err != nil {
		return Receipt{}, false, err
	}
	if archived != 0 {
		return Receipt{}, false, fmt.Errorf("%w: generate a new plan against current cloud state after restore", ErrRejected)
	}
	var existing []byte
	err = tx.QueryRowContext(ctx, "SELECT data FROM receipts WHERE plan_id=?", p.ID).Scan(&existing)
	if err == nil {
		var r Receipt
		err = decodeDocument(existing, &r)
		return r, false, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Receipt{}, false, err
	}
	r := Receipt{ID: rand.Text(), PlanID: p.ID, Status: "checking", UpdatedAt: time.Now().UTC()}
	data, err := json.Marshal(r)
	if err != nil {
		return Receipt{}, false, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO receipts(id,plan_id,data) VALUES(?,?,?)", r.ID, p.ID, data); err != nil {
		return Receipt{}, false, err
	}
	keys := []string{p.Change.Target.Key()}
	for _, ref := range p.Change.Locks {
		keys = append(keys, ref.Key())
	}
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		res, err := tx.ExecContext(ctx, "INSERT INTO resource_locks(ref,receipt_id) VALUES(?,?) ON CONFLICT(ref) DO NOTHING", key, r.ID)
		if err != nil {
			return Receipt{}, false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return Receipt{}, false, err
		}
		if n != 1 {
			var holder string
			if err := tx.QueryRowContext(ctx, "SELECT receipt_id FROM resource_locks WHERE ref=?", key).Scan(&holder); err != nil {
				return Receipt{}, false, err
			}
			return Receipt{}, false, fmt.Errorf("%w: receipt %s", ErrBusy, holder)
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO receipt_events(receipt_id,data) VALUES(?,?)", r.ID, data); err != nil {
		return Receipt{}, false, err
	}
	return r, true, tx.Commit()
}

func (s *Store) record(ctx context.Context, r Receipt, status, detail string) (stored Receipt, retErr error) {
	r.Status = status
	r.Detail = detail
	r.UpdatedAt = time.Now().UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(saveCtx, nil)
	if err != nil {
		return r, err
	}
	defer rollback(tx, &retErr)
	if _, err = tx.ExecContext(saveCtx, "UPDATE receipts SET data=? WHERE id=?", b, r.ID); err != nil {
		return r, err
	}
	if _, err = tx.ExecContext(saveCtx, "INSERT INTO receipt_events(receipt_id,data) VALUES(?,?)", r.ID, b); err != nil {
		return r, err
	}
	if status == "verified" || status == "rejected" {
		if _, err = tx.ExecContext(saveCtx, "DELETE FROM resource_locks WHERE receipt_id=?", r.ID); err != nil {
			return r, err
		}
	}
	return r, tx.Commit()
}

func receiptOutcome(r Receipt) (Receipt, error) {
	switch r.Status {
	case "verified":
		return r, nil
	case "rejected":
		return r, ErrRejected
	default:
		return r, ErrUnverified
	}
}

// Apply requires the reviewed plan digest. A previously submitted plan always
// yields its existing receipt; only Verify or Resume performs another readback.
func (s *Store) Apply(ctx context.Context, id, digest string, driver ChangeDriver) (stored Receipt, retErr error) {
	if driver == nil {
		return Receipt{}, errors.New("cloudnet: driver required")
	}
	p, err := s.GetPlan(ctx, id)
	if err != nil {
		return Receipt{}, err
	}
	if digest == "" || p.Digest != digest {
		return Receipt{}, fmt.Errorf("%w: plan digest mismatch", ErrConflict)
	}
	lock, err := s.operationLock(id)
	if err != nil {
		return Receipt{}, err
	}
	defer unlock(lock, &retErr)
	r, fresh, err := s.claim(ctx, p)
	if err != nil {
		return Receipt{}, err
	}
	if !fresh {
		return receiptOutcome(r)
	}
	before, checkErr := driver.Preflight(ctx, p.Change)
	if checkErr != nil || before != p.Change.BeforeDigest {
		r, err = s.record(ctx, r, "rejected", "preflight failed or observed state changed")
		return r, errors.Join(ErrRejected, checkErr, err)
	}
	if err = ctx.Err(); err != nil {
		r, saveErr := s.record(ctx, r, "rejected", "cancelled before submission")
		return r, errors.Join(ErrRejected, err, saveErr)
	}
	r.SubmittedAt = time.Now().UTC()
	r, err = s.record(ctx, r, "submitting", "submission intent persisted")
	if err != nil {
		return r, err
	}
	cloud, sendErr := driver.Execute(ctx, p.Change, r.ID)
	if !cloud.SubmittedAt.IsZero() {
		r.SubmittedAt = cloud.SubmittedAt.UTC()
	}
	r.RequestID, r.OperationID, r.ResourceID = cloud.RequestID, cloud.OperationID, cloud.ResourceID
	if errors.Is(sendErr, ErrNotSubmitted) {
		r, err = s.record(ctx, r, "rejected", "provider definitively refused submission")
		return r, errors.Join(ErrRejected, sendErr, err)
	}
	r, err = s.record(ctx, r, "unverified", "submission outcome requires independent readback")
	if err != nil || sendErr != nil {
		return r, errors.Join(ErrUnverified, sendErr, err)
	}
	return s.observe(ctx, r, p, driver)
}
func (s *Store) observe(ctx context.Context, r Receipt, p Plan, driver ChangeDriver) (Receipt, error) {
	result := CloudResult{SubmittedAt: r.SubmittedAt, RequestID: r.RequestID, OperationID: r.OperationID, ResourceID: r.ResourceID}
	ok, err := driver.Observe(ctx, p.Change, result)
	if err != nil || !ok {
		r, saveErr := s.record(ctx, r, "unverified", "target postcondition not yet proven")
		return r, errors.Join(ErrUnverified, err, saveErr)
	}
	return s.record(ctx, r, "verified", "target postcondition confirmed")
}

// Verify and Resume only query the provider. The receipt keeps its resource
// guard until a definite outcome, including after cancellation or process loss.
func (s *Store) Verify(ctx context.Context, receiptID string, driver ChangeDriver) (stored Receipt, retErr error) {
	if driver == nil {
		return Receipt{}, errors.New("cloudnet: driver required")
	}
	first, err := s.GetReceipt(ctx, receiptID)
	if err != nil {
		return Receipt{}, err
	}
	lock, err := s.operationLock(first.PlanID)
	if err != nil {
		return first, err
	}
	defer unlock(lock, &retErr)
	r, err := s.GetReceipt(ctx, receiptID)
	if err != nil {
		return Receipt{}, err
	}
	switch r.Status {
	case "verified", "rejected":
		return receiptOutcome(r)
	case "checking":
		r, err = s.record(ctx, r, "rejected", "interrupted before any submission")
		return r, errors.Join(ErrRejected, err)
	case "submitting", "unverified":
		p, err := s.GetPlan(ctx, r.PlanID)
		if err != nil {
			return r, err
		}
		return s.observe(ctx, r, p, driver)
	default:
		return r, fmt.Errorf("cloudnet: unknown receipt status %q", r.Status)
	}
}

// Resume checks the outcome of an existing receipt through the driver.
func (s *Store) Resume(ctx context.Context, receiptID string, driver ChangeDriver) (Receipt, error) {
	return s.Verify(ctx, receiptID, driver)
}

// ReceiptHistory returns the state transitions recorded for a receipt in order.
func (s *Store) ReceiptHistory(ctx context.Context, id string) ([]Receipt, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT data FROM receipt_events WHERE receipt_id=? ORDER BY seq", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Receipt{}
	for rows.Next() {
		var b []byte
		var r Receipt
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		if err := decodeDocument(b, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func unlock(lock *flock.Flock, result *error) {
	if err := lock.Unlock(); err != nil {
		*result = errors.Join(*result, err)
	}
}
