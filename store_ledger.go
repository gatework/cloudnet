package cloudnet

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Assignment is the operator's local registration. Service is an optional primary
// consumer, and Services lists additional consumers. It does not grant cloud access.
type Assignment struct {
	Purpose     string      `json:"purpose,omitempty"`
	Criticality string      `json:"criticality,omitempty"`
	UseStatus   string      `json:"use_status,omitempty"`
	CostCenter  string      `json:"cost_center,omitempty"`
	Contacts    []string    `json:"contacts,omitempty"`
	ReviewedAt  time.Time   `json:"reviewed_at,omitzero"`
	Ref         ResourceRef `json:"ref"`
	Team        string      `json:"team,omitempty"`
	Service     string      `json:"service,omitempty"`
	Services    []string    `json:"services,omitempty"`
	Environment string      `json:"environment,omitempty"`
	Notes       string      `json:"notes,omitempty"`
	Actor       string      `json:"actor,omitempty"`
}

// AssignmentVersion records one time-stamped revision of a resource's business registration.
type AssignmentVersion struct {
	At         time.Time  `json:"at"`
	Assignment Assignment `json:"assignment"`
}

// LedgerRow combines the most recent cloud observation with registration and coverage.
type LedgerRow struct {
	FirstObservedAt    time.Time     `json:"first_observed_at,omitzero"`
	ObservedSnapshotID string        `json:"observed_snapshot_id,omitempty"`
	Attribution        []Attribution `json:"attribution,omitempty"`
	Resource           Resource      `json:"resource"`
	Assignment         *Assignment   `json:"assignment,omitempty"`
	Presence           string        `json:"presence"`
	ObservedAt         time.Time     `json:"observed_at,omitzero"`
	Coverage           string        `json:"coverage,omitempty"`
}

// Assign records a full business registration for the scoped resource.
func (s *Store) Assign(ctx context.Context, a Assignment) error {
	return s.ImportAssignments(ctx, []Assignment{a})
}

// ImportAssignments updates whole local registrations in a single transaction.
func (s *Store) ImportAssignments(ctx context.Context, assignments []Assignment) error {
	patches := make([]AssignmentPatch, 0, len(assignments))
	for _, a := range assignments {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		var values map[string]any
		if err := decodeDocument(b, &values); err != nil {
			return err
		}
		delete(values, "ref")
		for _, k := range assignmentFields {
			if _, ok := values[k]; !ok {
				values[k] = nil
			}
		}
		patches = append(patches, AssignmentPatch{Ref: a.Ref, Fields: values})
	}
	_, err := s.PatchAssignments(ctx, patches, true)
	return err
}

// AssignmentPatch specifies the registration fields to update or clear for one resource.
type AssignmentPatch struct {
	Ref    ResourceRef    `json:"ref"`
	Fields map[string]any `json:"fields"`
}

var assignmentFields = []string{"actor", "cost_center", "contacts", "criticality", "environment", "notes", "purpose", "reviewed_at", "service", "services", "team", "use_status"}

func normalizeList(items []string, exclude string) []string {
	var result []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && item != exclude {
			result = append(result, item)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// PatchAssignments atomically merges only supplied fields. A null value clears
// that field. Preview returns the same merged values and writes no history.
func (s *Store) PatchAssignments(ctx context.Context, patches []AssignmentPatch, apply bool) (assignments []Assignment, retErr error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx, &retErr)
	at := time.Now().UTC().UnixNano()
	seen := make(map[ResourceRef]bool, len(patches))
	out := make([]Assignment, 0, len(patches))
	for _, p := range patches {
		if err := requireRef(p.Ref); err != nil {
			return nil, err
		}
		if seen[p.Ref] {
			return nil, fmt.Errorf("%w: duplicate assignment for %s", ErrConflict, p.Ref.ID)
		}
		seen[p.Ref] = true
		a, err := patchAssignment(ctx, tx, p, at, apply)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if apply {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AssignmentHistory returns the recorded revisions for a resource.
func (s *Store) AssignmentHistory(ctx context.Context, ref ResourceRef) ([]AssignmentVersion, error) {
	return s.AssignmentHistoryAt(ctx, ref, "")
}

// AssignmentHistoryAt applies both the publication and observation-time cutoff
// of a fixed snapshot. An empty ID returns all registered versions.
func (s *Store) AssignmentHistoryAt(ctx context.Context, ref ResourceRef, id string) ([]AssignmentVersion, error) {
	query := "SELECT at,data FROM assignments WHERE ref=?"
	args := []any{ref.Key()}
	if id != "" {
		var at, seq int64
		if err := s.db.QueryRowContext(ctx, "SELECT s.at,c.max_assignment_seq FROM snapshots s JOIN snapshot_assignment_cutoffs c ON c.snapshot_seq=s.seq WHERE s.id=?", id).Scan(&at, &seq); err != nil {
			return nil, found(err)
		}
		query += " AND at<=? AND seq<=?"
		args = append(args, at, seq)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY at,seq", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssignmentVersion{}
	for rows.Next() {
		var v AssignmentVersion
		var at int64
		var data []byte
		if err := rows.Scan(&at, &data); err != nil {
			return nil, err
		}
		v.At = time.Unix(0, at).UTC()
		if err := decodeDocument(data, &v.Assignment); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Ledger combines observations available by the requested batch with operator
// registrations effective then. An empty ID selects the current view, including
// assignments made after the latest scan and registrations awaiting first discovery.
func (s *Store) Ledger(ctx context.Context, snapshotID string) ([]LedgerRow, error) {
	view, err := s.LedgerView(ctx, snapshotID)
	return view.Rows, err
}

// LedgerView identifies the same snapshot used to obtain Rows, including current operator
// registrations when the caller selected the latest view. SnapshotID is empty before
// the first observation.
type LedgerView struct {
	SnapshotID string      `json:"snapshot_id,omitempty"`
	Rows       []LedgerRow `json:"rows"`
}

// LedgerView returns the merged ledger and its selected inventory batch.
func (s *Store) LedgerView(ctx context.Context, snapshotID string) (LedgerView, error) {
	var v LedgerView
	rows, err := s.ledgerRows(ctx, snapshotID, &v.SnapshotID)
	if err != nil {
		return LedgerView{}, err
	}
	v.Rows = rows
	return v, nil
}

func (s *Store) ledgerRows(ctx context.Context, snapshotID string, selectedID *string) (result []LedgerRow, retErr error) {
	var at, seq, assignmentCutoff, assignmentSeq int64
	query := "SELECT s.id,s.at,s.seq,c.max_assignment_seq FROM snapshots s JOIN snapshot_assignment_cutoffs c ON c.snapshot_seq=s.seq"
	args := []any{}
	if snapshotID != "" {
		query += " WHERE id=?"
		args = append(args, snapshotID)
	} else {
		query += " ORDER BY s.at DESC,s.seq DESC LIMIT 1"
	}
	// A read-only transaction provides a consistent view across all four reads.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		return nil, err
	}
	defer func() {
		_, err := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		if err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	err = conn.QueryRowContext(ctx, query, args...).Scan(selectedID, &at, &seq, &assignmentSeq)
	if err != nil && !(errors.Is(err, sql.ErrNoRows) && snapshotID == "") {
		return nil, found(err)
	}
	// A historical publication cannot gain observations from a later import
	// with a backdated timestamp. Current queries may use all published batches.
	publicationCutoff := int64(1<<63 - 1)
	if snapshotID != "" {
		publicationCutoff = seq
	}
	assignmentCutoff = at
	if snapshotID == "" {
		assignmentCutoff = time.Now().UTC().UnixNano()
		assignmentSeq = 1<<63 - 1
	}
	coverage, err := readCoverage(ctx, conn, at, seq, publicationCutoff)
	if err != nil {
		return nil, err
	}
	ledger, err := readObservedLedger(ctx, conn, at, seq, publicationCutoff, coverage)
	if err != nil {
		return nil, err
	}
	if err := readRegistrations(ctx, conn, assignmentCutoff, assignmentSeq, coverage, ledger); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(ledger))
	for key := range ledger {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := make([]LedgerRow, 0, len(ledger))
	for _, key := range keys {
		r := ledger[key]
		r.Attribution = attribute(r.Resource, r.Assignment)
		out = append(out, r)
	}
	return out, nil
}

// Reconcile returns registrations needing review and discovered assets without ownership.
func (s *Store) Reconcile(ctx context.Context, snapshotID string) ([]LedgerRow, error) {
	rows, err := s.Ledger(ctx, snapshotID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rows, func(r LedgerRow) bool {
		return r.Presence == "observed" && r.Assignment != nil && r.Assignment.Team != "" && !slices.ContainsFunc(r.Attribution, func(a Attribution) bool { return a.Status != "consistent" })
	}), nil
}

func patchAssignment(ctx context.Context, tx *sql.Tx, p AssignmentPatch, at int64, apply bool) (Assignment, error) {
	if len(p.Fields) == 0 {
		return Assignment{}, errors.New("cloudnet: an assignment patch requires at least one field")
	}
	var prev []byte
	key := p.Ref.Key()
	err := tx.QueryRowContext(ctx, "SELECT data FROM assignments WHERE ref=? ORDER BY at DESC,seq DESC LIMIT 1", key).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Assignment{}, err
	}
	values := make(map[string]json.RawMessage)
	if len(prev) > 0 {
		if err := json.Unmarshal(prev, &values); err != nil {
			return Assignment{}, err
		}
	}
	values["ref"], err = json.Marshal(p.Ref)
	if err != nil {
		return Assignment{}, err
	}
	for k, v := range p.Fields {
		if !slices.Contains(assignmentFields, k) {
			return Assignment{}, fmt.Errorf("cloudnet: unknown assignment field %q", k)
		}
		if v == nil {
			delete(values, k)
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			return Assignment{}, err
		}
		values[k] = b
	}
	b, err := json.Marshal(values)
	if err != nil {
		return Assignment{}, err
	}
	var a Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		return Assignment{}, fmt.Errorf("cloudnet: invalid registration for %s: %w", p.Ref.ID, err)
	}
	a.Services = normalizeList(a.Services, a.Service)
	a.Contacts = normalizeList(a.Contacts, "")
	a.ReviewedAt = a.ReviewedAt.UTC()

	b, err = json.Marshal(a)
	if err != nil {
		return Assignment{}, err
	}
	if apply && !bytes.Equal(prev, b) {
		if _, err = tx.ExecContext(ctx, "INSERT INTO assignments(ref,at,data) VALUES(?,?,?)", key, at, b); err != nil {
			return Assignment{}, err
		}
	}
	return a, nil
}

type seenAt struct{ at, seq int64 }
type coverageScan struct {
	seenAt
	status string
}

func readCoverage(ctx context.Context, conn *sql.Conn, at, seq, publicationCutoff int64) (map[coverageScope]coverageScan, error) {
	coverage := map[coverageScope]coverageScan{}
	rows, err := conn.QueryContext(ctx, `SELECT provider,cloud_partition,account,project,region,zone,kind,status,at,seq FROM (
 SELECT c.*,s.at,s.seq,ROW_NUMBER() OVER(PARTITION BY provider,cloud_partition,account,project,region,zone,kind ORDER BY s.at DESC,s.seq DESC) AS n
 FROM coverage c JOIN snapshots s ON s.seq=c.snapshot_seq WHERE (s.at,s.seq)<=(?,?) AND s.seq<=?) WHERE n=1`, at, seq, publicationCutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k coverageScope
		var v coverageScan
		if err := rows.Scan(&k.Provider, &k.Partition, &k.Account, &k.Project, &k.Region, &k.Zone, &k.Kind, &v.status, &v.at, &v.seq); err != nil {
			return nil, err
		}
		coverage[k] = v
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return coverage, nil
}

func readObservedLedger(ctx context.Context, conn *sql.Conn, at, seq, publicationCutoff int64, coverage map[coverageScope]coverageScan) (map[string]LedgerRow, error) {
	ledger := make(map[string]LedgerRow)
	rows, err := conn.QueryContext(ctx, `SELECT ref,data,at,seq,observation_id,first_at FROM (
 SELECT o.ref,o.data,s.at,s.seq,s.id AS observation_id,MIN(s.at) OVER (PARTITION BY o.ref) AS first_at,ROW_NUMBER() OVER(PARTITION BY o.ref ORDER BY s.at DESC,s.seq DESC) AS n
 FROM observations o JOIN snapshots s ON s.seq=o.snapshot_seq WHERE (s.at,s.seq)<=(?,?) AND s.seq<=?) WHERE n=1`, at, seq, publicationCutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ref string
		var b []byte
		var observed seenAt
		var sourceID string
		var firstAt int64
		if err := rows.Scan(&ref, &b, &observed.at, &observed.seq, &sourceID, &firstAt); err != nil {
			return nil, err
		}
		r := LedgerRow{Presence: "observed", ObservedSnapshotID: sourceID, FirstObservedAt: time.Unix(0, firstAt).UTC(), ObservedAt: time.Unix(0, observed.at).UTC()}
		if err := decodeDocument(b, &r.Resource); err != nil {
			return nil, err
		}
		k := r.Resource.Ref
		c, has := coverage[k.scope()]
		if has {
			r.Coverage = c.status
			if c.at > observed.at || (c.at == observed.at && c.seq > observed.seq) {
				r.Presence = "unconfirmed"
				if c.status == "complete" {
					r.Presence = "missing"
				}
			}
		}
		ledger[ref] = r
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return ledger, nil
}

func readRegistrations(ctx context.Context, conn *sql.Conn, assignmentCutoff, assignmentSeq int64, coverage map[coverageScope]coverageScan, ledger map[string]LedgerRow) error {
	rows, err := conn.QueryContext(ctx, `SELECT ref,data,at FROM (
 SELECT ref,data,at,ROW_NUMBER() OVER(PARTITION BY ref ORDER BY at DESC,seq DESC) AS n FROM assignments WHERE at<=? AND seq<=?) WHERE n=1`, assignmentCutoff, assignmentSeq)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ref string
		var b []byte
		var assignedAt int64
		if err := rows.Scan(&ref, &b, &assignedAt); err != nil {
			return err
		}
		var a Assignment
		if err := decodeDocument(b, &a); err != nil {
			return err
		}
		r, ok := ledger[ref]
		if !ok {
			r = LedgerRow{Resource: Resource{Ref: a.Ref}, Presence: "unconfirmed"}
			if c, has := coverage[a.Ref.scope()]; has && c.at >= assignedAt {
				r.Coverage = c.status
				if c.status == "complete" {
					r.Presence = "missing"
				}
			}
		}
		r.Assignment = &a
		ledger[ref] = r
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}
